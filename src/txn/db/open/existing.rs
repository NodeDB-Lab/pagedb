//! Authenticated reconstruction of an existing database without repair.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use tokio::sync::Mutex as AsyncMutex;

use crate::crypto::kdf::{derive_hk, derive_mk};
use crate::crypto::{CipherId, SecretKey};
use crate::errors::PagedbError;
use crate::options::OpenOptions;
use crate::pager::anchor::HeaderCursor;
use crate::pager::{Pager, PagerConfig};
use crate::vfs::Vfs;
use crate::{RealmId, Result};

use super::super::super::mode::DbMode;
use super::super::super::policy::ReaderStallPolicy;
use super::super::core::{Db, ReaderSnapshot, WriterState};
use super::super::reader_table::{ReaderPin, ReaderTableRole};
use super::header_select::{admit_header, select_header};
use super::recovery::recover_open_state;

#[cfg(test)]
#[path = "capability_tests.rs"]
mod capability_tests;

impl<V: Vfs + Clone> Db<V> {
    /// Like `open_existing` but with explicit memory budgets. Test-only, for
    /// the same reason.
    #[cfg(test)]
    pub(crate) async fn open_existing_with_options(
        vfs: V,
        kek: impl Into<SecretKey>,
        page_size: usize,
        realm: RealmId,
        options: OpenOptions,
    ) -> Result<Self> {
        let kek = kek.into();
        Self::open_existing_inner_with_counterpart(
            vfs,
            kek,
            None,
            page_size,
            realm,
            options,
            DbMode::Standalone,
        )
        .await
    }

    /// Reopen an existing database: reads and verifies both A/B header slots,
    /// picks the active one, recovers the nonce generator, and restores catalog
    /// state.
    ///
    /// Compiled only for the crate's own tests. It takes no sentinel, so a
    /// handle from here would let a second writer attach to a live store —
    /// safe in a single-threaded fixture, never safe to publish. Embedders
    /// reopen through [`Db::open`].
    #[cfg(test)]
    pub(crate) async fn open_existing(
        vfs: V,
        kek: impl Into<SecretKey>,
        page_size: usize,
        realm: RealmId,
    ) -> Result<Self> {
        let kek = kek.into();
        Self::open_existing_inner_with_counterpart(
            vfs,
            kek,
            None,
            page_size,
            realm,
            OpenOptions::default(),
            DbMode::Standalone,
        )
        .await
    }

    /// Explicitly resume an interrupted KEK-changing rekey. `primary_kek` is
    /// the normal caller key; `counterpart_kek` proves the other durable epoch.
    ///
    /// The handle is a Standalone writer, opened like [`Db::open`]. It holds
    /// the writer sentinel and refuses a restored directory. Unlike
    /// `Db::open`, a missing store reports `NotFound` since no interrupted
    /// rekey exists to resume.
    pub async fn open_existing_with_counterpart_kek(
        vfs: V,
        primary_kek: impl Into<SecretKey>,
        counterpart_kek: impl Into<SecretKey>,
        page_size: usize,
        realm: RealmId,
        options: OpenOptions,
    ) -> Result<Self> {
        let primary_kek = primary_kek.into();
        let counterpart_kek = counterpart_kek.into();
        Self::open_with_mode(
            vfs,
            primary_kek,
            Some(counterpart_kek),
            page_size,
            realm,
            options,
            DbMode::Standalone,
        )
        .await
    }

    #[allow(clippy::too_many_lines)]
    pub(in crate::txn::db) async fn open_existing_inner_with_counterpart(
        vfs: V,
        kek: SecretKey,
        counterpart_kek: Option<SecretKey>,
        page_size: usize,
        realm: RealmId,
        options: OpenOptions,
        mode: DbMode,
    ) -> Result<Self> {
        let main_db_path = "/main.db".to_string();
        let capabilities = mode.open_capabilities();
        let file_mode = capabilities.main_db_open_mode();
        let read_only = capabilities.read_only_file_access();
        let mut f = vfs.open(&main_db_path, file_mode).await?;
        let (mut fields, mut active_slot, mut header_uses_primary) =
            select_header(&mut f, &kek, counterpart_kek.as_ref(), page_size).await?;
        admit_header(&fields, realm, capabilities)?;
        check_main_file_len(&mut f, &fields, page_size).await?;

        // An observer shares the store with a writer, so it pins its commit in
        // the reader table. It claims a slot only after every refusal above,
        // so a refused open writes nothing. The slot reads as pending until
        // the header read below has chosen the commit. A writer reuses no free
        // page while a slot is pending.
        let reader_pin = if capabilities.pins_in_reader_table() {
            let pin = ReaderPin::claim(&vfs).await?;
            (fields, active_slot, header_uses_primary) =
                select_header(&mut f, &kek, counterpart_kek.as_ref(), page_size).await?;
            admit_header(&fields, realm, capabilities)?;
            check_main_file_len(&mut f, &fields, page_size).await?;
            pin.publish(fields.commit_id).await?;
            Some(pin)
        } else {
            None
        };
        // An observer keeps this handle as its pager's main handle. Its pages
        // then come from the file its header came from, even after a writer
        // renames another image over `main.db`.
        let header_file = capabilities.pins_in_reader_table().then_some(f);

        let cipher_id = CipherId::from_byte(fields.cipher_id)?;
        let mk_epoch = fields.mk_epoch;
        let file_id = fields.file_id;
        let kek_salt = fields.kek_salt;
        let header_kek = if header_uses_primary {
            &kek
        } else {
            counterpart_kek.as_ref().ok_or_else(|| {
                PagedbError::structural_header_invalid("main.db", "counterpart_kek_unavailable")
            })?
        };
        let mk = derive_mk(header_kek.as_bytes(), &kek_salt, mk_epoch)?;
        let hk = derive_hk(&mk)?;

        let cfg = PagerConfig {
            page_size,
            buffer_pool_pages: options.buffer_pool_pages,
            segment_cache_pages: options.segment_cache_pages,
            cipher_id,
            mk_epoch,
            main_db_file_id: file_id,
            main_db_path: main_db_path.clone(),
            anchor_budget: options.anchor_budget,
            dek_lru_capacity: 256,
            // Retrying a failed read absorbs a torn read from a concurrent
            // writer. Only an Observer shares the file with a writer. Every
            // other mode reports the first failure as corruption.
            observer_retry_count: if capabilities.allows_observer_retry() {
                options.observer_retry_count
            } else {
                0
            },
            metrics_enabled: options.metrics_enabled,
            secure_delete: options.secure_delete,
        };
        let vfs_arc = Arc::new(vfs);
        let pager = Pager::open(V::clone(&*vfs_arc), mk, cfg).await?;
        if read_only {
            pager.set_read_only();
        }
        pager.recover_main_nonce(fields.counter_anchor);
        // Before open recovery, so every seal of this handle uses the prefix.
        if capabilities.seals_under_a_local_nonce_prefix() {
            pager.use_local_nonce_prefix()?;
        }

        let catalog_root_page_id = {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&fields.catalog_root[..8]);
            u64::from_le_bytes(bytes)
        };
        let catalog_root_txn_id = {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&fields.catalog_root[8..]);
            u64::from_le_bytes(bytes)
        };
        let latest_commit = fields.commit_id.0;
        pager.note_published_commit(latest_commit);
        if let Some(file) = header_file {
            pager.adopt_main_handle(file).await;
        }
        let writer = WriterState {
            root_page_id: fields.active_root_page_id,
            next_page_id: fields.next_page_id,
            latest_commit_id: latest_commit,
            catalog_root_page_id,
            catalog_root_txn_id,
            free_list_root_page_id: super::super::core::decode_free_list_root(
                &fields.free_list_root,
            ),
            // Recovery counts the chain once it has settled the free-list root.
            free_list_entries: None,
            commit_history_root_page_id: fields.commit_history_root_page_id,
            commit_history_root_version: fields.commit_history_root_version,
            commit_history_count: None,
            pending_apply_journal_id: crate::recovery::journal::decode_journal_id(
                fields.apply_journal_root_page_id,
                fields.apply_journal_root_version,
            ),
            restore_mode: fields.restore_mode,
            commit_retain_policy_tag: fields.commit_retain_policy_tag,
            commit_retain_policy_value: fields.commit_retain_policy_value,
        };

        // The slot just selected is where the A/B protocol resumes. Binding it to
        // the pager is what lets a long nonce run refresh the anchor in place
        // without a commit.
        let hk = Arc::new(parking_lot::RwLock::new(hk));
        pager.bind_live_header(
            hk.clone(),
            HeaderCursor {
                slot: active_slot,
                seq: fields.seq,
            },
        );

        let mut db = Self {
            pager: Arc::new(pager),
            realm_id: realm,
            page_size,
            hk,
            main_db_path,
            vfs: vfs_arc,
            writer: Arc::new(AsyncMutex::new(writer)),
            #[cfg(not(target_arch = "wasm32"))]
            apply_gate: AsyncMutex::new(()),
            visibility_gate: tokio::sync::RwLock::new(()),
            tracked_readers: parking_lot::Mutex::new(Vec::new()),
            readers_drained: tokio::sync::Notify::new(),
            reader_seq: AtomicU64::new(0),
            stall_policy: parking_lot::Mutex::new(ReaderStallPolicy::default()),
            cipher_id,
            format_version: fields.format_version,
            header_flags: fields.flags,
            #[cfg(not(target_arch = "wasm32"))]
            first_apply_unstamped: std::sync::atomic::AtomicBool::new(
                fields.restore_mode == super::super::restore_mode::STANDALONE,
            ),
            mk_epoch: AtomicU64::new(mk_epoch),
            file_id,
            kek_salt,
            pending_tombstones: parking_lot::Mutex::new(Vec::new()),
            pending_key_retirements: parking_lot::Mutex::new(Vec::new()),
            options,
            mmap_bytes_in_use: Arc::new(AtomicU64::new(0)),
            spill_bytes_in_use: AtomicU64::new(0),
            txn_seq: AtomicU64::new(0),
            spill_epoch: crate::crypto::random::spill_epoch()?,
            orphaned_spill_paths: parking_lot::Mutex::new(Vec::new()),
            mode,
            aborted_readers: parking_lot::Mutex::new(std::collections::HashSet::new()),
            any_reader_aborted: std::sync::atomic::AtomicBool::new(false),
            sentinel_locks: Vec::new(),
            // Direct callers of `open_existing`/`open_existing_with_options`
            // bypass locking on purpose (they're meant to be reached through
            // `Db::open`, which locks and then overwrites both fields on the
            // returned handle). See the `lock_required` field doc.
            lock_required: false,
            snapshot: Arc::new(parking_lot::RwLock::new(ReaderSnapshot {
                commit_id: latest_commit,
                root_page_id: fields.active_root_page_id,
                next_page_id: fields.next_page_id,
                catalog_root_page_id,
                free_list_root_page_id: super::super::core::decode_free_list_root(
                    &fields.free_list_root,
                ),
                free_list_entries: None,
                commit_history_root_page_id: fields.commit_history_root_page_id,
                history_rows_abandoned:
                    super::super::catalog::history_policy::history_rows_abandoned(
                        fields.commit_retain_policy_tag,
                        fields.commit_history_root_page_id,
                    ),
            })),
            poisoned_commit: parking_lot::Mutex::new(None),
            free_page_cache: Arc::new(parking_lot::Mutex::new(Vec::new())),
            free_page_consumed: crate::btree::ConsumedPages::new(),
            // Set below, once the handle exists.
            reader_table: ReaderTableRole::Detached,
            #[cfg(test)]
            visibility_test_hook: parking_lot::Mutex::new(None),
            compaction_segment_cursor: parking_lot::Mutex::new(None),
            #[cfg(test)]
            retirement_defer_hook: parking_lot::Mutex::new(None),
            #[cfg(test)]
            rekey_test_fault: parking_lot::Mutex::new(None),
        };

        // A writer joins the reader table before recovery, which can wipe a
        // replaced image an observer still reads.
        if let Some(pin) = reader_pin {
            db.reader_table = ReaderTableRole::Observer(pin);
        } else if capabilities.scans_reader_table() {
            db.join_reader_table_as_writer().await?;
        }
        recover_open_state(&db, &kek, counterpart_kek.as_ref(), &fields).await?;
        Ok(db)
    }
}

/// Verify that `main.db` is at least large enough to hold at least one header
/// slot and every non-zero structural root page named in `fields` (ignoring
/// `u64::MAX` / `PAGE_NONE` unset sentinels).
///
/// Brand-new stores record `next_page_id: 4` while writing only header pages 0
/// and 1, so `next_page_id` is deliberately not used as the floor. A store
/// whose slot B was truncated can still open through surviving slot A.
async fn check_main_file_len<F: crate::vfs::VfsFile>(
    file: &mut F,
    fields: &crate::pager::structural_header::MainDbHeaderFields,
    page_size: usize,
) -> Result<()> {
    let mut catalog_root_bytes = [0u8; 8];
    catalog_root_bytes.copy_from_slice(&fields.catalog_root[..8]);
    let catalog_root_page_id = u64::from_le_bytes(catalog_root_bytes);
    let free_list_root_page_id = super::super::core::decode_free_list_root(&fields.free_list_root);
    let max_nonzero_root = [
        fields.active_root_page_id,
        catalog_root_page_id,
        fields.commit_history_root_page_id,
        free_list_root_page_id,
    ]
    .into_iter()
    .filter(|&page_id| page_id != 0 && page_id != u64::MAX)
    .max()
    .unwrap_or(0);
    let min_pages = if max_nonzero_root == 0 {
        1
    } else {
        max_nonzero_root.saturating_add(1).max(1)
    };
    let expected_min_len = min_pages.saturating_mul(page_size as u64);
    let actual_len = file.len().await?;
    if actual_len < expected_min_len {
        return Err(PagedbError::corruption(
            crate::errors::CorruptionDetail::FileTruncated {
                file: "main.db",
                actual_len,
                expected_min_len,
            },
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pager::format::structural_header::{MAC_LEN, mac_hk};
    use crate::pager::header::read_header_slot;
    use crate::vfs::VfsFile;
    use crate::vfs::memory::MemVfs;
    use crate::vfs::types::OpenMode;

    const KEK: [u8; 32] = [0x3c; 32];
    const REALM: RealmId = RealmId::new([0x3c; 16]);
    const PAGE_SIZE: usize = 4096;

    #[tokio::test(flavor = "current_thread")]
    async fn unknown_capability_survives_ab_slot_selection() {
        let vfs = MemVfs::new();
        {
            let db = Db::open_internal(vfs.clone(), KEK, PAGE_SIZE, REALM)
                .await
                .unwrap();
            let mut write = db.begin_write().await.unwrap();
            write.put(b"k", b"v").await.unwrap();
            let seg = db
                .create_segment(REALM, crate::catalog::codec::SegmentKind::Unspecified)
                .await
                .unwrap();
            let meta = seg.seal().await.unwrap();
            write.link_segment("catalog-fixture", &meta).await.unwrap();
            write.commit().await.unwrap();
        }

        // Turn every valid slot into an authentic header from a newer build.
        // If this touched only one slot, open could correctly fall back to the
        // older slot, which would not exercise the A/B error propagation.
        let mut resealed = 0;
        for slot in 0u64..2 {
            let mut file = vfs.open("/main.db", OpenMode::ReadWrite).await.unwrap();
            let mut buf = vec![0u8; PAGE_SIZE];
            let offset = slot * PAGE_SIZE as u64;
            let _ = read_header_slot(&mut file, offset, &mut buf).await.unwrap();

            let mut salt = [0u8; 16];
            salt.copy_from_slice(&buf[32..48]);
            let epoch = u64::from_le_bytes(buf[48..56].try_into().unwrap());
            let Ok(mk) = derive_mk(&KEK, &salt, epoch) else {
                continue;
            };
            let hk = derive_hk(&mk).unwrap();
            if crate::pager::format::structural_header::decode_main_db_header(&buf, &hk, PAGE_SIZE)
                .is_err()
            {
                continue;
            }

            buf[12..16].copy_from_slice(&(1u32 << 7).to_le_bytes());
            let end = PAGE_SIZE - MAC_LEN;
            let mac = mac_hk(&hk, &buf[..end]).unwrap();
            buf[end..].copy_from_slice(&mac);
            let mut file = vfs.open("/main.db", OpenMode::ReadWrite).await.unwrap();
            file.write_at(offset, &buf).await.unwrap();
            file.sync().await.unwrap();
            resealed += 1;
        }
        assert_eq!(
            resealed, 2,
            "the fixture must carry two valid slots before both are upgraded"
        );

        match Db::open_existing(vfs, KEK, PAGE_SIZE, REALM).await {
            Err(PagedbError::HeaderCapabilityUnsupported { unknown_flags }) => {
                assert_eq!(unknown_flags, 1 << 7);
            }
            other => panic!(
                "newer-store capability must survive A/B selection, got {:?}",
                other.map(|_| "opened")
            ),
        }
    }

    async fn read_main_bytes(vfs: &MemVfs) -> Vec<u8> {
        let mut file = vfs.open("/main.db", OpenMode::Read).await.unwrap();
        let len = usize::try_from(file.len().await.unwrap()).unwrap();
        let mut bytes = vec![0u8; len];
        crate::vfs::traits::read_exact_at(&mut file, 0, &mut bytes)
            .await
            .unwrap();
        bytes
    }

    #[tokio::test(flavor = "current_thread")]
    async fn truncated_main_db_reports_corruption_not_key_mismatch() {
        let vfs = MemVfs::new();
        {
            let db = Db::open_internal(vfs.clone(), KEK, PAGE_SIZE, REALM)
                .await
                .unwrap();
            let mut write = db.begin_write().await.unwrap();
            for i in 0u32..200 {
                write
                    .put(format!("k{i:04}").as_bytes(), b"value-payload")
                    .await
                    .unwrap();
            }
            write.commit().await.unwrap();
        }
        let original_len = {
            let file = vfs.open("/main.db", OpenMode::Read).await.unwrap();
            file.len().await.unwrap()
        };

        // Cut inside slot A header (e.g., 3340 bytes) — must report Corruption, not KeyMismatch.
        for cut in [3340u64, 8192u64, original_len / 2] {
            let raw = read_main_bytes(&vfs).await;
            let case_vfs = MemVfs::new();
            {
                let mut f = case_vfs
                    .open("/main.db", OpenMode::CreateNew)
                    .await
                    .unwrap();
                let end = usize::try_from(cut).unwrap().min(raw.len());
                f.write_at(0, &raw[..end]).await.unwrap();
                f.sync().await.unwrap();
            }
            let before_len = {
                let f = case_vfs.open("/main.db", OpenMode::Read).await.unwrap();
                f.len().await.unwrap()
            };
            match Db::open_existing(case_vfs.clone(), KEK, PAGE_SIZE, REALM).await {
                Err(PagedbError::Corruption(_)) => {}
                other => panic!(
                    "cut={cut} must report Corruption, got {:?}",
                    other.map(|_| "opened")
                ),
            }
            let after_len = {
                let f = case_vfs.open("/main.db", OpenMode::Read).await.unwrap();
                f.len().await.unwrap()
            };
            assert_eq!(after_len, before_len, "failed open must not grow main.db");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn single_truncated_slot_still_opens_via_surviving_slot() {
        let vfs = MemVfs::new();
        {
            let db = Db::open_internal(vfs.clone(), KEK, PAGE_SIZE, REALM)
                .await
                .unwrap();
            let mut write = db.begin_write().await.unwrap();
            write.put(b"k", b"v").await.unwrap();
            let seg = db
                .create_segment(REALM, crate::catalog::codec::SegmentKind::Unspecified)
                .await
                .unwrap();
            let meta = seg.seal().await.unwrap();
            write.link_segment("catalog-fixture", &meta).await.unwrap();
            write.commit().await.unwrap();
        }
        // Only test header-only truncation tolerance when slot B is absent (fresh store).
        let fresh = MemVfs::new();
        {
            let _db = Db::open_internal(fresh.clone(), KEK, PAGE_SIZE, REALM)
                .await
                .unwrap();
        }
        let raw = read_main_bytes(&fresh).await;
        let cut = PAGE_SIZE + 512;
        {
            let mut f = fresh.open("/main.db", OpenMode::ReadWrite).await.unwrap();
            f.set_len(cut as u64).await.unwrap();
            f.write_at(0, &raw[..cut]).await.unwrap();
            f.sync().await.unwrap();
        }
        assert!(
            Db::open_existing(fresh, KEK, PAGE_SIZE, REALM)
                .await
                .is_ok()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn v0_1_framed_root_page_reports_format_version_unsupported() {
        use crate::crypto::Cipher;
        use crate::crypto::aad::MAIN_DB_SEGMENT_ID;
        use crate::crypto::kdf::derive_dek;
        use crate::crypto::nonce::Nonce;
        use crate::pager::format::page_kind::PageKind;

        let vfs = MemVfs::new();
        let (root_page_id, file_id, mk_epoch, cipher_id) = {
            let db = Db::open_internal(vfs.clone(), KEK, PAGE_SIZE, REALM)
                .await
                .unwrap();
            let mut write = db.begin_write().await.unwrap();
            write.put(b"k", b"v").await.unwrap();
            let seg = db
                .create_segment(REALM, crate::catalog::codec::SegmentKind::Unspecified)
                .await
                .unwrap();
            let meta = seg.seal().await.unwrap();
            write.link_segment("catalog-fixture", &meta).await.unwrap();
            write.commit().await.unwrap();
            let state = db.writer.lock().await;
            (
                state.catalog_root_page_id,
                db.file_id,
                db.mk_epoch.load(std::sync::atomic::Ordering::Relaxed),
                db.cipher_id,
            )
        };
        assert_ne!(root_page_id, 0);
        // Extract kek_salt from slot A/B.
        let mut f = vfs.open("/main.db", OpenMode::Read).await.unwrap();
        let mut slot = vec![0u8; PAGE_SIZE];
        let _ = read_header_slot(&mut f, 0, &mut slot).await.unwrap();
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&slot[32..48]);
        let mk = derive_mk(&KEK, &salt, mk_epoch).unwrap();
        let dek = derive_dek(&mk, REALM, &file_id).unwrap();
        let cipher = match cipher_id {
            CipherId::Aes256Gcm => Cipher::new_aes_gcm(&dek),
            CipherId::ChaCha20Poly1305 => Cipher::new_chacha20(&dek),
            CipherId::PlaintextMac => {
                let ik = crate::crypto::kdf::derive_ik(&mk, REALM, &file_id).unwrap();
                Cipher::new_plaintext_mac(ik)
            }
        };
        // Rewrite catalog root page in v0.1.0 24-byte header + 50-byte AAD format.
        let mut page = vec![0u8; PAGE_SIZE];
        let mut aad50 = [0u8; 50];
        aad50[0] = cipher.id().as_byte();
        aad50[1] = PageKind::BTreeLeaf.as_byte();
        aad50[2..10].copy_from_slice(&mk_epoch.to_le_bytes());
        aad50[10..18].copy_from_slice(&root_page_id.to_le_bytes());
        aad50[18..34].copy_from_slice(&REALM.0);
        aad50[34..50].copy_from_slice(&MAIN_DB_SEGMENT_ID);
        let nonce = Nonce::from_parts([0x11; 6], 1);
        let body_end = PAGE_SIZE - 16;
        let tag = cipher
            .encrypt_raw_aad(&nonce, &aad50, &mut page[24..body_end])
            .unwrap();
        page[body_end..].copy_from_slice(&tag);
        page[0] = cipher.id().as_byte();
        page[1] = PageKind::BTreeLeaf.as_byte();
        page[4..12].copy_from_slice(&mk_epoch.to_le_bytes());
        page[12..24].copy_from_slice(nonce.as_bytes());
        {
            let mut wf = vfs.open("/main.db", OpenMode::ReadWrite).await.unwrap();
            wf.write_at(root_page_id * PAGE_SIZE as u64, &page)
                .await
                .unwrap();
            wf.sync().await.unwrap();
        }
        let before = read_main_bytes(&vfs).await;
        match Db::open_existing(vfs.clone(), KEK, PAGE_SIZE, REALM).await {
            Err(PagedbError::FormatVersionUnsupported {
                stored: 1,
                supported: 1,
            }) => {}
            other => panic!(
                "v0.1.x root page must report FormatVersionUnsupported, got {:?}",
                other.map(|_| "opened")
            ),
        }
        assert_eq!(read_main_bytes(&vfs).await, before);
    }
}

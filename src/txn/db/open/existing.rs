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
            read_header_slot(&mut file, offset, &mut buf).await.unwrap();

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
}

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::crypto::CipherId;
use crate::crypto::kdf::{derive_hk, derive_mk};
use crate::crypto::keys::DerivedKey;
use crate::options::{OpenOptions, RetainPolicy};
use crate::pager::core::{Pager, PagerConfig};
use crate::pager::format::data_page::ENVELOPE_OVERHEAD;
use crate::pager::format::page_kind::PageKind;
use crate::pager::format::structural_header::MainDbHeaderFields;
use crate::pager::header::{
    ActiveSlot, bootstrap_header, commit_header, commit_header_on, open_header,
};
use crate::recovery::deep_walk::run_deep_walk;
use crate::vfs::memory::{MemFile, MemLockHandle, MemVfs};
use crate::vfs::{OpenMode, ReadReq, Vfs, VfsFile, WriteReq};
use crate::{CommitId, Db, PagedbError, RealmId, Result};

const PAGE: usize = 4096;
const KEK: [u8; 32] = [0x4D; 32];
const REALM: RealmId = RealmId::new([0x42; 16]);

#[derive(Default)]
struct IoCounts {
    main_opens: AtomicUsize,
    syncs: AtomicUsize,
    sync_datas: AtomicUsize,
    fail_next_sync: AtomicBool,
}

#[derive(Clone, Default)]
struct CountingVfs {
    inner: MemVfs,
    counts: Arc<IoCounts>,
}

impl CountingVfs {
    fn new() -> Self {
        Self::default()
    }

    fn reset(&self) {
        self.counts.main_opens.store(0, Ordering::SeqCst);
        self.counts.syncs.store(0, Ordering::SeqCst);
        self.counts.sync_datas.store(0, Ordering::SeqCst);
    }

    fn fail_next_sync(&self) {
        self.counts.fail_next_sync.store(true, Ordering::SeqCst);
    }

    fn main_opens(&self) -> usize {
        self.counts.main_opens.load(Ordering::SeqCst)
    }

    fn syncs(&self) -> usize {
        self.counts.syncs.load(Ordering::SeqCst)
    }

    fn sync_datas(&self) -> usize {
        self.counts.sync_datas.load(Ordering::SeqCst)
    }
}

struct CountingFile {
    inner: MemFile,
    is_main_db: bool,
    counts: Arc<IoCounts>,
}

impl Vfs for CountingVfs {
    type File = CountingFile;
    type LockHandle = MemLockHandle;

    async fn open(&self, path: &str, mode: OpenMode) -> Result<Self::File> {
        let is_main_db = path.trim_matches('/') == "main.db";
        if is_main_db {
            self.counts.main_opens.fetch_add(1, Ordering::SeqCst);
        }
        let inner = self.inner.open(path, mode).await?;
        Ok(CountingFile {
            inner,
            is_main_db,
            counts: Arc::clone(&self.counts),
        })
    }

    async fn remove(&self, path: &str) -> Result<()> {
        self.inner.remove(path).await
    }

    async fn hard_link(&self, from: &str, to: &str) -> Result<()> {
        self.inner.hard_link(from, to).await
    }

    async fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.inner.rename(from, to).await
    }

    async fn list_dir(&self, path: &str) -> Result<Vec<String>> {
        self.inner.list_dir(path).await
    }

    async fn mkdir_all(&self, path: &str) -> Result<()> {
        self.inner.mkdir_all(path).await
    }

    async fn sync_dir(&self, path: &str) -> Result<()> {
        self.inner.sync_dir(path).await
    }

    async fn lock_exclusive(&self, path: &str) -> Result<Self::LockHandle> {
        self.inner.lock_exclusive(path).await
    }

    async fn lock_shared(&self, path: &str) -> Result<Self::LockHandle> {
        self.inner.lock_shared(path).await
    }

    fn root_path(&self) -> Option<&Path> {
        self.inner.root_path()
    }
}

impl VfsFile for CountingFile {
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.inner.read_at(offset, buf).await
    }

    async fn read_at_vectored(&self, reqs: &mut [ReadReq<'_>]) -> Result<()> {
        self.inner.read_at_vectored(reqs).await
    }

    async fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<usize> {
        self.inner.write_at(offset, buf).await
    }

    async fn write_at_vectored(&mut self, reqs: &[WriteReq<'_>]) -> Result<()> {
        self.inner.write_at_vectored(reqs).await
    }

    async fn sync(&mut self) -> Result<()> {
        if self.is_main_db {
            self.counts.syncs.fetch_add(1, Ordering::SeqCst);
            if self.counts.fail_next_sync.swap(false, Ordering::SeqCst) {
                return Err(PagedbError::Io(std::io::Error::other(
                    "injected sync failure",
                )));
            }
        }
        self.inner.sync().await
    }

    async fn sync_data(&mut self) -> Result<()> {
        if self.is_main_db {
            self.counts.sync_datas.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.sync_data().await
    }

    async fn truncate(&mut self, len: u64) -> Result<()> {
        self.inner.truncate(len).await
    }

    async fn set_len(&mut self, len: u64) -> Result<()> {
        self.inner.set_len(len).await
    }

    async fn len(&self) -> Result<u64> {
        self.inner.len().await
    }

    async fn is_empty(&self) -> Result<bool> {
        self.inner.is_empty().await
    }

    fn supports_direct_io(&self) -> bool {
        self.inner.supports_direct_io()
    }
}

fn sample_header(seq: u64) -> MainDbHeaderFields {
    MainDbHeaderFields {
        format_version: crate::pager::format::structural_header::MAIN_FORMAT_VERSION,
        cipher_id: 1,
        page_size_log2: 12,
        flags: 0,
        file_id: [0xAB; 16],
        kek_salt: [0xCD; 16],
        mk_epoch: 0,
        seq,
        active_root_page_id: 4,
        active_root_txn_id: 1,
        counter_anchor: 0,
        commit_id: CommitId::new(seq),
        free_list_root: [0; 16],
        catalog_root: [0; 16],
        apply_journal_root_page_id: 0,
        apply_journal_root_version: 0,
        commit_history_root_page_id: 0,
        commit_history_root_version: 0,
        restore_mode: 0,
        next_page_id: 4,
        commit_retain_policy_tag: 0,
        commit_retain_policy_value: 1024,
        realm_id: REALM,
    }
}

fn test_hk() -> DerivedKey {
    let mk = derive_mk(&[7u8; 32], &[0u8; 16], 0).unwrap();
    derive_hk(&mk).unwrap()
}

async fn open_test_pager(vfs: CountingVfs) -> Pager<CountingVfs> {
    let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
    let cfg = PagerConfig {
        page_size: PAGE,
        buffer_pool_pages: 4,
        segment_cache_pages: 4,
        cipher_id: CipherId::Aes256Gcm,
        mk_epoch: 0,
        main_db_file_id: [0xAB; 16],
        main_db_path: "/main.db".into(),
        anchor_budget: 1_000_000,
        dek_lru_capacity: 16,
        observer_retry_count: 0,
        metrics_enabled: true,
        secure_delete: false,
    };
    Pager::open(vfs, mk, cfg).await.unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn commit_header_and_commit_header_on_use_sync_data() {
    let vfs = CountingVfs::new();
    let hk = test_hk();
    bootstrap_header(&vfs, "/main.db", &hk, &sample_header(1), PAGE)
        .await
        .unwrap();
    assert_eq!(vfs.main_opens(), 1);
    assert_eq!(vfs.syncs(), 1);
    assert_eq!(vfs.sync_datas(), 0);

    vfs.reset();
    let slot = commit_header(
        &vfs,
        "/main.db",
        &hk,
        &sample_header(2),
        ActiveSlot::A,
        PAGE,
    )
    .await
    .unwrap();
    assert_eq!(slot, ActiveSlot::B);
    assert_eq!(vfs.main_opens(), 1);
    assert_eq!(vfs.syncs(), 0);
    assert_eq!(vfs.sync_datas(), 1);

    let mut file = vfs.open("/main.db", OpenMode::ReadWrite).await.unwrap();
    vfs.reset();
    let slot = commit_header_on(&mut file, &hk, &sample_header(3), slot, PAGE)
        .await
        .unwrap();
    assert_eq!(slot, ActiveSlot::A);
    let slot = commit_header_on(&mut file, &hk, &sample_header(4), slot, PAGE)
        .await
        .unwrap();
    assert_eq!(slot, ActiveSlot::B);
    assert_eq!(vfs.main_opens(), 0);
    assert_eq!(vfs.syncs(), 0);
    assert_eq!(vfs.sync_datas(), 2);
    drop(file);

    let (got, active) = open_header(&vfs, "/main.db", &hk, PAGE).await.unwrap();
    assert_eq!(got.seq, 4);
    assert_eq!(active, ActiveSlot::B);
}

#[tokio::test(flavor = "current_thread")]
async fn flush_file_uses_sync_on_growth_and_sync_data_on_overwrite() {
    let vfs = CountingVfs::new();
    let hk = test_hk();
    bootstrap_header(&vfs, "/main.db", &hk, &sample_header(1), PAGE)
        .await
        .unwrap();
    let pager = open_test_pager(vfs.clone()).await;
    vfs.reset();

    let body_a = vec![0x11u8; PAGE - ENVELOPE_OVERHEAD];
    let body_b = vec![0x22u8; PAGE - ENVELOPE_OVERHEAD];
    let body_c = vec![0x33u8; PAGE - ENVELOPE_OVERHEAD];

    // Extend main.db from 2 pages to 5 pages (page 4).
    pager
        .write_main_page(4, REALM, PageKind::BTreeLeaf, &body_a)
        .await
        .unwrap();
    pager.flush_main(REALM).await.unwrap();
    assert_eq!(vfs.main_opens(), 1);
    assert_eq!(vfs.syncs(), 1);
    assert_eq!(vfs.sync_datas(), 0);

    // Overwrite page 4 within already-synced size: reuses handle and calls sync_data.
    vfs.reset();
    pager
        .write_main_page(4, REALM, PageKind::BTreeLeaf, &body_b)
        .await
        .unwrap();
    pager.flush_main(REALM).await.unwrap();
    assert_eq!(vfs.main_opens(), 0);
    assert_eq!(vfs.syncs(), 0);
    assert_eq!(vfs.sync_datas(), 1);

    // Extend past 5 pages to 7 pages (page 6): must call full sync again.
    vfs.reset();
    pager
        .write_main_page(6, REALM, PageKind::BTreeLeaf, &body_c)
        .await
        .unwrap();
    pager.flush_main(REALM).await.unwrap();
    assert_eq!(vfs.main_opens(), 0);
    assert_eq!(vfs.syncs(), 1);
    assert_eq!(vfs.sync_datas(), 0);

    // Write page 5 (inside 7 pages): non-extending, so sync_data suffices.
    vfs.reset();
    pager
        .write_main_page(5, REALM, PageKind::BTreeLeaf, &body_a)
        .await
        .unwrap();
    pager.flush_main(REALM).await.unwrap();
    assert_eq!(vfs.main_opens(), 0);
    assert_eq!(vfs.syncs(), 0);
    assert_eq!(vfs.sync_datas(), 1);

    pager.evict_clean_main_pages().unwrap();
    assert_eq!(
        pager
            .read_main_page(4, REALM, PageKind::BTreeLeaf)
            .await
            .unwrap()
            .body()[..8],
        body_b[..8]
    );
    assert_eq!(
        pager
            .read_main_page(5, REALM, PageKind::BTreeLeaf)
            .await
            .unwrap()
            .body()[..8],
        body_a[..8]
    );
    assert_eq!(
        pager
            .read_main_page(6, REALM, PageKind::BTreeLeaf)
            .await
            .unwrap()
            .body()[..8],
        body_c[..8]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn failed_extending_flush_sync_preserves_prior_synced_size() {
    let vfs = CountingVfs::new();
    let hk = test_hk();
    bootstrap_header(&vfs, "/main.db", &hk, &sample_header(1), PAGE)
        .await
        .unwrap();
    let pager = open_test_pager(vfs.clone()).await;
    vfs.reset();

    let body = vec![0x44u8; PAGE - ENVELOPE_OVERHEAD];
    pager
        .write_main_page(5, REALM, PageKind::BTreeLeaf, &body)
        .await
        .unwrap();
    vfs.fail_next_sync();
    assert!(pager.flush_main(REALM).await.is_err());
    assert_eq!(vfs.syncs(), 1);
    assert_eq!(vfs.sync_datas(), 0);

    // Page 5 is still marked dirty and the prior sync failed, so synced_len
    // must remain at 2 pages and the retry must still run a full sync.
    vfs.reset();
    pager.flush_main(REALM).await.unwrap();
    assert_eq!(vfs.main_opens(), 0);
    assert_eq!(vfs.syncs(), 1);
    assert_eq!(vfs.sync_datas(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn steady_state_db_commits_reuse_main_handle_and_reopen_roundtrips() {
    let vfs = CountingVfs::new();
    let options = OpenOptions::default().with_commit_history_retain(RetainPolicy::Disabled);
    let db = Db::open(vfs.clone(), KEK, PAGE, REALM, options.clone())
        .await
        .unwrap();

    // Warm up free-list recycling so steady-state updates reuse existing pages.
    for round in 0..4u32 {
        let mut txn = db.begin_write().await.unwrap();
        let val = format!("warmup-{round:04}");
        txn.put(b"hot-key", val.as_bytes()).await.unwrap();
        txn.commit().await.unwrap();
    }

    for round in 0..5u32 {
        vfs.reset();
        let mut txn = db.begin_write().await.unwrap();
        let val = format!("steady-{round:04}");
        txn.put(b"hot-key", val.as_bytes()).await.unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            vfs.main_opens(),
            0,
            "round {round}: steady-state commit must not reopen main.db"
        );
        assert_eq!(
            vfs.syncs(),
            0,
            "round {round}: non-extending commit must not run full fsync"
        );
        assert_eq!(
            vfs.sync_datas(),
            2,
            "round {round}: flush + header swap must run two sync_data calls"
        );
    }
    let committed = db.latest_commit();
    drop(db);

    let reopened = Db::open(vfs.clone(), KEK, PAGE, REALM, options)
        .await
        .unwrap();
    assert_eq!(reopened.latest_commit(), committed);
    {
        let reader = reopened.begin_read().await.unwrap();
        assert_eq!(
            reader.get(b"hot-key").await.unwrap().as_deref(),
            Some(b"steady-0004".as_slice())
        );
    }

    // First write after reopen refreshes the nonce anchor, flushes, and swaps
    // the header without extra opens or full fsyncs on fixed-size overwrites.
    vfs.reset();
    {
        let mut txn = reopened.begin_write().await.unwrap();
        txn.put(b"hot-key", b"post-reopen-1").await.unwrap();
        txn.commit().await.unwrap();
    }
    assert_eq!(vfs.main_opens(), 0);
    assert_eq!(vfs.syncs(), 0);
    assert_eq!(vfs.sync_datas(), 3);

    // Second write after reopen runs with zero opens and zero full fsyncs.
    vfs.reset();
    {
        let mut txn = reopened.begin_write().await.unwrap();
        txn.put(b"hot-key", b"post-reopen-2").await.unwrap();
        txn.commit().await.unwrap();
    }
    assert_eq!(vfs.main_opens(), 0);
    assert_eq!(vfs.syncs(), 0);
    assert_eq!(vfs.sync_datas(), 2);
    drop(reopened);

    let verified = Db::open_existing(vfs, KEK, PAGE, REALM).await.unwrap();
    {
        let reader = verified.begin_read().await.unwrap();
        assert_eq!(
            reader.get(b"hot-key").await.unwrap().as_deref(),
            Some(b"post-reopen-2".as_slice())
        );
    }
    let report = run_deep_walk(&verified).await.unwrap();
    assert!(report.is_clean(), "reopened deep walk: {report:?}");
}

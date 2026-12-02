//! Integration tests for snapshot_to / restore_from / promote_to_follower /
//! apply_incremental / snapshot_incremental_to.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::options::RetainPolicy;
use crate::snapshot::export::{
    SnapshotManifest, decode_manifest, derive_snapshot_hk_key, encode_manifest, open_manifest,
};
use crate::txn::db::VisibilityTestHook;
use crate::vfs::tokio_backend::{TokioFile, TokioLockHandle, TokioVfs};
use crate::vfs::{OpenMode, ReadReq, Vfs, VfsFile, WriteReq};
use crate::{
    ApplyStats, CommitId, Db, DbMode, OpenOptions, PagedbError, RealmId, SegmentKind,
    SegmentPageKind, SnapshotStats, run_deep_walk,
};

const PAGE: usize = 4096;
const KEK: [u8; 32] = [7u8; 32];
const REALM: RealmId = RealmId::new([1u8; 16]);

fn tempdir() -> std::path::PathBuf {
    tempfile::Builder::new()
        .prefix("pagedb-snap-")
        .tempdir()
        .unwrap()
        .keep()
}

async fn make_db(root: &std::path::Path) -> Db<TokioVfs> {
    let vfs = TokioVfs::new(root);
    Db::open(vfs, KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap()
}

/// A `TokioVfs` whose renames can be made to fail, per destination class.
///
/// An apply renames twice: once to swap its staged image over `main.db` — its
/// commit point — and once per segment during journal replay, which is only
/// reachable when that swap already succeeded. The two are separately
/// selectable so a test can name the boundary it is interrupting.
#[derive(Clone)]
struct RenameFaultVfs {
    inner: TokioVfs,
    fail_renames: Arc<AtomicBool>,
    fail_main_db_renames: Arc<AtomicBool>,
    park_staged_open: Arc<AtomicBool>,
    staged_open_parked: Arc<tokio::sync::Notify>,
    staged_open_released: Arc<tokio::sync::Notify>,
}

impl RenameFaultVfs {
    fn new(root: &std::path::Path) -> Self {
        Self {
            inner: TokioVfs::new(root),
            fail_renames: Arc::new(AtomicBool::new(false)),
            fail_main_db_renames: Arc::new(AtomicBool::new(false)),
            park_staged_open: Arc::new(AtomicBool::new(false)),
            staged_open_parked: Arc::new(tokio::sync::Notify::new()),
            staged_open_released: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Park the next open of the staged image until the test releases it.
    fn park_next_staged_open(&self) {
        self.park_staged_open.store(true, Ordering::SeqCst);
    }

    fn fail_renames(&self, fail: bool) {
        self.fail_renames.store(fail, Ordering::SeqCst);
    }

    fn fail_main_db_renames(&self, fail: bool) {
        self.fail_main_db_renames.store(fail, Ordering::SeqCst);
    }
}

impl Vfs for RenameFaultVfs {
    type File = TokioFile;
    type LockHandle = TokioLockHandle;

    async fn open(&self, path: &str, mode: OpenMode) -> crate::Result<Self::File> {
        if path.trim_start_matches('/') == "main.db.applying"
            && self.park_staged_open.swap(false, Ordering::SeqCst)
        {
            self.staged_open_parked.notify_one();
            self.staged_open_released.notified().await;
        }
        self.inner.open(path, mode).await
    }

    async fn remove(&self, path: &str) -> crate::Result<()> {
        self.inner.remove(path).await
    }

    async fn rename(&self, from: &str, to: &str) -> crate::Result<()> {
        let destination = to.trim_start_matches('/');
        let refused = (destination.starts_with("seg/") && self.fail_renames.load(Ordering::SeqCst))
            || (destination == "main.db" && self.fail_main_db_renames.load(Ordering::SeqCst));
        if refused {
            return Err(PagedbError::Io(std::io::Error::other(
                "injected persistent rename failure",
            )));
        }
        self.inner.rename(from, to).await
    }

    async fn list_dir(&self, path: &str) -> crate::Result<Vec<String>> {
        self.inner.list_dir(path).await
    }

    async fn mkdir_all(&self, path: &str) -> crate::Result<()> {
        self.inner.mkdir_all(path).await
    }

    async fn sync_dir(&self, path: &str) -> crate::Result<()> {
        self.inner.sync_dir(path).await
    }

    async fn lock_exclusive(&self, path: &str) -> crate::Result<Self::LockHandle> {
        self.inner.lock_exclusive(path).await
    }

    async fn lock_shared(&self, path: &str) -> crate::Result<Self::LockHandle> {
        self.inner.lock_shared(path).await
    }

    fn root_path(&self) -> Option<&std::path::Path> {
        Some(self.inner.root_path())
    }
}

async fn make_db_with_options(root: &std::path::Path, options: OpenOptions) -> Db<TokioVfs> {
    let vfs = TokioVfs::new(root);
    Db::open(vfs, KEK, PAGE, REALM, options).await.unwrap()
}

fn hex_lower(bytes: &[u8; 16]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(32);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

fn create_stale_snapshot_sidecar(snapshot_dir: &std::path::Path) {
    let stale_seg_dir = snapshot_dir.join("seg");
    std::fs::create_dir_all(&stale_seg_dir).unwrap();
    std::fs::write(
        stale_seg_dir.join("00000000000000000000000000000001"),
        b"stale",
    )
    .unwrap();
}

#[derive(Clone)]
struct FailStagingSyncTokioVfs {
    inner: TokioVfs,
    fail_staging_sync: Arc<AtomicBool>,
}

impl FailStagingSyncTokioVfs {
    fn new(root: impl Into<std::path::PathBuf>) -> Self {
        Self {
            inner: TokioVfs::new(root),
            fail_staging_sync: Arc::new(AtomicBool::new(false)),
        }
    }

    fn fail_next_staging_sync(&self) {
        self.fail_staging_sync.store(true, Ordering::SeqCst);
    }
}

impl Vfs for FailStagingSyncTokioVfs {
    type File = TokioFile;
    type LockHandle = TokioLockHandle;

    async fn open(&self, path: &str, mode: OpenMode) -> crate::Result<Self::File> {
        self.inner.open(path, mode).await
    }

    async fn remove(&self, path: &str) -> crate::Result<()> {
        self.inner.remove(path).await
    }

    async fn rename(&self, from: &str, to: &str) -> crate::Result<()> {
        self.inner.rename(from, to).await
    }

    async fn list_dir(&self, path: &str) -> crate::Result<Vec<String>> {
        self.inner.list_dir(path).await
    }

    async fn mkdir_all(&self, path: &str) -> crate::Result<()> {
        self.inner.mkdir_all(path).await
    }

    async fn sync_dir(&self, path: &str) -> crate::Result<()> {
        if path == "seg/.staging" && self.fail_staging_sync.swap(false, Ordering::SeqCst) {
            return Err(PagedbError::Io(std::io::Error::other(
                "injected staging sync fault",
            )));
        }
        self.inner.sync_dir(path).await
    }

    async fn lock_exclusive(&self, path: &str) -> crate::Result<Self::LockHandle> {
        self.inner.lock_exclusive(path).await
    }

    async fn lock_shared(&self, path: &str) -> crate::Result<Self::LockHandle> {
        self.inner.lock_shared(path).await
    }

    fn root_path(&self) -> Option<&std::path::Path> {
        Some(self.inner.root_path())
    }
}

#[test]
fn tempdir_helper_allocates_unique_roots() {
    let dirs: Vec<_> = (0..128).map(|_| tempdir()).collect();
    let mut paths = dirs.clone();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), dirs.len());

    for dir in dirs {
        std::fs::remove_dir_all(dir).ok();
    }
}

// ---------------------------------------------------------------------------
// Test 1: full snapshot then restore reads data back.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn full_snapshot_then_restore_reads_data() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"key1", b"value1").await.unwrap();
        t.put(b"key2", b"value2").await.unwrap();
        t.commit().await.unwrap();
    }

    let stats = db.snapshot_to(&snap_dir).await.unwrap();
    assert!(stats.bytes > 0);

    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    assert_eq!(restored.mode(), DbMode::ReadOnly);

    let rtxn = restored.begin_read().await.unwrap();
    let v1 = rtxn.get(b"key1").await.unwrap();
    let v2 = rtxn.get(b"key2").await.unwrap();
    assert_eq!(v1.as_deref(), Some(b"value1" as &[u8]));
    assert_eq!(v2.as_deref(), Some(b"value2" as &[u8]));

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 2: restore yields a ReadOnly Db; begin_write returns ReadOnly error.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_yields_readonly_db() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db_with_options(
        &src_dir,
        OpenOptions::default().with_commit_history_retain(RetainPolicy::Unbounded),
    )
    .await;
    db.snapshot_to(&snap_dir).await.unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    assert_eq!(restored.mode(), DbMode::ReadOnly);

    // begin_write must be refused, naming the mode that would have served it.
    let err = restored.begin_write().await.err().unwrap();
    assert!(
        matches!(
            err,
            PagedbError::WrongMode {
                operation: "begin_write",
                required: DbMode::Standalone,
                actual: DbMode::ReadOnly,
            }
        ),
        "expected WrongMode naming Standalone, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 3: restore_from rejects corrupt active-root main.db pages.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_rejects_corrupt_active_root_page() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_to(&snap_dir).await.unwrap();

    let manifest = open_manifest(&snap_dir.join("manifest"), &KEK)
        .await
        .unwrap();
    assert_ne!(
        manifest.target_active_root_page_id, 0,
        "test setup must produce a non-empty active tree"
    );
    let main_path = snap_dir.join("main.db");
    let mut bytes = std::fs::read(&main_path).unwrap();
    let corrupt_at = manifest.target_active_root_page_id as usize * PAGE + 128;
    assert!(
        bytes.len() > corrupt_at,
        "test setup must include the active root page in full snapshot main.db"
    );
    bytes[corrupt_at] ^= 0xFF;
    std::fs::write(&main_path, bytes).unwrap();
    drop(db);

    let err = match Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("restore_from must reject corrupt active-root pages"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            PagedbError::ChecksumFailure | PagedbError::Corruption(_)
        ),
        "expected page authentication failure, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 4: failed restore leaves the destination reusable.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_failure_leaves_destination_reusable() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_to(&snap_dir).await.unwrap();

    let manifest = open_manifest(&snap_dir.join("manifest"), &KEK)
        .await
        .unwrap();
    let main_path = snap_dir.join("main.db");
    let original_main = std::fs::read(&main_path).unwrap();
    let mut corrupt_main = original_main.clone();
    let corrupt_at = manifest.target_active_root_page_id as usize * PAGE + 128;
    assert!(
        corrupt_main.len() > corrupt_at,
        "test setup must include the active root page in full snapshot main.db"
    );
    corrupt_main[corrupt_at] ^= 0xFF;
    std::fs::write(&main_path, corrupt_main).unwrap();

    let err = match Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("corrupt snapshot must fail restore"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            PagedbError::ChecksumFailure | PagedbError::Corruption(_)
        ),
        "expected page authentication failure, got {err:?}"
    );

    std::fs::write(&main_path, original_main).unwrap();
    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .expect("failed restore must leave the destination reusable");
    let rtxn = restored.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"base").await.unwrap().as_deref(),
        Some(b"data".as_slice())
    );
    drop(rtxn);
    drop(restored);
    drop(db);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 5: restore_from rejects non-empty destination directories.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_rejects_non_empty_destination() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_to(&snap_dir).await.unwrap();
    drop(db);

    let stale_seg = dst_dir.join("seg");
    std::fs::create_dir_all(&stale_seg).unwrap();
    std::fs::write(stale_seg.join("00000000000000000000000000000000"), b"stale").unwrap();

    let err = match Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("restore_from must reject a non-empty destination"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Io(_)),
        "expected Io for non-empty destination, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 5: restore_from rejects a manifest whose root fields do not match main.db.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_rejects_manifest_active_root_mismatch() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_to(&snap_dir).await.unwrap();

    let manifest_path = snap_dir.join("manifest");
    let mut manifest = open_manifest(&manifest_path, &KEK).await.unwrap();
    assert_ne!(
        manifest.target_active_root_page_id, 0,
        "test setup must produce a non-empty active tree"
    );
    let hk_key = derive_snapshot_hk_key(&KEK, &manifest.kek_salt, manifest.mk_epoch).unwrap();
    manifest.target_active_root_page_id = 0;
    std::fs::write(manifest_path, encode_manifest(&manifest, &hk_key)).unwrap();
    drop(db);

    let err = match Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("restore_from must reject manifest/header root mismatch"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            PagedbError::Corruption(_)
                | PagedbError::SnapshotIncompatible {
                    field: "target_active_root_page_id"
                }
        ),
        "expected identity/corruption failure for manifest/header mismatch, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 6: restore_from rejects an incremental snapshot manifest.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_rejects_incremental_snapshot_manifest() {
    let src_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"later", b"value").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    drop(db);

    let err = match Db::<TokioVfs>::restore_from(&delta_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("restore_from must reject an incremental snapshot manifest"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            PagedbError::Corruption(_) | PagedbError::SnapshotIncompatible { field: "kind" }
        ),
        "expected Corruption for incremental snapshot manifest, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn restore_rejects_manifest_with_trailing_bytes() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_to(&snap_dir).await.unwrap();

    let manifest_path = snap_dir.join("manifest");
    let mut bytes = std::fs::read(&manifest_path).unwrap();
    bytes.push(0xAA);
    std::fs::write(&manifest_path, bytes).unwrap();
    drop(db);

    let err = match Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("restore_from must reject non-canonical manifest length"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Corruption(_)),
        "expected Corruption for manifest trailing bytes, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 4: promote_to_follower allows applying a real incremental.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn promote_to_follower_allows_apply() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut txn = db.begin_write().await.unwrap();
        txn.put(b"base", b"before-snapshot").await.unwrap();
        txn.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    // Advance the source after the full snapshot and export c1 -> c2.
    {
        let mut txn = db.begin_write().await.unwrap();
        txn.put(b"changed", b"after-snapshot").await.unwrap();
        txn.commit().await.unwrap();
    }
    let c2 = db.latest_commit();
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();

    let follower = restored.promote_to_follower().await.unwrap();
    assert_eq!(follower.mode(), DbMode::Follower);
    assert!(follower.can_apply_incremental());

    let stats = follower.apply_incremental(&delta_dir).await.unwrap();
    assert!(stats.pages_applied > 0);
    assert_eq!(follower.latest_commit(), c2);

    let rtxn = follower.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"changed").await.unwrap().as_deref(),
        Some(b"after-snapshot".as_slice())
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

/// An incremental apply seals the follower's own relocated metadata into the
/// staged image and writes no header until the swap, so — like a compaction
/// rebuild — that whole run draws nonces from one anchor window.
///
/// The delta pages are copied verbatim and cost no nonces, so the only thing
/// that makes this path consume any is the follower's own bookkeeping:
/// `stage_reclaimed_free_list` rewrites the *complete* chain, one page per 252
/// entries, and its entry set is `base-reader-visible − target-reachable`. A
/// fixture whose target still reaches everything the base did therefore reclaims
/// nothing and seals a single page — which an unbounded implementation would
/// pass just as happily. So the source deletes the bulk of an overflow-backed
/// tree between the base and the target: ~1500 pages that were live at the base
/// and are not live at the target, which is six-plus chain pages the follower
/// must seal in one flush.
///
/// The assertion is that the anchor ends more than a whole budget above where it
/// started. One window carries at most `budget` nonces, so nothing but a refresh
/// *during* the apply can satisfy it — widening the window cannot.
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_is_not_bounded_by_the_anchor_budget() {
    const BUDGET: u64 = 2;
    const ROWS: u32 = 1600;
    const KEPT: u32 = 100;
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dir = tempdir();

    let db = make_db(&src_dir).await;
    // Values above a quarter page each take an overflow page, so the base tree
    // is roughly one page per row — the supply the deletion below turns into
    // reclaimed ids.
    let spilled = vec![0xA7u8; 3000];
    for chunk in 0..4u32 {
        let mut txn = db.begin_write().await.unwrap();
        for index in 0..(ROWS / 4) {
            txn.put(
                format!("row-{:05}", chunk * (ROWS / 4) + index).as_bytes(),
                &spilled,
            )
            .await
            .unwrap();
        }
        txn.commit().await.unwrap();
    }
    let base = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    // Everything dropped here is a page the base commit reached and the target
    // does not, which is exactly the follower's reclaim set.
    {
        let mut txn = db.begin_write().await.unwrap();
        for index in KEPT..ROWS {
            txn.delete(format!("row-{index:05}").as_bytes())
                .await
                .unwrap();
        }
        txn.commit().await.unwrap();
    }
    let target = db.latest_commit();
    db.snapshot_incremental_to(base, &delta_dir).await.unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(
        &snap_dir,
        &dst_dir,
        OpenOptions::default().with_anchor_budget(BUDGET),
        KEK,
    )
    .await
    .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let before = follower.pager.durable_anchor();
    follower
        .apply_incremental(&delta_dir)
        .await
        .expect("an apply must not be bounded by the anchor budget");
    let after = follower.pager.durable_anchor();
    assert_eq!(follower.latest_commit(), target);
    assert!(
        after > before.saturating_add(BUDGET),
        "the staging flush must advance the anchor past a whole window; it moved \
         from {before} to {after} with a budget of {BUDGET}"
    );

    let rtxn = follower.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"row-00000").await.unwrap().as_deref(),
        Some(spilled.as_slice()),
        "a surviving row must read back after the apply"
    );
    assert!(
        rtxn.get(b"row-01599").await.unwrap().is_none(),
        "a deleted row must not survive the apply"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

/// A writer that recycles pages between the base and target commits still
/// produces an applicable delta.
///
/// Page reuse is the steady state of the free-list design, not an edge case: the
/// reclamation floor exists so freed pages come back. A page id below the base
/// commit's allocation cursor therefore proves nothing on its own — what matters
/// is whether the page was *live* at the base. Treating the cursor as a liveness
/// boundary rejects healthy snapshots from any database that has ever deleted
/// anything, which is why this walks a full delete-and-refill cycle rather than
/// only appending.
#[tokio::test(flavor = "current_thread")]
async fn incremental_round_trip_survives_page_reuse_below_the_base_cursor() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dir = tempdir();

    let db = make_db(&src_dir).await;

    // Grow the tree well past a single page, so deleting most of it frees
    // interior pages rather than just trimming one leaf.
    {
        let mut txn = db.begin_write().await.unwrap();
        for index in 0u16..512 {
            txn.put(format!("reuse-{index:04}").as_bytes(), &[index as u8; 64])
                .await
                .unwrap();
        }
        txn.commit().await.unwrap();
    }
    // Free most of those pages. They stay on the durable free list, below the
    // allocation cursor the base commit will record.
    {
        let mut txn = db.begin_write().await.unwrap();
        for index in 0u16..480 {
            txn.delete(format!("reuse-{index:04}").as_bytes())
                .await
                .unwrap();
        }
        txn.commit().await.unwrap();
    }
    let base = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    // Refill. The allocator draws from the free list, so the target tree is
    // reachable through pages whose ids sit below `base`'s cursor.
    {
        let mut txn = db.begin_write().await.unwrap();
        for index in 0u16..480 {
            txn.put(format!("refill-{index:04}").as_bytes(), &[0xC7; 64])
                .await
                .unwrap();
        }
        txn.commit().await.unwrap();
    }
    let target = db.latest_commit();
    let base_next_page_id = {
        let txn = db.begin_read_at(base).await.unwrap();
        txn.next_page_id()
    };

    db.snapshot_incremental_to(base, &delta_dir)
        .await
        .expect("page reuse below the base cursor must still export");
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    let stats = follower
        .apply_incremental(&delta_dir)
        .await
        .expect("a delta carrying recycled page ids must still apply");
    assert!(stats.pages_applied > 0);
    assert_eq!(follower.latest_commit(), target);

    // The scenario is only meaningful if reuse actually happened; otherwise this
    // silently degrades into the append-only case the other tests already cover.
    let rtxn = follower.begin_read().await.unwrap();
    assert!(
        rtxn.next_page_id() <= base_next_page_id.saturating_add(64),
        "expected the refill to recycle freed pages rather than extend the file: \
         base cursor {base_next_page_id}, target cursor {}",
        rtxn.next_page_id()
    );
    for index in 0u16..480 {
        assert_eq!(
            rtxn.get(format!("refill-{index:04}").as_bytes())
                .await
                .unwrap()
                .as_deref(),
            Some([0xC7; 64].as_slice()),
            "refilled key {index} missing after apply"
        );
        assert_eq!(
            rtxn.get(format!("reuse-{index:04}").as_bytes())
                .await
                .unwrap(),
            None,
            "deleted key {index} came back after apply"
        );
    }

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_surfaces_staging_dir_sync_failure_then_retry_succeeds() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"stable").await.unwrap();
        t.commit().await.unwrap();
    }
    let base = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    let meta = {
        let mut s = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        s.append_page(SegmentPageKind::Data, b"post-base segment")
            .await
            .unwrap();
        s.seal().await.unwrap()
    };
    {
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("post-base.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(base, &delta_dir).await.unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    drop(restored);

    let vfs = FailStagingSyncTokioVfs::new(&dst_dir);
    let restored = Db::open_read_only(vfs.clone(), KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    vfs.fail_next_staging_sync();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must surface failed staging directory syncs");
    assert!(
        matches!(err, PagedbError::Io(_)),
        "expected staging sync I/O error, got {err:?}"
    );
    assert_eq!(
        follower.latest_commit(),
        base,
        "failed staging sync must leave the follower on the base commit"
    );
    {
        let rtxn = follower.begin_read().await.unwrap();
        assert_eq!(
            rtxn.get(b"base").await.unwrap().as_deref(),
            Some(b"stable" as &[u8])
        );
        assert!(
            rtxn.open_segment("post-base.seg").await.is_err(),
            "failed apply must not expose the target segment"
        );
    }

    let stats = follower
        .apply_incremental(&delta_dir)
        .await
        .expect("retry after transient staging sync fault must succeed");
    assert_eq!(stats.segments_promoted, 1);
    assert!(
        follower.latest_commit() > base,
        "successful retry must advance the follower commit"
    );
    let rtxn = follower.begin_read().await.unwrap();
    let reader = rtxn.open_segment("post-base.seg").await.unwrap();
    let page = reader.read_page(1).await.unwrap();
    assert!(page.starts_with(b"post-base segment"));

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 5: incremental carries only changed pages.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn incremental_carries_only_changed_pages() {
    let src_dir = tempdir();
    let snap1_dir = tempdir();
    let snap2_dir = tempdir();

    let db = make_db_with_options(
        &src_dir,
        OpenOptions::default().with_commit_history_retain(RetainPolicy::Unbounded),
    )
    .await;
    // Write a small base that does not create free pages before the base
    // cursor; reused below-base pages are covered by the dedicated rejection
    // regression below.
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"key000", b"init").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    let full_stats: SnapshotStats = db.snapshot_to(&snap1_dir).await.unwrap();

    // Write more data to advance the commit.
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new000", b"added").await.unwrap();
        t.commit().await.unwrap();
    }

    let inc_stats: SnapshotStats = db.snapshot_incremental_to(c1, &snap2_dir).await.unwrap();

    // Incremental should have fewer pages than the full snapshot.
    assert!(
        inc_stats.pages_written < full_stats.pages_written,
        "incremental pages {} should be < full pages {}",
        inc_stats.pages_written,
        full_stats.pages_written
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap1_dir).ok();
    std::fs::remove_dir_all(&snap2_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 6: incremental snapshots require a readable base commit.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn incremental_snapshot_rejects_missing_base_commit() {
    let src_dir = tempdir();
    let delta_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }

    let missing_base = CommitId::new(99);
    let err = db
        .snapshot_incremental_to(missing_base, &delta_dir)
        .await
        .expect_err("incremental snapshots must reject an unreadable base commit");
    assert!(
        matches!(err, PagedbError::CommitGone { .. }),
        "expected CommitGone for missing base commit, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 7: apply_incremental advances commit and data matches.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_advances_commit() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    // Write initial data.
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    // Write more data after c1.
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    let c2 = db.latest_commit();

    // Incremental from c1 to c2.
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    drop(db);

    // Restore and promote.
    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    // Apply incremental.
    let _stats: ApplyStats = follower.apply_incremental(&delta_dir).await.unwrap();

    // The follower's latest_commit should equal c2 after applying.
    let follower_commit = follower.latest_commit();
    assert_eq!(follower_commit, c2, "follower commit should match c2");

    // The applied delta must advance the data tree: the key written after the
    // base snapshot is now readable, and the base key still resolves.
    let rtxn = follower.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"new_key").await.unwrap().as_deref(),
        Some(b"new_val".as_slice()),
        "incrementally-applied key must be readable on the follower"
    );
    assert_eq!(
        rtxn.get(b"base").await.unwrap().as_deref(),
        Some(b"data".as_slice()),
        "base key must survive the incremental apply"
    );
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 8: apply_incremental rejects a delta when the follower is past its base.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_delta_when_follower_not_at_base_commit() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    follower.apply_incremental(&delta_dir).await.unwrap();
    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject a delta whose base is not the follower commit");
    assert!(
        matches!(
            err,
            PagedbError::SnapshotIncompatible {
                field: "base_commit"
            }
        ),
        "expected a base-commit identity failure, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn incremental_snapshot_rejects_missing_changed_main_page() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }

    std::fs::OpenOptions::new()
        .write(true)
        .open(src_dir.join("main.db"))
        .unwrap()
        .set_len((PAGE * 2) as u64)
        .unwrap();

    let err = db
        .snapshot_incremental_to(c1, &delta_dir)
        .await
        .expect_err("incremental snapshot must reject missing changed main.db pages");
    assert!(
        matches!(err, PagedbError::Io(ref io) if io.kind() == std::io::ErrorKind::UnexpectedEof),
        "expected UnexpectedEof for missing changed main page, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

/// Export succeeds when the target reaches pages below the base allocation
/// cursor, and actually ships them.
///
/// The cursor is an allocation watermark, not a liveness boundary. A page that
/// was on the free list at the base commit is legitimately reallocated for the
/// target, and shipping it is safe precisely because nothing reachable from the
/// base points at it. Rejecting on the cursor would make incremental snapshots
/// unusable for any database that has ever deleted anything.
///
/// The complementary end-to-end case — that such a delta also *applies* — is
/// `incremental_round_trip_survives_page_reuse_below_the_base_cursor`.
#[tokio::test(flavor = "current_thread")]
async fn incremental_snapshot_exports_reused_pages_below_base_cursor() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();

    let options = OpenOptions::default().with_commit_history_retain(RetainPolicy::Count(2));
    let db = make_db_with_options(&src_dir, options.clone()).await;
    {
        let mut t = db.begin_write().await.unwrap();
        for i in 0u32..48 {
            t.put(format!("old-{i:03}").as_bytes(), &vec![i as u8; PAGE * 2])
                .await
                .unwrap();
        }
        t.commit().await.unwrap();
    }
    {
        let mut t = db.begin_write().await.unwrap();
        for i in 0u32..48 {
            t.delete(format!("old-{i:03}").as_bytes()).await.unwrap();
        }
        t.commit().await.unwrap();
    }
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base-marker", b"retained").await.unwrap();
        t.commit().await.unwrap();
    }
    let base = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    let new_value = vec![0xC7; PAGE * 2];
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"reused-after-base", &new_value).await.unwrap();
        t.commit().await.unwrap();
    }
    let base_next_page_id = {
        let txn = db.begin_read_at(base).await.unwrap();
        txn.next_page_id()
    };
    let stats = db
        .snapshot_incremental_to(base, &delta_dir)
        .await
        .expect("reused pages below the base cursor must still export");
    assert!(stats.pages_written > 0);

    // Prove the scenario is the intended one: at least one shipped record names
    // a page id below the base cursor. Without this the test would still pass on
    // an implementation that only ever appends.
    let delta = std::fs::read(delta_dir.join("pages.delta")).unwrap();
    let record_size = 8 + PAGE;
    assert_eq!(delta.len() % record_size, 0, "delta must be whole records");
    let recycled = delta
        .chunks_exact(record_size)
        .map(|record| u64::from_be_bytes(record[..8].try_into().unwrap()))
        .filter(|page_id| *page_id < base_next_page_id)
        .count();
    assert!(
        recycled > 0,
        "expected the refill to recycle freed pages below the base cursor \
         ({base_next_page_id}); the delta shipped none"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 9: apply_incremental rejects a truncated delta stream.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_truncated_delta_stream() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }

    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    let delta_path = delta_dir.join("pages.delta");
    assert!(
        std::fs::metadata(&delta_path).unwrap().len() > 8,
        "test setup must produce a non-empty delta stream"
    );
    std::fs::write(&delta_path, [0xAA]).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject a truncated delta stream");
    assert!(
        matches!(err, PagedbError::Corruption(_)),
        "expected Corruption for truncated delta stream, got {err:?}"
    );

    let rtxn = follower.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"base").await.unwrap().as_deref(),
        Some(b"data".as_slice())
    );
    assert_eq!(rtxn.get(b"new_key").await.unwrap().as_deref(), None);
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 9: apply_incremental rejects delta records for header pages.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_header_page_delta_record() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();

    let mut delta = Vec::with_capacity(8 + PAGE);
    delta.extend_from_slice(&0u64.to_be_bytes());
    delta.extend_from_slice(&vec![0xAA; PAGE]);
    std::fs::write(delta_dir.join("pages.delta"), delta).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject header-page delta records");
    assert!(
        matches!(err, PagedbError::Corruption(_)),
        "expected Corruption for header-page delta record, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 10: apply_incremental rejects delta records beyond the target page range.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_delta_record_at_target_next_page_id() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();

    let manifest = std::fs::read(delta_dir.join("manifest")).unwrap();
    let target_next_page_id = u64::from_le_bytes(manifest[74..82].try_into().unwrap());
    let mut delta = Vec::with_capacity(8 + PAGE);
    delta.extend_from_slice(&target_next_page_id.to_be_bytes());
    delta.extend_from_slice(&vec![0xAA; PAGE]);
    std::fs::write(delta_dir.join("pages.delta"), delta).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject out-of-range delta records");
    assert!(
        matches!(err, PagedbError::Corruption(_)),
        "expected Corruption for out-of-range delta record, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 11: apply_incremental rejects delta records below the base next-page id.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
/// A delta record naming a page the base still holds live is refused, and the
/// refusal leaves the base intact.
///
/// The injected id is the base snapshot's own active root — a page the follower
/// is still reading through. What makes it inadmissible is that it is base-live,
/// not that it sorts below some allocation cursor: recycled ids below that
/// cursor are ordinary and are covered by
/// `incremental_snapshot_exports_reused_pages_below_base_cursor`.
async fn apply_incremental_refuses_to_overwrite_a_base_live_page_without_mutating_base() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();
    let base_manifest = open_manifest(&snap_dir.join("manifest"), &KEK)
        .await
        .unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();

    let stale_page_id = base_manifest.target_active_root_page_id;
    assert!(
        stale_page_id >= 2 && stale_page_id < base_manifest.next_page_id_at_target,
        "test setup needs an existing non-header base page"
    );
    let delta_path = delta_dir.join("pages.delta");
    let original_delta = std::fs::read(&delta_path).unwrap();
    let mut malicious_delta = Vec::with_capacity(original_delta.len() + 8 + PAGE);
    malicious_delta.extend_from_slice(&stale_page_id.to_be_bytes());
    malicious_delta.extend_from_slice(&vec![0xAA; PAGE]);
    malicious_delta.extend_from_slice(&original_delta);
    std::fs::write(&delta_path, malicious_delta).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must refuse to overwrite a base-live page");
    assert!(
        matches!(
            err,
            PagedbError::SnapshotBasePageReused { page_id } if page_id == stale_page_id
        ),
        "expected SnapshotBasePageReused naming page {stale_page_id}, got {err:?}"
    );

    let rtxn = follower.begin_read().await.unwrap();
    let base = rtxn
        .get(b"base")
        .await
        .expect("failed apply must not corrupt existing base pages");
    assert_eq!(base.as_deref(), Some(b"data".as_slice()));
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 12: apply_incremental rejects duplicate delta records.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_duplicate_delta_page_records() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();

    let delta_path = delta_dir.join("pages.delta");
    let original_delta = std::fs::read(&delta_path).unwrap();
    assert!(
        original_delta.len() >= 8 + PAGE,
        "test setup must produce at least one delta page"
    );
    let duplicate_page_id = u64::from_be_bytes(original_delta[..8].try_into().unwrap());
    let mut duplicated_delta = Vec::with_capacity(original_delta.len() + 8 + PAGE);
    duplicated_delta.extend_from_slice(&original_delta);
    duplicated_delta.extend_from_slice(&duplicate_page_id.to_be_bytes());
    duplicated_delta.extend_from_slice(&vec![0xAA; PAGE]);
    std::fs::write(delta_path, duplicated_delta).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject duplicate delta records");
    assert!(
        matches!(err, PagedbError::Corruption(_)),
        "expected Corruption for duplicate delta record, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 12: apply_incremental rejects corrupt target active-root delta pages.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_corrupt_target_active_root_delta_page() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();

    let manifest = std::fs::read(delta_dir.join("manifest")).unwrap();
    let target_active_root_page_id = u64::from_le_bytes(manifest[102..110].try_into().unwrap());
    let delta_path = delta_dir.join("pages.delta");
    let mut delta = std::fs::read(&delta_path).unwrap();
    let record_len = 8 + PAGE;
    let mut corrupted = false;
    for record in delta.chunks_exact_mut(record_len) {
        let page_id = u64::from_be_bytes(record[..8].try_into().unwrap());
        if page_id == target_active_root_page_id {
            record[8 + 128] ^= 0xFF;
            corrupted = true;
            break;
        }
    }
    assert!(
        corrupted,
        "test setup must include target active root page {target_active_root_page_id} in pages.delta"
    );
    std::fs::write(&delta_path, delta).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject corrupt target active-root delta pages");
    assert!(
        matches!(
            err,
            PagedbError::ChecksumFailure | PagedbError::Corruption(_)
        ),
        "expected page authentication failure, got {err:?}"
    );

    let rtxn = follower.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"base").await.unwrap().as_deref(),
        Some(b"data".as_slice())
    );
    assert_eq!(
        rtxn.get(b"new_key").await.unwrap().as_deref(),
        None,
        "failed incremental apply must not advance the active root"
    );
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 12: apply_incremental rejects a full snapshot manifest.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_full_snapshot_manifest() {
    let src_dir = tempdir();
    let base_snap_dir = tempdir();
    let full_snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_to(&base_snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"later", b"value").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_to(&full_snap_dir).await.unwrap();
    drop(db);

    let restored =
        Db::<TokioVfs>::restore_from(&base_snap_dir, &dst_dir, OpenOptions::default(), KEK)
            .await
            .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&full_snap_dir)
        .await
        .expect_err("apply_incremental must reject a full snapshot manifest");
    assert!(
        matches!(
            err,
            PagedbError::Corruption(_) | PagedbError::SnapshotIncompatible { field: "kind" }
        ),
        "expected Corruption for full snapshot manifest, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&base_snap_dir).ok();
    std::fs::remove_dir_all(&full_snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_manifest_with_trailing_bytes() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"later", b"value").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();

    let manifest_path = delta_dir.join("manifest");
    let mut bytes = std::fs::read(&manifest_path).unwrap();
    bytes.push(0xAA);
    std::fs::write(&manifest_path, bytes).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject non-canonical manifest length");
    assert!(
        matches!(err, PagedbError::Corruption(_)),
        "expected Corruption for manifest trailing bytes, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 13: apply_incremental rejects a correctly MACed wrong-realm manifest.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_wrong_realm_manifest() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();

    let manifest_path = delta_dir.join("manifest");
    let mut manifest = open_manifest(&manifest_path, &KEK).await.unwrap();
    let hk_key = derive_snapshot_hk_key(&KEK, &manifest.kek_salt, manifest.mk_epoch).unwrap();
    manifest.realm_id = [2u8; 16];
    std::fs::write(manifest_path, encode_manifest(&manifest, &hk_key)).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject a wrong-realm incremental manifest");
    assert!(
        matches!(
            err,
            PagedbError::Corruption(_) | PagedbError::SnapshotIncompatible { field: "realm_id" }
        ),
        "expected identity failure for wrong-realm manifest, got {err:?}"
    );

    let rtxn = follower.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"base").await.unwrap().as_deref(),
        Some(b"data".as_slice())
    );
    assert_eq!(
        rtxn.get(b"new_key").await.unwrap().as_deref(),
        None,
        "failed incremental apply must not advance the active root"
    );
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 13: apply_incremental rejects target commits that do not advance.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_non_advancing_target_commit() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();

    let manifest_path = delta_dir.join("manifest");
    let mut manifest = open_manifest(&manifest_path, &KEK).await.unwrap();
    let hk_key = derive_snapshot_hk_key(&KEK, &manifest.kek_salt, manifest.mk_epoch).unwrap();
    manifest.target_commit = manifest.base_commit;
    std::fs::write(manifest_path, encode_manifest(&manifest, &hk_key)).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject non-advancing target commits");
    assert!(
        matches!(
            err,
            PagedbError::Corruption(_)
                | PagedbError::SnapshotIncompatible {
                    field: "target_commit"
                }
        ),
        "expected identity/corruption failure for non-advancing target commit, got {err:?}"
    );

    let rtxn = follower.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"base").await.unwrap().as_deref(),
        Some(b"data".as_slice())
    );
    assert_eq!(
        rtxn.get(b"new_key").await.unwrap().as_deref(),
        None,
        "failed incremental apply must not install new content under the base commit id"
    );
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 14: standalone db calling apply_incremental is refused as a wrong mode.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_on_standalone() {
    let src_dir = tempdir();
    let snap_dir = tempdir();

    let db = make_db(&src_dir).await;
    db.snapshot_to(&snap_dir).await.unwrap();

    let err = db.apply_incremental(&snap_dir).await.err().unwrap();
    assert!(
        matches!(
            err,
            PagedbError::WrongMode {
                operation: "apply_incremental",
                required: DbMode::Follower,
                actual: DbMode::Standalone,
            }
        ),
        "expected WrongMode naming Follower, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 14: snapshot includes segments; restored db can read segment.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn snapshot_includes_segments() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut w = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        w.append_page(SegmentPageKind::Data, b"seg-content")
            .await
            .unwrap();
        w.set_manifest(b"mf").unwrap();
        let meta = w.seal().await.unwrap();
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("my.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }

    let stats = db.snapshot_to(&snap_dir).await.unwrap();
    assert_eq!(stats.segments_written, 1);
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let rtxn = restored.begin_read().await.unwrap();
    let reader = rtxn.open_segment("my.seg").await.unwrap();
    let page = reader.read_page(1).await.unwrap();
    assert!(page.starts_with(b"seg-content"));

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 15: snapshot_to rejects a catalog segment whose file is missing.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn snapshot_to_rejects_missing_catalog_segment_file() {
    let src_dir = tempdir();
    let snap_dir = tempdir();

    let db = make_db(&src_dir).await;
    let meta = {
        let mut w = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        w.append_page(SegmentPageKind::Data, b"seg-content")
            .await
            .unwrap();
        w.set_manifest(b"mf").unwrap();
        w.seal().await.unwrap()
    };
    let segment_path = src_dir.join("seg").join(hex_lower(&meta.segment_id));
    {
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("missing-source.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }
    assert!(
        segment_path.is_file(),
        "test setup must create the linked live segment file"
    );
    std::fs::remove_file(&segment_path).unwrap();

    let err = match db.snapshot_to(&snap_dir).await {
        Ok(_) => panic!("snapshot_to must reject a catalog segment whose file is missing"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound),
        "expected NotFound for missing catalog segment file, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 16: snapshot_to rejects non-empty output directories.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn snapshot_to_rejects_non_empty_destination() {
    let src_dir = tempdir();
    let snap_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    create_stale_snapshot_sidecar(&snap_dir);

    let err = match db.snapshot_to(&snap_dir).await {
        Ok(_) => panic!("snapshot_to must reject a non-empty destination"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Io(ref io) if io.kind() == std::io::ErrorKind::AlreadyExists),
        "expected AlreadyExists for non-empty snapshot destination, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 17: failed snapshot_to leaves the destination reusable.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn snapshot_to_failure_leaves_destination_reusable() {
    let src_dir = tempdir();
    let snap_dir = tempdir();

    let db = make_db(&src_dir).await;
    let meta = {
        let mut w = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        w.append_page(SegmentPageKind::Data, b"seg-content")
            .await
            .unwrap();
        w.set_manifest(b"mf").unwrap();
        w.seal().await.unwrap()
    };
    let segment_path = src_dir.join("seg").join(hex_lower(&meta.segment_id));
    let backup_path = segment_path.with_extension("bak");
    {
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("retry-full.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }
    std::fs::rename(&segment_path, &backup_path).unwrap();

    let err = match db.snapshot_to(&snap_dir).await {
        Ok(_) => panic!("snapshot_to must reject a catalog segment whose file is missing"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound),
        "expected NotFound for missing catalog segment file, got {err:?}"
    );

    std::fs::rename(&backup_path, &segment_path).unwrap();
    let stats = db
        .snapshot_to(&snap_dir)
        .await
        .expect("failed snapshot_to must leave the destination reusable");
    assert_eq!(stats.segments_written, 1);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn snapshot_to_rejects_missing_main_page() {
    let src_dir = tempdir();
    let snap_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"full-missing-page", b"value").await.unwrap();
        t.commit().await.unwrap();
    }

    std::fs::OpenOptions::new()
        .write(true)
        .open(src_dir.join("main.db"))
        .unwrap()
        .set_len((PAGE * 2) as u64)
        .unwrap();

    let err = db
        .snapshot_to(&snap_dir)
        .await
        .expect_err("snapshot_to must reject missing main.db pages");
    assert!(
        matches!(err, PagedbError::Io(ref io) if io.kind() == std::io::ErrorKind::UnexpectedEof),
        "expected UnexpectedEof for missing main.db page, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn snapshot_to_rejects_missing_header_referenced_main_page() {
    let src_dir = tempdir();
    let snap_dir = tempdir();

    let db = make_db(&src_dir).await;
    let second_value = vec![0xB2; PAGE * 3];
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"overflow-a", &vec![0xA1; PAGE * 3]).await.unwrap();
        t.put(b"overflow-b", &second_value).await.unwrap();
        t.commit().await.unwrap();
    }
    let rtxn = db.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"overflow-b").await.unwrap().as_deref(),
        Some(second_value.as_slice()),
        "test setup must make the committed payload readable before truncation"
    );
    drop(rtxn);

    db.snapshot_to(&snap_dir).await.unwrap();
    let manifest = open_manifest(&snap_dir.join("manifest"), &KEK)
        .await
        .unwrap();
    std::fs::remove_dir_all(&snap_dir).unwrap();

    let highest_root_page = manifest
        .target_active_root_page_id
        .max(manifest.target_catalog_root_page_id);
    let truncated_len = (highest_root_page + 1) * PAGE as u64;
    let main_path = src_dir.join("main.db");
    let original_len = std::fs::metadata(&main_path).unwrap().len();
    assert!(
        original_len > truncated_len,
        "test setup must allocate header-referenced pages beyond the root/catalog watermark"
    );
    std::fs::OpenOptions::new()
        .write(true)
        .open(&main_path)
        .unwrap()
        .set_len(truncated_len)
        .unwrap();

    let err = db
        .snapshot_to(&snap_dir)
        .await
        .expect_err("snapshot_to must reject missing header-referenced pages");
    assert!(
        matches!(err, PagedbError::Io(ref io) if io.kind() == std::io::ErrorKind::UnexpectedEof),
        "expected UnexpectedEof for missing header-referenced page, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 18: snapshot_incremental_to rejects a new segment whose file is missing.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn snapshot_incremental_to_rejects_missing_new_segment_file() {
    let src_dir = tempdir();
    let delta_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();

    let meta = {
        let mut w = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        w.append_page(SegmentPageKind::Data, b"seg-content")
            .await
            .unwrap();
        w.set_manifest(b"mf").unwrap();
        w.seal().await.unwrap()
    };
    let segment_path = src_dir.join("seg").join(hex_lower(&meta.segment_id));
    {
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("missing-incremental.seg", &meta)
            .await
            .unwrap();
        t.commit().await.unwrap();
    }
    assert!(
        segment_path.is_file(),
        "test setup must create the linked live segment file"
    );
    std::fs::remove_file(&segment_path).unwrap();

    let err = match db.snapshot_incremental_to(c1, &delta_dir).await {
        Ok(_) => panic!("snapshot_incremental_to must reject a new segment whose file is missing"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound),
        "expected NotFound for missing new segment file, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 19: snapshot_incremental_to rejects non-empty output directories.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn snapshot_incremental_to_rejects_non_empty_destination() {
    let src_dir = tempdir();
    let delta_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"new_key", b"new_val").await.unwrap();
        t.commit().await.unwrap();
    }
    create_stale_snapshot_sidecar(&delta_dir);

    let err = match db.snapshot_incremental_to(c1, &delta_dir).await {
        Ok(_) => panic!("snapshot_incremental_to must reject a non-empty destination"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Io(ref io) if io.kind() == std::io::ErrorKind::AlreadyExists),
        "expected AlreadyExists for non-empty incremental destination, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 20: failed snapshot_incremental_to leaves the destination reusable.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn snapshot_incremental_to_failure_leaves_destination_reusable() {
    let src_dir = tempdir();
    let delta_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    let meta = {
        let mut w = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        w.append_page(SegmentPageKind::Data, b"seg-content")
            .await
            .unwrap();
        w.set_manifest(b"mf").unwrap();
        w.seal().await.unwrap()
    };
    let segment_path = src_dir.join("seg").join(hex_lower(&meta.segment_id));
    let backup_path = segment_path.with_extension("bak");
    {
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("retry-incremental.seg", &meta)
            .await
            .unwrap();
        t.commit().await.unwrap();
    }
    std::fs::rename(&segment_path, &backup_path).unwrap();

    let err = match db.snapshot_incremental_to(c1, &delta_dir).await {
        Ok(_) => panic!("snapshot_incremental_to must reject a new segment whose file is missing"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound),
        "expected NotFound for missing new segment file, got {err:?}"
    );

    std::fs::rename(&backup_path, &segment_path).unwrap();
    let stats = db
        .snapshot_incremental_to(c1, &delta_dir)
        .await
        .expect("failed snapshot_incremental_to must leave the destination reusable");
    assert_eq!(stats.segments_written, 1);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 21: apply_incremental rejects renamed segment sidecars.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_renamed_manifest_declared_segment_file() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let meta = {
            let mut s = db
                .create_segment(REALM, SegmentKind::Unspecified)
                .await
                .unwrap();
            s.append_page(SegmentPageKind::Data, b"segment-after-base")
                .await
                .unwrap();
            s.set_manifest(b"mf").unwrap();
            s.seal().await.unwrap()
        };
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("renamed.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }

    let stats = db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    assert_eq!(stats.segments_written, 1);
    let seg_files: Vec<_> = std::fs::read_dir(delta_dir.join("seg"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.path())
        .collect();
    assert_eq!(
        seg_files.len(),
        1,
        "test setup must produce exactly one incremental segment sidecar"
    );
    let original_sidecar = &seg_files[0];
    let fake_sidecar = delta_dir
        .join("seg")
        .join("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
    std::fs::rename(original_sidecar, fake_sidecar).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject renamed manifest-declared segment files");
    assert!(
        matches!(
            err,
            PagedbError::Corruption(_)
                | PagedbError::SnapshotIncompatible {
                    field: "segments_count"
                }
        ),
        "expected Corruption for renamed segment sidecar, got {err:?}"
    );

    let rtxn = follower.begin_read().await.unwrap();
    assert!(
        rtxn.open_segment("renamed.seg").await.is_err(),
        "failed incremental apply must not advance the catalog"
    );
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// Test 18: restore_from rejects missing manifest-declared segment files.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_rejects_missing_manifest_declared_segment_file() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut w = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        w.append_page(SegmentPageKind::Data, b"seg-content")
            .await
            .unwrap();
        w.set_manifest(b"mf").unwrap();
        let meta = w.seal().await.unwrap();
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("missing-full.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }

    let stats = db.snapshot_to(&snap_dir).await.unwrap();
    assert_eq!(stats.segments_written, 1);
    let seg_files: Vec<_> = std::fs::read_dir(snap_dir.join("seg"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.path())
        .collect();
    assert_eq!(
        seg_files.len(),
        1,
        "test setup must produce exactly one full-snapshot segment sidecar"
    );
    for file in seg_files {
        std::fs::remove_file(file).unwrap();
    }
    drop(db);

    let err = match Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("restore_from must reject missing manifest-declared segment files"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            PagedbError::Corruption(_)
                | PagedbError::SnapshotIncompatible {
                    field: "segments_count"
                }
        ),
        "expected Corruption for missing full-snapshot segment sidecar, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 19: restore_from rejects renamed manifest-declared segment files.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_rejects_renamed_manifest_declared_segment_file() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut w = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        w.append_page(SegmentPageKind::Data, b"seg-content")
            .await
            .unwrap();
        w.set_manifest(b"mf").unwrap();
        let meta = w.seal().await.unwrap();
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("renamed-full.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }

    let stats = db.snapshot_to(&snap_dir).await.unwrap();
    assert_eq!(stats.segments_written, 1);
    let seg_files: Vec<_> = std::fs::read_dir(snap_dir.join("seg"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.path())
        .collect();
    assert_eq!(
        seg_files.len(),
        1,
        "test setup must produce exactly one full-snapshot segment sidecar"
    );
    let fake_sidecar = snap_dir
        .join("seg")
        .join("efefefefefefefefefefefefefefefef");
    std::fs::rename(&seg_files[0], fake_sidecar).unwrap();
    drop(db);

    let err = match Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("restore_from must reject renamed manifest-declared segment files"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Corruption(_)),
        "expected Corruption for renamed full-snapshot segment sidecar, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 20: restore_from rejects corrupt segment data pages.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_rejects_corrupt_segment_data_page() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut w = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        w.append_page(SegmentPageKind::Data, b"seg-content")
            .await
            .unwrap();
        w.set_manifest(b"mf").unwrap();
        let meta = w.seal().await.unwrap();
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("corrupt.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }

    let stats = db.snapshot_to(&snap_dir).await.unwrap();
    assert_eq!(stats.segments_written, 1);
    let seg_files: Vec<_> = std::fs::read_dir(snap_dir.join("seg"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.path())
        .collect();
    assert_eq!(
        seg_files.len(),
        1,
        "test setup must produce exactly one full-snapshot segment sidecar"
    );
    let mut bytes = std::fs::read(&seg_files[0]).unwrap();
    assert!(
        bytes.len() > PAGE + 128,
        "test setup must include a data page to corrupt"
    );
    bytes[PAGE + 128] ^= 0xFF;
    std::fs::write(&seg_files[0], bytes).unwrap();
    drop(db);

    let err = match Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("restore_from must reject corrupt segment data pages"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            PagedbError::ChecksumFailure | PagedbError::Corruption(_)
        ),
        "expected segment authentication failure, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 21: restore_from rejects extra manifest-undeclared segment files.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn restore_rejects_extra_manifest_undeclared_segment_file() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut w = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        w.append_page(SegmentPageKind::Data, b"seg-content")
            .await
            .unwrap();
        w.set_manifest(b"mf").unwrap();
        let meta = w.seal().await.unwrap();
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("my.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }

    let stats = db.snapshot_to(&snap_dir).await.unwrap();
    assert_eq!(stats.segments_written, 1);
    std::fs::write(
        snap_dir
            .join("seg")
            .join("abababababababababababababababab"),
        b"manifest-undeclared segment",
    )
    .unwrap();
    drop(db);

    let err = match Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
    {
        Ok(_) => panic!("restore_from must reject manifest-undeclared segment files"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PagedbError::Corruption(_)),
        "expected Corruption for extra full-snapshot segment sidecar, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 22: apply_incremental rejects missing manifest-declared segment files.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_missing_manifest_declared_segment_file() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let meta = {
            let mut s = db
                .create_segment(REALM, SegmentKind::Unspecified)
                .await
                .unwrap();
            s.append_page(SegmentPageKind::Data, b"segment-after-base")
                .await
                .unwrap();
            s.set_manifest(b"mf").unwrap();
            s.seal().await.unwrap()
        };
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("missing.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }

    let stats = db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    assert_eq!(stats.segments_written, 1);
    let seg_files: Vec<_> = std::fs::read_dir(delta_dir.join("seg"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.path())
        .collect();
    assert_eq!(
        seg_files.len(),
        1,
        "test setup must produce exactly one incremental segment sidecar"
    );
    for file in seg_files {
        std::fs::remove_file(file).unwrap();
    }
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject missing manifest-declared segment files");
    assert!(
        matches!(
            err,
            PagedbError::Corruption(_)
                | PagedbError::SnapshotIncompatible {
                    field: "segments_count"
                }
        ),
        "expected Corruption for missing segment sidecar, got {err:?}"
    );

    let rtxn = follower.begin_read().await.unwrap();
    assert_eq!(
        rtxn.get(b"base").await.unwrap().as_deref(),
        Some(b"data".as_slice())
    );
    assert!(
        rtxn.open_segment("missing.seg").await.is_err(),
        "failed incremental apply must not advance the catalog"
    );
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_delta_depending_on_leftover_future_pages() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let meta = {
            let mut s = db
                .create_segment(REALM, SegmentKind::Unspecified)
                .await
                .unwrap();
            s.append_page(SegmentPageKind::Data, b"segment-after-base")
                .await
                .unwrap();
            s.set_manifest(b"mf").unwrap();
            s.seal().await.unwrap()
        };
        let mut t = db.begin_write().await.unwrap();
        t.put(b"later", b"value").await.unwrap();
        t.link_segment("leftover.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    drop(db);

    let original_delta = std::fs::read(delta_dir.join("pages.delta")).unwrap();
    assert!(
        original_delta.len() > PAGE,
        "test setup must produce at least one changed main-db page"
    );
    let seg_files: Vec<_> = std::fs::read_dir(delta_dir.join("seg"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.path())
        .collect();
    assert_eq!(
        seg_files.len(),
        1,
        "test setup must produce exactly one segment sidecar"
    );
    let saved_segments: Vec<_> = seg_files
        .iter()
        .map(|path| (path.clone(), std::fs::read(path).unwrap()))
        .collect();

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    for (path, bytes) in &saved_segments {
        assert!(
            bytes.len() > PAGE + 128,
            "test setup must include a segment data page to corrupt"
        );
        let mut corrupt = bytes.clone();
        corrupt[PAGE + 128] ^= 0xFF;
        std::fs::write(path, corrupt).unwrap();
    }
    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("first apply must fail after writing delta pages");
    assert!(
        matches!(
            err,
            PagedbError::ChecksumFailure | PagedbError::Corruption(_)
        ),
        "expected corrupt sidecar authentication failure, got {err:?}"
    );
    assert_eq!(
        follower.latest_commit(),
        c1,
        "failed apply must not advance the follower header"
    );

    for (path, bytes) in &saved_segments {
        std::fs::write(path, bytes).unwrap();
    }
    let manifest = std::fs::read(delta_dir.join("manifest")).unwrap();
    let target_active_root_page_id = u64::from_le_bytes(manifest[102..110].try_into().unwrap());
    let mut corrupt_retry_delta = original_delta;
    let mut corrupted = false;
    for record in corrupt_retry_delta.as_chunks_mut::<{ 8 + PAGE }>().0 {
        let page_id = u64::from_be_bytes(record[..8].try_into().unwrap());
        if page_id == target_active_root_page_id {
            record[8 + 128] ^= 0xFF;
            corrupted = true;
            break;
        }
    }
    assert!(
        corrupted,
        "test setup must include the target active root in pages.delta"
    );
    std::fs::write(delta_dir.join("pages.delta"), corrupt_retry_delta).unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("retry must authenticate rewritten pages instead of using cached leftovers");
    assert!(
        matches!(
            err,
            PagedbError::ChecksumFailure | PagedbError::Corruption(_)
        ),
        "expected authentication failure for a corrupt retry over leftover future pages, got {err:?}"
    );
    assert_eq!(
        follower.latest_commit(),
        c1,
        "incomplete retry must not advance the follower header"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 23: apply_incremental rejects corrupt new segment sidecars.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_corrupt_new_segment_sidecar() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let meta = {
            let mut s = db
                .create_segment(REALM, SegmentKind::Unspecified)
                .await
                .unwrap();
            s.append_page(SegmentPageKind::Data, b"segment-after-base")
                .await
                .unwrap();
            s.set_manifest(b"mf").unwrap();
            s.seal().await.unwrap()
        };
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("corrupt-new.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }

    let stats = db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    assert_eq!(stats.segments_written, 1);
    let seg_files: Vec<_> = std::fs::read_dir(delta_dir.join("seg"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.path())
        .collect();
    assert_eq!(
        seg_files.len(),
        1,
        "test setup must produce exactly one incremental segment sidecar"
    );
    let mut bytes = std::fs::read(&seg_files[0]).unwrap();
    assert!(
        bytes.len() > PAGE + 128,
        "test setup must include a data page to corrupt"
    );
    bytes[PAGE + 128] ^= 0xFF;
    std::fs::write(&seg_files[0], bytes).unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let err = follower
        .apply_incremental(&delta_dir)
        .await
        .expect_err("apply_incremental must reject corrupt new segment sidecars");
    assert!(
        matches!(
            err,
            PagedbError::ChecksumFailure | PagedbError::Corruption(_)
        ),
        "expected segment authentication failure, got {err:?}"
    );

    let rtxn = follower.begin_read().await.unwrap();
    assert!(
        rtxn.open_segment("corrupt-new.seg").await.is_err(),
        "failed incremental apply must not advance the catalog"
    );
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 24: apply_incremental tombstones segments removed by the target catalog.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_tombstones_segment_removed_by_target_catalog() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    let meta = {
        let mut s = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        s.append_page(SegmentPageKind::Data, b"segment-before-unlink")
            .await
            .unwrap();
        s.set_manifest(b"mf").unwrap();
        s.seal().await.unwrap()
    };
    {
        let mut t = db.begin_write().await.unwrap();
        t.link_segment("removed.seg", &meta).await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut t = db.begin_write().await.unwrap();
        t.unlink_segment("removed.seg").await.unwrap();
        t.commit().await.unwrap();
    }
    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    let live_path = dst_dir.join("seg").join(hex_lower(&meta.segment_id));
    assert!(
        live_path.is_file(),
        "base restore must contain the segment before the unlink delta is applied"
    );

    let stats = follower
        .apply_incremental(&delta_dir)
        .await
        .expect("unlink delta should apply successfully");
    assert_eq!(
        stats.segments_tombstoned, 1,
        "apply_incremental must report the removed segment tombstone"
    );
    assert!(
        !live_path.exists(),
        "removed segment must not remain at its live path after apply"
    );
    // The retirement reclaims the file rather than parking it, so nothing is
    // left behind for a later sweep to find.
    let tombstone_dir = dst_dir.join("seg").join(".tombstone");
    let tombstone_count = std::fs::read_dir(&tombstone_dir)
        .map(|entries| {
            entries
                .filter_map(std::result::Result::ok)
                .filter(|entry| entry.path().is_file())
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        tombstone_count, 0,
        "the removed segment must be reclaimed, not parked for a sweep"
    );

    let rtxn = follower.begin_read().await.unwrap();
    assert!(
        rtxn.open_segment("removed.seg").await.is_err(),
        "applied target catalog must no longer expose the removed segment"
    );
    drop(rtxn);

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// Test 25: manifest corruption detected.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn manifest_corruption_detected() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    db.snapshot_to(&snap_dir).await.unwrap();
    drop(db);

    // Corrupt the last byte of the manifest (the HK-MAC).
    let manifest_path = snap_dir.join("manifest");
    let mut bytes = std::fs::read(&manifest_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&manifest_path, &bytes).unwrap();

    let err = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(err, PagedbError::Corruption(_)),
        "expected Corruption, got {err:?}"
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

// ---------------------------------------------------------------------------
// An incremental delta may carry an arbitrary number of new segments. Applying
// it must promote every staged segment, regardless of how many there are — the
// apply journal that records the promotions must represent a promotion set that
// does not fit in a single page. A live set larger than one journal page's
// worth of actions is ordinary for any segment-heavy engine (HNSW shards,
// columnar blocks, FTS postings), so this is common usage, not a corner case.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_promotes_segment_set_larger_than_one_journal_page() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut t = db.begin_write().await.unwrap();
        t.put(b"base", b"data").await.unwrap();
        t.commit().await.unwrap();
    }
    let c1 = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();

    // Link more segments than fit in a single journal page's worth of promote
    // actions, so the promotion set must span multiple journal pages.
    const SEGMENTS: u32 = 300;
    for i in 0..SEGMENTS {
        let meta = {
            let mut s = db
                .create_segment(REALM, SegmentKind::Unspecified)
                .await
                .unwrap();
            s.append_page(SegmentPageKind::Data, &[0xAA; 256])
                .await
                .unwrap();
            s.seal().await.unwrap()
        };
        let mut w = db.begin_write().await.unwrap();
        w.link_segment(&format!("seg-{i:05}"), &meta).await.unwrap();
        w.commit().await.unwrap();
    }

    db.snapshot_incremental_to(c1, &delta_dir).await.unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let stats: ApplyStats = follower
        .apply_incremental(&delta_dir)
        .await
        .expect("apply_incremental must promote a multi-page promotion set");
    assert_eq!(
        stats.segments_promoted, SEGMENTS,
        "every staged segment must be promoted"
    );

    // Every staged segment must have been promoted from `seg/.staging/` to its
    // live `seg/<hex(id)>` path — the journal must carry the whole promotion
    // set, not just the fraction that fit one page. Verify at the filesystem level
    // (the live `seg/` dir holds exactly the promoted files), and that nothing
    // is left behind in staging. A single-page journal could only carry a
    // fraction of the set, so this fails unless the journal spans pages.
    let live_count = std::fs::read_dir(dst_dir.join("seg"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().is_file())
        .count();
    assert_eq!(
        live_count as u32, SEGMENTS,
        "all {SEGMENTS} staged segments must be promoted to live paths"
    );
    let staging = dst_dir.join("seg").join(".staging");
    let staging_left = std::fs::read_dir(&staging)
        .map(|rd| {
            rd.filter_map(std::result::Result::ok)
                .filter(|e| e.path().is_file())
                .count()
        })
        .unwrap_or(0);
    assert_eq!(staging_left, 0, "no staged segment may be left unpromoted");

    // The applied delta must advance the catalog: every promoted segment is
    // reachable by name and readable through the follower's catalog, not just
    // present on disk.
    let rtxn = follower.begin_read().await.unwrap();
    for i in (0..SEGMENTS).step_by(73) {
        let name = format!("seg-{i:05}");
        let reader = rtxn
            .open_segment(&name)
            .await
            .unwrap_or_else(|e| panic!("segment {name} unreachable via catalog: {e:?}"));
        let page = reader.read_page(1).await.unwrap();
        assert!(
            page.starts_with(&[0xAA; 256]),
            "segment {name} content wrong"
        );
    }

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn deferred_apply_journal_blocks_next_apply_until_gc_drains_reader_pin() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;
    let meta = {
        let mut writer = source
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        writer
            .append_page(SegmentPageKind::Data, b"base-segment")
            .await
            .unwrap();
        writer.seal().await.unwrap()
    };
    {
        let mut write = source.begin_write().await.unwrap();
        write.link_segment("removed", &meta).await.unwrap();
        write.commit().await.unwrap();
    }
    let base = source.latest_commit();
    source.snapshot_to(&snap_dir).await.unwrap();
    {
        let mut write = source.begin_write().await.unwrap();
        write.unlink_segment("removed").await.unwrap();
        write.commit().await.unwrap();
    }
    source
        .snapshot_incremental_to(base, &delta_dir)
        .await
        .unwrap();
    drop(source);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    let base_reader = follower.begin_read().await.unwrap();

    assert!(matches!(
        follower.apply_incremental(&delta_dir).await,
        Err(PagedbError::ReadersPinningTruncatedRange)
    ));
    assert!(follower.list_segments(REALM, "").await.unwrap().is_empty());
    assert!(matches!(
        follower.apply_incremental(&delta_dir).await,
        Err(PagedbError::ReadersPinningTruncatedRange)
    ));

    drop(base_reader);
    follower.gc_now().await.unwrap();

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn failed_apply_promote_poisoned_handle_reopens_and_replays_journal_before_reads() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;
    {
        let mut write = source.begin_write().await.unwrap();
        write.put(b"base", b"before-snapshot").await.unwrap();
        write.commit().await.unwrap();
    }
    let base = source.latest_commit();
    source.snapshot_to(&snap_dir).await.unwrap();
    let meta = {
        let mut writer = source
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        writer
            .append_page(SegmentPageKind::Data, b"promoted-after-reopen")
            .await
            .unwrap();
        writer.seal().await.unwrap()
    };
    {
        let mut write = source.begin_write().await.unwrap();
        write.link_segment("promoted", &meta).await.unwrap();
        write.commit().await.unwrap();
    }
    source
        .snapshot_incremental_to(base, &delta_dir)
        .await
        .unwrap();
    drop(source);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    drop(restored);

    let vfs = RenameFaultVfs::new(&dst_dir);
    let read_only = Db::open_read_only(vfs.clone(), KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap();
    let follower = read_only.promote_to_follower().await.unwrap();
    vfs.fail_renames(true);

    assert!(matches!(
        follower.apply_incremental(&delta_dir).await,
        Err(PagedbError::DurablyCommittedButUnpublished { .. })
    ));
    assert!(matches!(
        follower.list_segments(REALM, "").await,
        Err(PagedbError::DurablyCommittedButUnpublished { .. })
    ));

    vfs.fail_renames(false);
    drop(follower);
    let reopened = Db::open_follower(vfs, KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap();
    let segment = reopened.open_segment(REALM, "promoted").await.unwrap();
    assert!(
        segment
            .read_page(1)
            .await
            .unwrap()
            .starts_with(b"promoted-after-reopen")
    );

    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

async fn follower_with_segment_incremental() -> (Db<TokioVfs>, Vec<std::path::PathBuf>, u64) {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;
    {
        let mut write = source.begin_write().await.unwrap();
        write.put(b"base", b"value").await.unwrap();
        write.commit().await.unwrap();
    }
    let base_commit = source.latest_commit();
    source.snapshot_to(&snap_dir).await.unwrap();

    {
        let mut write = source.begin_write().await.unwrap();
        write.put(b"after-base", b"value").await.unwrap();
        write.commit().await.unwrap();
    }
    let meta = {
        let mut writer = source
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        writer
            .append_page(SegmentPageKind::Data, b"manifest-validation")
            .await
            .unwrap();
        writer.seal().await.unwrap()
    };
    {
        let mut write = source.begin_write().await.unwrap();
        write
            .link_segment("manifest-validation", &meta)
            .await
            .unwrap();
        write.commit().await.unwrap();
    }
    let target_commit = source.latest_commit().value();
    source
        .snapshot_incremental_to(base_commit, &delta_dir)
        .await
        .unwrap();
    drop(source);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    (
        follower,
        vec![src_dir, snap_dir, delta_dir, dst_dir],
        target_commit,
    )
}

fn original_manifest(path: &std::path::Path) -> [u8; 240] {
    std::fs::read(path.join("manifest"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn rewrite_manifest(
    path: &std::path::Path,
    original: &[u8; 240],
    hk: &[u8; 32],
    edit: impl FnOnce(&mut SnapshotManifest),
) {
    let mut manifest = decode_manifest(original, hk).unwrap();
    edit(&mut manifest);
    std::fs::write(path.join("manifest"), encode_manifest(&manifest, hk)).unwrap();
}

fn directory_contents(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    fn collect(
        root: &std::path::Path,
        current: &std::path::Path,
        out: &mut Vec<std::path::PathBuf>,
    ) {
        for entry in std::fs::read_dir(current).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap().to_owned();
            out.push(relative);
            if path.is_dir() {
                collect(root, &path, out);
            }
        }
    }

    let mut entries = Vec::new();
    collect(root, root, &mut entries);
    entries.sort();
    entries
}

async fn assert_refusal_preserves_follower(
    follower: &Db<TokioVfs>,
    delta_dir: &std::path::Path,
    dst_dir: &std::path::Path,
    expected_field: &'static str,
    commit_before: u64,
    headers_before: &[u8],
    directory_before: &[std::path::PathBuf],
) {
    let error = follower.apply_incremental(delta_dir).await.unwrap_err();
    assert!(matches!(
        error,
        PagedbError::SnapshotIncompatible { field } if field == expected_field
    ));
    assert_eq!(follower.latest_commit().value(), commit_before);
    assert_eq!(
        &std::fs::read(dst_dir.join("main.db")).unwrap()[..PAGE * 2],
        headers_before
    );
    assert_eq!(directory_contents(dst_dir), directory_before);
}

struct ManifestRejectionContext {
    follower: Db<TokioVfs>,
    paths: Vec<std::path::PathBuf>,
    original: [u8; 240],
    hk: [u8; 32],
    commit_before: u64,
    headers_before: Vec<u8>,
    directory_before: Vec<std::path::PathBuf>,
}

impl ManifestRejectionContext {
    async fn reject_manifest_change(
        &self,
        expected_field: &'static str,
        edit: impl FnOnce(&mut SnapshotManifest),
    ) {
        rewrite_manifest(&self.paths[2], &self.original, &self.hk, edit);
        assert_refusal_preserves_follower(
            &self.follower,
            &self.paths[2],
            &self.paths[3],
            expected_field,
            self.commit_before,
            &self.headers_before,
            &self.directory_before,
        )
        .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_rejects_incompatible_manifests_without_mutation() {
    let (follower, paths, _) = follower_with_segment_incremental().await;
    let original = original_manifest(&paths[2]);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&original[53..69]);
    let mut epoch = [0u8; 8];
    epoch.copy_from_slice(&original[45..53]);
    let hk = derive_snapshot_hk_key(&KEK, &salt, u64::from_le_bytes(epoch)).unwrap();
    let commit_before = follower.latest_commit().value();
    let main_db = std::fs::read(paths[3].join("main.db")).unwrap();
    let headers_before = main_db[..PAGE * 2].to_vec();
    let directory_before = directory_contents(&paths[3]);
    let context = ManifestRejectionContext {
        follower,
        paths,
        original,
        hk,
        commit_before,
        headers_before,
        directory_before,
    };

    context
        .reject_manifest_change("kind", |manifest| manifest.kind = 0)
        .await;
    context
        .reject_manifest_change("base_commit", |manifest| manifest.base_commit += 1)
        .await;
    context
        .reject_manifest_change("target_commit", |manifest| {
            manifest.target_commit = manifest.base_commit
        })
        .await;
    context
        .reject_manifest_change("file_id", |manifest| manifest.file_id[0] ^= 1)
        .await;
    context
        .reject_manifest_change("realm_id", |manifest| manifest.realm_id[0] ^= 1)
        .await;
    context
        .reject_manifest_change("cipher_id", |manifest| manifest.cipher_id ^= 1)
        .await;
    context
        .reject_manifest_change("mk_epoch", |manifest| manifest.mk_epoch += 1)
        .await;
    context
        .reject_manifest_change("kek_salt", |manifest| manifest.kek_salt[0] ^= 1)
        .await;
    context
        .reject_manifest_change("page_size", |manifest| {
            manifest.page_size = (PAGE * 2) as u32
        })
        .await;
    context
        .reject_manifest_change("version", |manifest| manifest.version = 2)
        .await;
    context
        .reject_manifest_change("target_active_root_page_id", |manifest| {
            manifest.target_active_root_page_id = manifest.next_page_id_at_target
        })
        .await;
    context
        .reject_manifest_change("target_catalog_root_page_id", |manifest| {
            manifest.target_catalog_root_page_id = 1
        })
        .await;
    context
        .reject_manifest_change("segments_count", |manifest| manifest.segments_count += 1)
        .await;

    drop(context.follower);
    for path in context.paths {
        std::fs::remove_dir_all(path).ok();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_incremental_applies_are_serialized_before_raw_page_writes() {
    let (follower, paths, target_commit) = follower_with_segment_incremental().await;
    let delta_dir = &paths[2];
    assert!(
        std::fs::metadata(delta_dir.join("pages.delta"))
            .unwrap()
            .len()
            > 0
    );
    let (first, second) = tokio::join!(
        follower.apply_incremental(delta_dir),
        follower.apply_incremental(delta_dir),
    );

    let results = [first, second];
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert!(results.iter().any(|result| {
        matches!(
            result,
            Err(PagedbError::SnapshotIncompatible {
                field: "base_commit"
            })
        )
    }));
    assert_eq!(follower.latest_commit().value(), target_commit);

    drop(follower);
    for path in paths {
        std::fs::remove_dir_all(path).ok();
    }
}

/// Applying an incremental delta installs whole pages by absolute id, bypassing
/// the normal write-txn path that the free-list accounting relies on elsewhere.
/// That makes it its own place where a page could end up reachable from neither
/// a live root nor the free list — a leak the deep walk's orphan check exists to
/// catch.
#[tokio::test(flavor = "current_thread")]
async fn apply_incremental_leaves_no_orphan_pages_on_the_follower() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;
    {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..200 {
            write
                .put(format!("k{i:05}").as_bytes(), &[1u8; 128])
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    let base = source.latest_commit();
    source.snapshot_to(&snap_dir).await.unwrap();

    // Several more commits after the base snapshot, overwriting the same key
    // set each time so copy-on-write both allocates fresh pages and recycles
    // superseded ones, exercising both halves of the delta.
    for generation in 0u8..5 {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..200 {
            write
                .put(format!("k{i:05}").as_bytes(), &[generation; 128])
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    source
        .snapshot_incremental_to(base, &delta_dir)
        .await
        .unwrap();
    drop(source);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    follower.apply_incremental(&delta_dir).await.unwrap();

    let report = run_deep_walk(&follower).await.unwrap();
    assert!(
        report.orphan_page_ids.is_empty(),
        "snapshot apply must not leave leaked pages on the follower, got {} orphans: {:?}",
        report.orphan_page_ids.len(),
        report.orphan_page_ids
    );
    assert!(
        report.is_clean(),
        "follower deep-walk report should be clean after apply_incremental: {report:?}"
    );

    drop(follower);
    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

/// An apply allocates ids the producer never had — the rewritten free-list
/// chain, and the commit-history tree when a delta claims the pages hosting it
/// — so the follower's visible `next_page_id` can end up ahead of the producer's
/// own cursor. A follower that runs ahead must still be able to take the next
/// delta: nothing about a smaller `next_page_id_at_target` makes a delta
/// inapplicable, because the published cursor is the larger of the two. Apply
/// two deltas back-to-back, the second chained onto the first delta's own target
/// commit, to prove that door stays open.
#[tokio::test(flavor = "current_thread")]
async fn chained_incremental_applies_keep_the_follower_able_to_advance() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_one_dir = tempdir();
    let delta_two_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;
    {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..200 {
            write
                .put(format!("k{i:05}").as_bytes(), &[1u8; 128])
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    let base = source.latest_commit();
    source.snapshot_to(&snap_dir).await.unwrap();

    // First run of overwrite-generations: supersedes and recycles pages,
    // exactly like the single-delta orphan test, then export delta one.
    for generation in 0u8..5 {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..200 {
            write
                .put(format!("k{i:05}").as_bytes(), &[generation; 128])
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    let delta_one_target = source.latest_commit();
    source
        .snapshot_incremental_to(base, &delta_one_dir)
        .await
        .unwrap();

    // More overwrite-generations on top, so delta two chains onto delta
    // one's own target commit rather than the original base.
    for generation in 5u8..10 {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..200 {
            write
                .put(format!("k{i:05}").as_bytes(), &[generation; 128])
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    let delta_two_target = source.latest_commit();
    source
        .snapshot_incremental_to(delta_one_target, &delta_two_dir)
        .await
        .unwrap();
    drop(source);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    follower
        .apply_incremental(&delta_one_dir)
        .await
        .expect("first chained delta must apply");
    assert_eq!(follower.latest_commit(), delta_one_target);
    {
        let report = run_deep_walk(&follower).await.unwrap();
        assert!(
            report.orphan_page_ids.is_empty(),
            "no orphans expected after the first delta, got {:?}",
            report.orphan_page_ids
        );
        let rtxn = follower.begin_read().await.unwrap();
        for i in 0u32..200 {
            assert_eq!(
                rtxn.get(format!("k{i:05}").as_bytes())
                    .await
                    .unwrap()
                    .as_deref(),
                Some(vec![4u8; 128].as_slice()),
                "key k{i:05} should reflect generation 4 after the first delta"
            );
        }
    }

    // This is the assertion that catches the cursor-runahead hazard: if
    // folding delta one's reclaimed chain into the follower's free list
    // bump-allocated the follower's next_page_id past the producer's own
    // cursor at delta_one_target, validate_incremental_manifest would reject
    // this second delta as stale even though it correctly chains onto the
    // commit the follower is sitting at.
    follower.apply_incremental(&delta_two_dir).await.expect(
        "second chained delta must apply without the follower's cursor outrunning the producer",
    );
    assert_eq!(follower.latest_commit(), delta_two_target);
    {
        let report = run_deep_walk(&follower).await.unwrap();
        assert!(
            report.orphan_page_ids.is_empty(),
            "no orphans expected after the second delta, got {:?}",
            report.orphan_page_ids
        );
        assert!(
            report.is_clean(),
            "follower deep-walk report should be clean after both chained deltas: {report:?}"
        );
        let rtxn = follower.begin_read().await.unwrap();
        for i in 0u32..200 {
            assert_eq!(
                rtxn.get(format!("k{i:05}").as_bytes())
                    .await
                    .unwrap()
                    .as_deref(),
                Some(vec![9u8; 128].as_slice()),
                "key k{i:05} should reflect generation 9 after the second delta"
            );
        }
    }

    drop(follower);
    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&delta_one_dir).ok();
    std::fs::remove_dir_all(&delta_two_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
}

/// The follower keeps its own free-list chain and commit-history tree across an
/// apply, and those pages are invisible to the producer, which can neither
/// predict nor avoid them. When the producer's allocator later recycles one of
/// those same ids into its own live tree, the resulting delta ships that id by
/// number.
///
/// That used to be inapplicable by construction: pages went straight into the
/// live `main.db` before the header swap, so overwriting one would have
/// destroyed base state while the only durable header still pointed at it, and
/// the apply refused rather than risk it. The target is now assembled in a
/// staged image and this handle's own metadata is relocated out of the incoming
/// page space before the swap, so the delta applies — and this proves it applies
/// *correctly*: the follower lands on the target commit, every key reads back as
/// the source has it, its page graph deep-walks clean, and it agrees with a
/// follower built from a full snapshot of the same commit.
#[tokio::test(flavor = "current_thread")]
async fn a_delta_that_recycles_follower_private_page_ids_applies_cleanly() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dir = tempdir();
    let full_snap_dir = tempdir();
    let full_dst_dir = tempdir();

    let source = make_db(&src_dir).await;

    // A large working set, so deletes free interior pages, not just one leaf.
    {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..512 {
            write
                .put(format!("k{i:05}").as_bytes(), &[0xAA; 128])
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    source.snapshot_to(&snap_dir).await.unwrap();

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let base = source.latest_commit();

    // Free half the working set -- interior pages go onto the source's
    // durable free list.
    {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..256 {
            write.delete(format!("k{i:05}").as_bytes()).await.unwrap();
        }
        write.commit().await.unwrap();
    }
    // Re-insert, forcing the allocator to draw the just-freed ids back off the
    // free list -- among them, with overwhelming likelihood given 512 keys
    // reused down to 256 ids, some id the follower is holding for its own
    // chain or commit-history pages.
    {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..256 {
            write
                .put(format!("k{i:05}").as_bytes(), &[0xBB; 128])
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    let target = source.latest_commit();
    source
        .snapshot_incremental_to(base, &delta_dir)
        .await
        .expect("exporting the delta itself must succeed");

    follower
        .apply_incremental(&delta_dir)
        .await
        .expect("a delta that recycles a follower-private page id must apply");

    assert_eq!(
        follower.latest_commit(),
        target,
        "the apply must land on the delta's target commit"
    );
    {
        let rtxn = follower.begin_read().await.unwrap();
        for i in 0u32..256 {
            assert_eq!(
                rtxn.get(format!("k{i:05}").as_bytes())
                    .await
                    .unwrap()
                    .as_deref(),
                Some(vec![0xBBu8; 128].as_slice()),
                "refilled key k{i:05} must reflect the source's current state"
            );
        }
        for i in 256u32..512 {
            assert_eq!(
                rtxn.get(format!("k{i:05}").as_bytes())
                    .await
                    .unwrap()
                    .as_deref(),
                Some(vec![0xAAu8; 128].as_slice()),
                "untouched key k{i:05} must reflect the source's current state"
            );
        }
    }
    let report = run_deep_walk(&follower).await.unwrap();
    assert!(
        report.orphan_page_ids.is_empty(),
        "an applied delta must not leave orphan pages, got {:?}",
        report.orphan_page_ids
    );
    assert!(
        report.is_clean(),
        "an applied delta must leave the follower's deep-walk report clean: {report:?}"
    );
    // The commit-history tree the follower carries is relocated when the delta
    // claims its pages; either way it must still be walkable afterwards.
    assert!(matches!(
        follower.begin_read_at(base).await,
        Ok(_) | Err(PagedbError::CommitGone { .. })
    ));
    assert!(
        !dst_dir.join("main.db.applying").exists(),
        "a completed apply must leave no staged image behind"
    );

    // The same commit reached the other way round: a full snapshot. The two
    // followers must agree key for key.
    source.snapshot_to(&full_snap_dir).await.unwrap();
    let full_restored =
        Db::<TokioVfs>::restore_from(&full_snap_dir, &full_dst_dir, OpenOptions::default(), KEK)
            .await
            .unwrap();
    let full_follower = full_restored.promote_to_follower().await.unwrap();
    assert_eq!(full_follower.latest_commit(), target);
    {
        let delta_read = follower.begin_read().await.unwrap();
        let full_read = full_follower.begin_read().await.unwrap();
        for i in 0u32..512 {
            let key = format!("k{i:05}");
            assert_eq!(
                delta_read.get(key.as_bytes()).await.unwrap(),
                full_read.get(key.as_bytes()).await.unwrap(),
                "delta-applied and full-snapshot followers disagree on {key}"
            );
        }
    }
    let full_report = run_deep_walk(&full_follower).await.unwrap();
    assert!(
        full_report.is_clean(),
        "full-snapshot follower must deep-walk clean: {full_report:?}"
    );

    drop(full_follower);
    drop(follower);
    drop(source);
    std::fs::remove_dir_all(&src_dir).ok();
    std::fs::remove_dir_all(&snap_dir).ok();
    std::fs::remove_dir_all(&dst_dir).ok();
    std::fs::remove_dir_all(&delta_dir).ok();
    std::fs::remove_dir_all(&full_snap_dir).ok();
    std::fs::remove_dir_all(&full_dst_dir).ok();
}

/// Page ids a delta directory ships. A record is an 8-byte big-endian id plus a page.
fn delta_page_ids(delta_dir: &std::path::Path) -> std::collections::BTreeSet<u64> {
    let delta = std::fs::read(delta_dir.join("pages.delta")).unwrap();
    delta
        .as_chunks::<{ 8 + PAGE }>()
        .0
        .iter()
        .map(|record| u64::from_be_bytes(record[..8].try_into().unwrap()))
        .collect()
}

/// A relocated history tree larger than the pool flushes as it loads. Those flushes
/// have to land in the staged image, or the published root names lost pages.
///
/// The source frees the follower's history pages when a retention cut prunes them.
/// `Count(2)` recycles a page two commits after its free. So the delta that claims
/// a history page is the third one, with each base still retained.
///
/// A retained row leaves the history when a delta overwrites its pages. Rows after
/// the last data write share the base roots, and a delta cannot name those pages.
/// The first two rounds are empty, so those rows survive and the tree stays large.
#[tokio::test(flavor = "current_thread")]
async fn relocated_history_larger_than_the_pool_lands_in_the_staged_image() {
    const DATA_COMMITS: u64 = 40;

    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dirs = [tempdir(), tempdir(), tempdir()];

    let source = make_db_with_options(
        &src_dir,
        OpenOptions::default().with_commit_history_retain(RetainPolicy::Unbounded),
    )
    .await;
    let history_key = |index: u64| format!("history-{index:05}").into_bytes();
    let mut first_commit = CommitId(0);
    for index in 0u32..300 {
        let mut write = source.begin_write().await.unwrap();
        if u64::from(index) < DATA_COMMITS {
            write
                .put(&history_key(u64::from(index)), b"row")
                .await
                .unwrap();
        }
        let commit = write.commit().await.unwrap();
        if index == 0 {
            first_commit = commit;
        }
    }
    source.snapshot_to(&snap_dir).await.unwrap();
    drop(source);

    let restored = Db::<TokioVfs>::restore_from(
        &snap_dir,
        &dst_dir,
        OpenOptions::default().with_buffer_pool_pages(2),
        KEK,
    )
    .await
    .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let source = make_db_with_options(
        &src_dir,
        OpenOptions::default().with_commit_history_retain(RetainPolicy::Count(2)),
    )
    .await;
    for delta_dir in &delta_dirs[..2] {
        let base = source.latest_commit();
        source.begin_write().await.unwrap().commit().await.unwrap();
        source
            .snapshot_incremental_to(base, delta_dir)
            .await
            .unwrap();
        follower.apply_incremental(delta_dir).await.unwrap();
    }

    let base = source.latest_commit();
    {
        let mut write = source.begin_write().await.unwrap();
        for index in 0u32..64 {
            write
                .put(
                    format!("claim-{index:05}").as_bytes(),
                    &vec![0xC3; PAGE * 2],
                )
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    source
        .snapshot_incremental_to(base, &delta_dirs[2])
        .await
        .unwrap();

    let (history_root_before, history_pages) = {
        let (root, next) = {
            let state = follower.writer.lock().await;
            (state.commit_history_root_page_id, state.next_page_id)
        };
        let tree = crate::btree::BTree::open(
            follower.pager.clone(),
            follower.realm_id,
            root,
            next,
            follower.page_size,
        );
        let mut pages = std::collections::BTreeSet::new();
        tree.collect_all_page_ids(&mut pages).await.unwrap();
        (root, pages)
    };
    assert!(
        history_pages.len() > 2,
        "setup error: the history tree fits the pool, pages {history_pages:?}"
    );
    assert!(
        !history_pages.is_disjoint(&delta_page_ids(&delta_dirs[2])),
        "setup error: the delta claims no history page, so nothing relocates"
    );

    follower.apply_incremental(&delta_dirs[2]).await.unwrap();

    let history_root_after = follower.writer.lock().await.commit_history_root_page_id;
    assert_ne!(
        history_root_after, history_root_before,
        "setup error: the history tree did not relocate"
    );

    // Drop every cached page, so each read below fetches from the published image.
    follower.pager.reset_main_pages().unwrap();
    let next_page_id = follower.writer.lock().await.next_page_id;
    let reported_oldest = follower
        .oldest_retained_history_commit(history_root_after, next_page_id)
        .await
        .unwrap()
        .expect("the relocated tree holds rows");
    let relocated = crate::btree::BTree::open(
        follower.pager.clone(),
        follower.realm_id,
        history_root_after,
        next_page_id,
        follower.page_size,
    );
    let mut relocated_pages = std::collections::BTreeSet::new();
    relocated
        .collect_all_page_ids(&mut relocated_pages)
        .await
        .unwrap();
    assert!(
        relocated_pages.len() > 2,
        "setup error: the relocated tree fits the pool, pages {relocated_pages:?}"
    );
    let rows = relocated.collect_all().await.unwrap();
    let last_commit = first_commit.0 + 299;
    assert_eq!(
        rows.len() as u64,
        last_commit - reported_oldest + 1,
        "the relocated tree lost a row at or above the oldest it reports"
    );
    for commit in reported_oldest..=last_commit {
        let commit = CommitId(commit);
        let reader = follower
            .begin_read_at(commit)
            .await
            .unwrap_or_else(|error| panic!("{commit:?} is unreachable: {error:?}"));
        assert_eq!(reader.commit_id(), commit);
        let index = commit.0 - first_commit.0;
        assert_eq!(
            reader
                .get(&history_key(index.min(DATA_COMMITS - 1)))
                .await
                .unwrap()
                .as_deref(),
            Some(b"row".as_slice()),
            "{commit:?} lost its newest row"
        );
        if index + 1 < DATA_COMMITS {
            assert_eq!(
                reader.get(&history_key(index + 1)).await.unwrap(),
                None,
                "{commit:?} holds a row from a later commit"
            );
        }
    }

    drop(follower);
    drop(source);
    for dir in [&src_dir, &snap_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
    for dir in &delta_dirs {
        std::fs::remove_dir_all(dir).ok();
    }
}

const PINNED_KEYS: u32 = 400;
const PINNED_VALUE: [u8; 128] = [1u8; 128];
const REWRITTEN_VALUE: [u8; 128] = [4u8; 128];

fn pinned_key(index: u32) -> Vec<u8> {
    format!("k{index:05}").into_bytes()
}

/// Export a full snapshot at one commit and three chained deltas after it. The
/// last delta rewrites pages the snapshot's commit reaches.
///
/// A source recycles a page only once the commit that freed it is the oldest
/// retained one. Each delta also needs its base retained. Under the smallest
/// retention that works, the rewrite arrives in a third delta.
///
/// Delta 0 frees the pinned pages. Delta 1 retires the commit before that free.
/// Delta 2 draws the freed ids back.
async fn export_deltas_rewriting_a_pinned_commit(
    src_dir: &std::path::Path,
    snap_dir: &std::path::Path,
    delta_dirs: &[std::path::PathBuf; 3],
) -> CommitId {
    let source = make_db_with_options(
        src_dir,
        OpenOptions::default().with_commit_history_retain(RetainPolicy::Count(2)),
    )
    .await;
    let pinned_commit = {
        let mut write = source.begin_write().await.unwrap();
        for index in 0..PINNED_KEYS {
            write.put(&pinned_key(index), &PINNED_VALUE).await.unwrap();
        }
        write.commit().await.unwrap()
    };
    let pinned_pages = {
        let reader = source.begin_read().await.unwrap();
        let tree = crate::btree::BTree::open(
            source.pager.clone(),
            source.realm_id,
            reader.root_page_id(),
            reader.next_page_id(),
            source.page_size,
        );
        let mut pages = std::collections::BTreeSet::new();
        tree.collect_all_page_ids(&mut pages).await.unwrap();
        pages
    };
    source.snapshot_to(snap_dir).await.unwrap();

    for (round, delta_dir) in delta_dirs.iter().enumerate() {
        let base = source.latest_commit();
        let mut write = source.begin_write().await.unwrap();
        if round == 1 {
            write.put(b"filler", b"row").await.unwrap();
        } else {
            let value = [(round + 2) as u8; 128];
            for index in 0..PINNED_KEYS {
                write.put(&pinned_key(index), &value).await.unwrap();
            }
        }
        write.commit().await.unwrap();
        source
            .snapshot_incremental_to(base, delta_dir)
            .await
            .unwrap();
    }
    assert!(
        !pinned_pages.is_disjoint(&delta_page_ids(&delta_dirs[2])),
        "setup error: the last delta rewrites no page the pinned commit reaches"
    );
    pinned_commit
}

async fn assert_reads_pinned_values<V: Vfs + Clone>(reader: &crate::ReadTxn<'_, V>) {
    for index in 0..PINNED_KEYS {
        assert_eq!(
            reader.get(&pinned_key(index)).await.unwrap().as_deref(),
            Some(PINNED_VALUE.as_slice()),
            "key {index} left the pinned snapshot"
        );
    }
}

async fn assert_reads_rewritten_values<V: Vfs + Clone>(follower: &Db<V>) {
    let reader = follower.begin_read().await.unwrap();
    for index in 0..PINNED_KEYS {
        assert_eq!(
            reader.get(&pinned_key(index)).await.unwrap().as_deref(),
            Some(REWRITTEN_VALUE.as_slice()),
            "key {index} did not reach the applied target"
        );
    }
}

/// A delta screen covers the current base only. So a reader pinned further back
/// can reach a page a later commit freed and a still later commit rewrote. The
/// apply carrying that rewrite is refused by type and changes no byte. The reader
/// keeps its own values, and the same delta applies once the reader finishes.
#[tokio::test(flavor = "current_thread")]
async fn reader_pinned_across_two_applies_keeps_its_snapshot() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dirs = [tempdir(), tempdir(), tempdir()];
    let pinned_commit =
        export_deltas_rewriting_a_pinned_commit(&src_dir, &snap_dir, &delta_dirs).await;

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    let pinned_reader = follower.begin_read().await.unwrap();
    assert_eq!(pinned_reader.commit_id(), pinned_commit);

    // The first two deltas reach no page the reader can read, so a pin costs them
    // nothing.
    for delta_dir in &delta_dirs[..2] {
        follower.apply_incremental(delta_dir).await.unwrap();
    }

    let commit_before = follower.latest_commit();
    let image_before = std::fs::read(dst_dir.join("main.db")).unwrap();
    let refusal = follower.apply_incremental(&delta_dirs[2]).await;
    assert!(
        matches!(
            refusal,
            Err(PagedbError::ApplyBlockedByPinnedReader { reader_commit })
                if reader_commit == pinned_commit
        ),
        "got: {refusal:?}"
    );
    assert_eq!(follower.latest_commit(), commit_before);
    assert!(
        std::fs::read(dst_dir.join("main.db")).unwrap() == image_before,
        "a refused apply changed main.db"
    );
    assert_reads_pinned_values(&pinned_reader).await;

    drop(pinned_reader);
    follower.apply_incremental(&delta_dirs[2]).await.unwrap();
    assert!(follower.latest_commit().0 > commit_before.0);
    assert_reads_rewritten_values(&follower).await;

    drop(follower);
    for dir in [&src_dir, &snap_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
    for dir in &delta_dirs {
        std::fs::remove_dir_all(dir).ok();
    }
}

/// The screen at the start of an apply runs with reader admission open. A reader
/// admitted after it still blocks the apply, because the screen repeats once
/// admission closes. The image staged in between is discarded.
#[tokio::test(flavor = "current_thread")]
async fn apply_refused_by_a_reader_admitted_after_the_first_screen_succeeds_after_it_finishes() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dirs = [tempdir(), tempdir(), tempdir()];
    let pinned_commit =
        export_deltas_rewriting_a_pinned_commit(&src_dir, &snap_dir, &delta_dirs).await;

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    drop(restored);
    let fault_vfs = RenameFaultVfs::new(&dst_dir);
    let follower = Db::open_read_only(fault_vfs.clone(), KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap()
        .promote_to_follower()
        .await
        .unwrap();
    for delta_dir in &delta_dirs[..2] {
        follower.apply_incremental(delta_dir).await.unwrap();
    }

    let commit_before = follower.latest_commit();
    let image_before = std::fs::read(dst_dir.join("main.db")).unwrap();
    fault_vfs.park_next_staged_open();
    let (refusal, late_reader) = tokio::join!(follower.apply_incremental(&delta_dirs[2]), async {
        fault_vfs.staged_open_parked.notified().await;
        let reader = follower.begin_read_at(pinned_commit).await.unwrap();
        fault_vfs.staged_open_released.notify_one();
        reader
    });
    assert!(
        matches!(
            refusal,
            Err(PagedbError::ApplyBlockedByPinnedReader { reader_commit })
                if reader_commit == pinned_commit
        ),
        "got: {refusal:?}"
    );
    assert_eq!(follower.latest_commit(), commit_before);
    assert!(
        std::fs::read(dst_dir.join("main.db")).unwrap() == image_before,
        "a refused apply changed main.db"
    );
    assert!(
        !dst_dir.join("main.db.applying").exists(),
        "a refused apply left its staged image behind"
    );
    assert_reads_pinned_values(&late_reader).await;

    drop(late_reader);
    follower.apply_incremental(&delta_dirs[2]).await.unwrap();
    assert!(follower.latest_commit().0 > commit_before.0);
    assert_reads_rewritten_values(&follower).await;

    drop(follower);
    for dir in [&src_dir, &snap_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
    for dir in &delta_dirs {
        std::fs::remove_dir_all(dir).ok();
    }
}

/// A follower's history rows stay frozen from its restore, while applies rewrite the pages they name.
/// No reader exists during these applies, so nothing refuses the rewrite.
/// A later `begin_read_at` of the restored commit reads that commit's values, or refuses by type.
/// Newer values or an authentication error is the bug.
#[tokio::test(flavor = "current_thread")]
async fn historical_read_on_a_follower_after_an_apply_is_correct_or_refused() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dirs = [tempdir(), tempdir(), tempdir()];
    let pinned_commit =
        export_deltas_rewriting_a_pinned_commit(&src_dir, &snap_dir, &delta_dirs).await;

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    assert_eq!(
        follower.latest_commit(),
        pinned_commit,
        "setup error: the follower did not restore at the commit under test"
    );

    for delta_dir in &delta_dirs {
        follower
            .apply_incremental(delta_dir)
            .await
            .unwrap_or_else(|error| panic!("setup error: an apply failed: {error:?}"));
    }
    assert!(
        follower.latest_commit().0 > pinned_commit.0,
        "setup error: the applies did not advance the follower"
    );
    {
        let latest = follower.begin_read().await.unwrap();
        for index in 0..PINNED_KEYS {
            let value = latest
                .get(&pinned_key(index))
                .await
                .unwrap_or_else(|error| panic!("setup error: key {index} failed: {error:?}"));
            assert_eq!(
                value.as_deref(),
                Some(REWRITTEN_VALUE.as_slice()),
                "setup error: key {index} did not reach the applied target"
            );
        }
    }

    match follower.begin_read_at(pinned_commit).await {
        Ok(reader) => assert_reads_pinned_values(&reader).await,
        Err(PagedbError::CommitGone { commit, .. }) => assert_eq!(commit, pinned_commit),
        Err(error) => panic!("begin_read_at({pinned_commit:?}) failed: {error:?}"),
    }

    drop(follower);
    for dir in [&src_dir, &snap_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
    for dir in &delta_dirs {
        std::fs::remove_dir_all(dir).ok();
    }
}

/// Three retained commits of one restored follower.
struct RetainedCommits {
    oldest: CommitId,
    overwritten: CommitId,
    untouched: CommitId,
}

const OLDEST_VALUE: [u8; 128] = [1u8; 128];
const OVERWRITTEN_VALUE: [u8; 128] = [2u8; 128];
const UNTOUCHED_FIRST_VALUE: [u8; 128] = [3u8; 128];

async fn reachable_pages_at<V: Vfs + Clone>(
    db: &Db<V>,
    commit: CommitId,
) -> std::collections::BTreeSet<u64> {
    let reader = db.begin_read_at(commit).await.unwrap();
    let mut pages = std::collections::BTreeSet::new();
    for root_page_id in [reader.root_page_id(), reader.catalog_root_page_id()] {
        crate::btree::BTree::open(
            db.pager.clone(),
            db.realm_id,
            root_page_id,
            reader.next_page_id(),
            db.page_size,
        )
        .collect_all_page_ids(&mut pages)
        .await
        .unwrap();
    }
    pages
}

/// Export a full snapshot holding three retained rows and three chained deltas.
/// The last delta overwrites pages of the two older rows and none of the newest.
///
/// `untouched` rewrites one key, so it frees a leaf and a root `overwritten` reaches.
/// Under `Count(3)` those pages become drawable once `untouched` is the oldest row.
/// Pages `untouched` itself reaches are freed later, so their tags stay above the floor.
/// The last delta draws more pages than the free list can supply, so it takes them all.
async fn export_deltas_overwriting_older_rows(
    src_dir: &std::path::Path,
    snap_dir: &std::path::Path,
    delta_dirs: &[std::path::PathBuf; 3],
) -> RetainedCommits {
    let source = make_db_with_options(
        src_dir,
        OpenOptions::default().with_commit_history_retain(RetainPolicy::Count(3)),
    )
    .await;
    let mut commits = Vec::new();
    for value in [&OLDEST_VALUE, &OVERWRITTEN_VALUE] {
        let mut write = source.begin_write().await.unwrap();
        for index in 0..PINNED_KEYS {
            write.put(&pinned_key(index), value).await.unwrap();
        }
        commits.push(write.commit().await.unwrap());
    }
    let (oldest, overwritten) = (commits[0], commits[1]);
    let untouched = {
        let mut write = source.begin_write().await.unwrap();
        write
            .put(&pinned_key(0), &UNTOUCHED_FIRST_VALUE)
            .await
            .unwrap();
        write.commit().await.unwrap()
    };
    let overwritten_pages = reachable_pages_at(&source, overwritten).await;
    let untouched_pages = reachable_pages_at(&source, untouched).await;
    source.snapshot_to(snap_dir).await.unwrap();

    for (round, delta_dir) in delta_dirs.iter().enumerate() {
        let base = source.latest_commit();
        let mut write = source.begin_write().await.unwrap();
        if round == 2 {
            for index in 0u32..64 {
                write
                    .put(
                        format!("claim-{index:05}").as_bytes(),
                        &vec![0xC3; PAGE * 2],
                    )
                    .await
                    .unwrap();
            }
        } else {
            write.put(b"filler", &[round as u8]).await.unwrap();
        }
        write.commit().await.unwrap();
        source
            .snapshot_incremental_to(base, delta_dir)
            .await
            .unwrap();
        assert!(
            untouched_pages.is_disjoint(&delta_page_ids(delta_dir)),
            "setup error: delta {round} overwrites a page of the newest row"
        );
    }
    assert!(
        !overwritten_pages.is_disjoint(&delta_page_ids(&delta_dirs[2])),
        "setup error: the last delta overwrites no page of the middle row"
    );
    RetainedCommits {
        oldest,
        overwritten,
        untouched,
    }
}

async fn assert_reads_untouched_commit<V: Vfs + Clone>(reader: &crate::ReadTxn<'_, V>) {
    for index in 0..PINNED_KEYS {
        let expected = if index == 0 {
            UNTOUCHED_FIRST_VALUE
        } else {
            OVERWRITTEN_VALUE
        };
        assert_eq!(
            reader.get(&pinned_key(index)).await.unwrap().as_deref(),
            Some(expected.as_slice()),
            "key {index} left the retained commit"
        );
    }
    assert_eq!(reader.get(b"filler").await.unwrap(), None);
}

/// The row reads its values, and each older row reports `CommitGone` with the row as oldest.
async fn assert_only_the_untouched_row_remains<V: Vfs + Clone>(
    follower: &Db<V>,
    commits: &RetainedCommits,
) {
    let reader = follower.begin_read_at(commits.untouched).await.unwrap();
    assert_eq!(reader.commit_id(), commits.untouched);
    assert_reads_untouched_commit(&reader).await;
    drop(reader);
    for commit in [commits.overwritten, commits.oldest] {
        match follower.begin_read_at(commit).await {
            Err(PagedbError::CommitGone {
                commit: gone,
                oldest_available,
            }) => {
                assert_eq!(gone, commit);
                assert_eq!(oldest_available, commits.untouched);
            }
            Err(error) => panic!("begin_read_at({commit:?}) failed: {error:?}"),
            Ok(_) => panic!("begin_read_at({commit:?}) admitted a reader over newer pages"),
        }
    }
}

/// A delta overwrites pages of one retained row. That row and every older row leave
/// the history. A newer row the delta does not reach keeps reading its own values.
#[tokio::test(flavor = "current_thread")]
async fn apply_prunes_only_the_retained_commits_it_overwrote() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dirs = [tempdir(), tempdir(), tempdir()];
    let commits = export_deltas_overwriting_older_rows(&src_dir, &snap_dir, &delta_dirs).await;

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    assert_eq!(
        follower.latest_commit(),
        commits.untouched,
        "setup error: the follower did not restore at the newest retained row"
    );
    assert!(
        follower.begin_read_at(commits.overwritten).await.is_ok(),
        "setup error: the follower does not retain the middle row"
    );

    for delta_dir in &delta_dirs {
        follower.apply_incremental(delta_dir).await.unwrap();
    }

    assert_only_the_untouched_row_remains(&follower, &commits).await;
    let report = run_deep_walk(&follower).await.unwrap();
    assert!(report.is_clean(), "follower after a prune: {report:?}");

    drop(follower);
    for dir in [&src_dir, &snap_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
    for dir in &delta_dirs {
        std::fs::remove_dir_all(dir).ok();
    }
}

/// A prune reaches disk with the apply that made it. A reopen keeps a partial cut,
/// and keeps a cut that removed every row.
#[tokio::test(flavor = "current_thread")]
async fn pruned_history_stays_pruned_after_a_reopen() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();
    let delta_dirs = [tempdir(), tempdir(), tempdir()];
    let commits = export_deltas_overwriting_older_rows(&src_dir, &snap_dir, &delta_dirs).await;

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    for delta_dir in &delta_dirs {
        follower.apply_incremental(delta_dir).await.unwrap();
    }
    drop(follower);

    let reopened = Db::<TokioVfs>::open_read_only(
        TokioVfs::new(&dst_dir),
        KEK,
        PAGE,
        REALM,
        OpenOptions::default(),
    )
    .await
    .unwrap();
    assert_only_the_untouched_row_remains(&reopened, &commits).await;
    let report = run_deep_walk(&reopened).await.unwrap();
    assert!(report.is_clean(), "reopen after a prune: {report:?}");
    drop(reopened);

    let whole_src_dir = tempdir();
    let whole_snap_dir = tempdir();
    let whole_dst_dir = tempdir();
    let whole_delta_dirs = [tempdir(), tempdir(), tempdir()];
    let pinned_commit =
        export_deltas_rewriting_a_pinned_commit(&whole_src_dir, &whole_snap_dir, &whole_delta_dirs)
            .await;
    let restored =
        Db::<TokioVfs>::restore_from(&whole_snap_dir, &whole_dst_dir, OpenOptions::default(), KEK)
            .await
            .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    for delta_dir in &whole_delta_dirs {
        follower.apply_incremental(delta_dir).await.unwrap();
    }
    assert_eq!(
        follower.writer.lock().await.commit_history_root_page_id,
        0,
        "setup error: the cut left a history row"
    );
    drop(follower);

    let reopened = Db::<TokioVfs>::open_read_only(
        TokioVfs::new(&whole_dst_dir),
        KEK,
        PAGE,
        REALM,
        OpenOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            reopened.begin_read_at(pinned_commit).await,
            Err(PagedbError::CommitGone { commit, .. }) if commit == pinned_commit
        ),
        "a reopen restored a pruned commit"
    );
    assert_reads_rewritten_values(&reopened).await;
    let report = run_deep_walk(&reopened).await.unwrap();
    assert!(report.is_clean(), "reopen after a whole cut: {report:?}");

    drop(reopened);
    for dir in [
        &src_dir,
        &snap_dir,
        &dst_dir,
        &whole_src_dir,
        &whole_snap_dir,
        &whole_dst_dir,
    ] {
        std::fs::remove_dir_all(dir).ok();
    }
    for dir in delta_dirs.iter().chain(&whole_delta_dirs) {
        std::fs::remove_dir_all(dir).ok();
    }
}

/// Chaining deltas is not a two-delta trick: an ordinary write-churn workload
/// must keep replicating by delta indefinitely.
///
/// Each round frees half the working set, refills it, and overwrites the
/// surviving half in place — the shape that recycles page ids fastest, including
/// the ids hosting the follower's own free-list chain and commit-history tree.
/// Every round must apply, land on that round's commit, read back that round's
/// generation, and deep-walk clean. A single refusal fails the test: needing a
/// full snapshot to get past ordinary churn is the defect this asserts against.
#[tokio::test(flavor = "current_thread")]
async fn chained_deltas_survive_many_rounds_of_delete_and_refill_churn() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;

    {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..512 {
            write
                .put(format!("k{i:05}").as_bytes(), &[0xAA; 128])
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    source.snapshot_to(&snap_dir).await.unwrap();

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let mut delta_target = source.latest_commit();
    let mut cleanup_dirs = vec![src_dir.clone(), snap_dir.clone(), dst_dir.clone()];

    for round in 0u32..12 {
        let round_base = delta_target;
        {
            let mut write = source.begin_write().await.unwrap();
            for i in 0u32..256 {
                write.delete(format!("k{i:05}").as_bytes()).await.unwrap();
            }
            write.commit().await.unwrap();
        }
        {
            let mut write = source.begin_write().await.unwrap();
            for i in 0u32..256 {
                write
                    .put(format!("k{i:05}").as_bytes(), &[round as u8; 128])
                    .await
                    .unwrap();
            }
            write.commit().await.unwrap();
        }
        {
            let mut write = source.begin_write().await.unwrap();
            for i in 256u32..512 {
                write
                    .put(format!("k{i:05}").as_bytes(), &[round as u8; 128])
                    .await
                    .unwrap();
            }
            write.commit().await.unwrap();
        }

        delta_target = source.latest_commit();
        let delta_dir = tempdir();
        cleanup_dirs.push(delta_dir.clone());
        source
            .snapshot_incremental_to(round_base, &delta_dir)
            .await
            .unwrap_or_else(|e| panic!("round {round}: incremental export must succeed: {e:?}"));

        follower
            .apply_incremental(&delta_dir)
            .await
            .unwrap_or_else(|e| panic!("round {round}: chained delta must apply: {e:?}"));

        assert_eq!(
            follower.latest_commit(),
            delta_target,
            "round {round}: the apply must land on the delta's target commit"
        );
        let report = run_deep_walk(&follower).await.unwrap();
        assert!(
            report.orphan_page_ids.is_empty(),
            "round {round}: no orphan pages, got {:?}",
            report.orphan_page_ids
        );
        assert!(
            report.is_clean(),
            "round {round}: deep-walk report must be clean: {report:?}"
        );
        let rtxn = follower.begin_read().await.unwrap();
        for i in 0u32..512 {
            assert_eq!(
                rtxn.get(format!("k{i:05}").as_bytes())
                    .await
                    .unwrap()
                    .as_deref(),
                Some(vec![round as u8; 128].as_slice()),
                "round {round}: key k{i:05} should reflect this round's generation"
            );
        }
        drop(rtxn);
        assert!(
            !dst_dir.join("main.db.applying").exists(),
            "round {round}: a completed apply must leave no staged image behind"
        );

        // Re-applying a delta the follower has already absorbed must fail on the
        // manifest's base commit, not silently redo the work.
        let replay = follower.apply_incremental(&delta_dir).await;
        assert!(
            matches!(
                replay,
                Err(PagedbError::SnapshotIncompatible { field }) if field == "base_commit"
            ),
            "round {round}: replaying a completed delta must fail on base_commit, got {replay:?}"
        );
    }

    drop(follower);
    drop(source);
    for dir in cleanup_dirs {
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// A replication client's error handling must survive being right either way.
///
/// `SnapshotBasePageReused` is still a reachable refusal -- a delta record that
/// names a page the base commit is still reading through is not something any
/// well-formed export produces, and it is refused before anything is staged.
/// Ordinary churn is no longer a cause of it (see
/// `chained_deltas_survive_many_rounds_of_delete_and_refill_churn`, which
/// requires every round to apply), so a client that treats the refusal as fatal
/// and a client that falls back to a full snapshot must both stay consistent.
/// This test drives 12 rounds of that churn and, on every round, accepts exactly
/// two outcomes -- clean apply, or refusal-plus-full-snapshot-remedy -- and
/// fails loudly on anything else, so the fallback path keeps being exercised
/// end-to-end without pinning which branch a given build takes.
#[tokio::test(flavor = "current_thread")]
async fn a_follower_stays_consistent_across_churn_by_falling_back_to_a_full_snapshot() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;

    // A large working set, so deletes free interior pages, not just one leaf.
    {
        let mut write = source.begin_write().await.unwrap();
        for i in 0u32..512 {
            write
                .put(format!("k{i:05}").as_bytes(), &[0xAA; 128])
                .await
                .unwrap();
        }
        write.commit().await.unwrap();
    }
    source.snapshot_to(&snap_dir).await.unwrap();

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let mut follower = restored.promote_to_follower().await.unwrap();

    let mut delta_target = source.latest_commit();
    let mut cleanup_dirs = vec![src_dir.clone(), snap_dir.clone(), dst_dir.clone()];
    let mut ok_rounds = 0u32;
    let mut refused_rounds = 0u32;

    for round in 0u32..12 {
        let round_base = delta_target;

        // Pre-round follower state, needed only if this round's delta gets
        // refused -- the refusal must be a pure no-op.
        let pre_round_commit = follower.latest_commit();
        let pre_round_values: Vec<(String, Option<bytes::Bytes>)> = {
            let rtxn = follower.begin_read().await.unwrap();
            let mut values = Vec::with_capacity(512);
            for i in 0u32..512 {
                let key = format!("k{i:05}");
                let value = rtxn.get(key.as_bytes()).await.unwrap();
                values.push((key, value));
            }
            values
        };

        // Ordinary churn: free half the working set, refill it with this
        // round's generation, and overwrite the surviving half in place. Both
        // the refill and the in-place overwrite draw on/recycle freed pages,
        // which is exactly the condition that can hit a follower-held id.
        {
            let mut write = source.begin_write().await.unwrap();
            for i in 0u32..256 {
                write.delete(format!("k{i:05}").as_bytes()).await.unwrap();
            }
            write.commit().await.unwrap();
        }
        {
            let mut write = source.begin_write().await.unwrap();
            for i in 0u32..256 {
                write
                    .put(format!("k{i:05}").as_bytes(), &[round as u8; 128])
                    .await
                    .unwrap();
            }
            write.commit().await.unwrap();
        }
        {
            let mut write = source.begin_write().await.unwrap();
            for i in 256u32..512 {
                write
                    .put(format!("k{i:05}").as_bytes(), &[round as u8; 128])
                    .await
                    .unwrap();
            }
            write.commit().await.unwrap();
        }

        delta_target = source.latest_commit();
        let delta_dir = tempdir();
        cleanup_dirs.push(delta_dir.clone());
        source
            .snapshot_incremental_to(round_base, &delta_dir)
            .await
            .unwrap_or_else(|e| panic!("round {round}: incremental export must succeed: {e:?}"));

        match follower.apply_incremental(&delta_dir).await {
            Ok(_) => {
                ok_rounds += 1;
                assert_eq!(
                    follower.latest_commit(),
                    delta_target,
                    "round {round}: a successful apply must land on the delta's target commit"
                );
                let report = run_deep_walk(&follower).await.unwrap();
                assert!(
                    report.orphan_page_ids.is_empty(),
                    "round {round}: a successful apply must leave no orphan pages, got {:?}",
                    report.orphan_page_ids
                );
                assert!(
                    report.is_clean(),
                    "round {round}: a successful apply must leave a clean deep-walk report: {report:?}"
                );
                let rtxn = follower.begin_read().await.unwrap();
                for i in 0u32..512 {
                    assert_eq!(
                        rtxn.get(format!("k{i:05}").as_bytes())
                            .await
                            .unwrap()
                            .as_deref(),
                        Some(vec![round as u8; 128].as_slice()),
                        "round {round}: key k{i:05} should reflect this round's generation after a successful apply"
                    );
                }
            }
            Err(PagedbError::SnapshotBasePageReused { .. }) => {
                refused_rounds += 1;

                // The refusal must be a pure no-op on the follower that was
                // asked to apply the delta.
                assert_eq!(
                    follower.latest_commit(),
                    pre_round_commit,
                    "round {round}: a refused apply must not advance the follower's commit"
                );
                {
                    let rtxn = follower.begin_read().await.unwrap();
                    for (key, expected) in &pre_round_values {
                        assert_eq!(
                            &rtxn.get(key.as_bytes()).await.unwrap(),
                            expected,
                            "round {round}: key {key} must read back exactly as before the refused apply"
                        );
                    }
                }
                let report = run_deep_walk(&follower).await.unwrap();
                assert!(
                    report.orphan_page_ids.is_empty(),
                    "round {round}: a refused apply must not leave orphan pages, got {:?}",
                    report.orphan_page_ids
                );
                assert!(
                    report.is_clean(),
                    "round {round}: a refused apply must leave a clean deep-walk report: {report:?}"
                );

                // The documented remedy: fall back to a full snapshot and keep
                // going with a brand-new follower built from it.
                let full_snap_dir = tempdir();
                let full_dst_dir = tempdir();
                cleanup_dirs.push(full_snap_dir.clone());
                cleanup_dirs.push(full_dst_dir.clone());

                source
                    .snapshot_to(&full_snap_dir)
                    .await
                    .unwrap_or_else(|e| {
                        panic!("round {round}: full-snapshot remedy export must succeed: {e:?}")
                    });
                let full_restored = Db::<TokioVfs>::restore_from(
                    &full_snap_dir,
                    &full_dst_dir,
                    OpenOptions::default(),
                    KEK,
                )
                .await
                .unwrap_or_else(|e| {
                    panic!("round {round}: full-snapshot remedy restore must succeed: {e:?}")
                });
                let new_follower = full_restored
                    .promote_to_follower()
                    .await
                    .unwrap_or_else(|e| {
                        panic!("round {round}: full-snapshot remedy promotion must succeed: {e:?}")
                    });

                assert_eq!(
                    new_follower.latest_commit(),
                    delta_target,
                    "round {round}: the remedy follower must land on the source's current commit"
                );
                let report = run_deep_walk(&new_follower).await.unwrap();
                assert!(
                    report.orphan_page_ids.is_empty(),
                    "round {round}: the remedy follower must have no orphan pages, got {:?}",
                    report.orphan_page_ids
                );
                assert!(
                    report.is_clean(),
                    "round {round}: the remedy follower must deep-walk clean: {report:?}"
                );
                let rtxn = new_follower.begin_read().await.unwrap();
                for i in 0u32..512 {
                    assert_eq!(
                        rtxn.get(format!("k{i:05}").as_bytes())
                            .await
                            .unwrap()
                            .as_deref(),
                        Some(vec![round as u8; 128].as_slice()),
                        "round {round}: key k{i:05} should reflect this round's generation on the remedy follower"
                    );
                }
                drop(rtxn);

                drop(follower);
                follower = new_follower;
            }
            Err(other) => panic!(
                "round {round}: unexpected error, only Ok or SnapshotBasePageReused are acceptable outcomes of chaining a delta: {other:?}"
            ),
        }
    }

    // Neither branch is required to occur. Which rounds apply and which are
    // refused depends on the ids the producer's allocator happens to recycle,
    // and that shifts with build configuration. Asserting a count here would pin
    // a scheduling accident, so this test asserts only the property that must
    // hold either way — every round ends applied-and-clean or
    // refused-and-unchanged, never anything else, and the follower is
    // consistent at the end. Each branch is proved deterministically on its own:
    // the clean apply by `chained_deltas_survive_many_rounds_of_delete_and_refill_churn`,
    // the refusal by
    // `apply_incremental_refuses_to_overwrite_a_base_live_page_without_mutating_base`.
    assert_eq!(
        ok_rounds + refused_rounds,
        12,
        "every round must end in one of the two acceptable outcomes"
    );

    drop(follower);
    drop(source);
    for dir in cleanup_dirs {
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// A `TokioVfs` whose A/B header slots — in `main.db` or in the staged image an
/// apply builds beside it — can be made unwritable.
///
/// The delta pages and relocated metadata an incremental apply writes land at
/// page 4 and above, so rejecting writes below that boundary stops an apply
/// exactly between "the target image is fully assembled" and "its header names
/// the target", which is the last durable boundary before the swap.
#[derive(Clone)]
struct HeaderFaultVfs {
    inner: TokioVfs,
    fail_header_writes: Arc<AtomicBool>,
}

impl HeaderFaultVfs {
    fn new(root: &std::path::Path) -> Self {
        Self {
            inner: TokioVfs::new(root),
            fail_header_writes: Arc::new(AtomicBool::new(false)),
        }
    }

    fn fail_header_writes(&self, fail: bool) {
        self.fail_header_writes.store(fail, Ordering::SeqCst);
    }

    fn injected() -> PagedbError {
        PagedbError::Io(std::io::Error::other("injected header swap interruption"))
    }
}

impl Vfs for HeaderFaultVfs {
    type File = HeaderFaultFile;
    type LockHandle = TokioLockHandle;

    async fn open(&self, path: &str, mode: OpenMode) -> crate::Result<Self::File> {
        Ok(HeaderFaultFile {
            inner: self.inner.open(path, mode).await?,
            is_main_db: path == "/main.db" || path == "/main.db.applying",
            fail_header_writes: self.fail_header_writes.clone(),
        })
    }

    async fn remove(&self, path: &str) -> crate::Result<()> {
        self.inner.remove(path).await
    }

    async fn rename(&self, from: &str, to: &str) -> crate::Result<()> {
        self.inner.rename(from, to).await
    }

    async fn list_dir(&self, path: &str) -> crate::Result<Vec<String>> {
        self.inner.list_dir(path).await
    }

    async fn mkdir_all(&self, path: &str) -> crate::Result<()> {
        self.inner.mkdir_all(path).await
    }

    async fn sync_dir(&self, path: &str) -> crate::Result<()> {
        self.inner.sync_dir(path).await
    }

    async fn lock_exclusive(&self, path: &str) -> crate::Result<Self::LockHandle> {
        self.inner.lock_exclusive(path).await
    }

    async fn lock_shared(&self, path: &str) -> crate::Result<Self::LockHandle> {
        self.inner.lock_shared(path).await
    }

    fn root_path(&self) -> Option<&std::path::Path> {
        Some(self.inner.root_path())
    }
}

struct HeaderFaultFile {
    inner: TokioFile,
    is_main_db: bool,
    fail_header_writes: Arc<AtomicBool>,
}

impl HeaderFaultFile {
    /// A single-page write into slot A or B. The length test matters: cloning
    /// the base into the staged image also writes over those offsets, in
    /// multi-page chunks, and that copy is not the boundary under test.
    fn rejects(&self, offset: u64, len: usize) -> bool {
        self.is_main_db
            && self.fail_header_writes.load(Ordering::SeqCst)
            && offset < 2 * PAGE as u64
            && len == PAGE
    }
}

impl VfsFile for HeaderFaultFile {
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> crate::Result<usize> {
        self.inner.read_at(offset, buf).await
    }

    async fn read_at_vectored(&self, reqs: &mut [ReadReq<'_>]) -> crate::Result<()> {
        self.inner.read_at_vectored(reqs).await
    }

    async fn write_at(&mut self, offset: u64, buf: &[u8]) -> crate::Result<usize> {
        if self.rejects(offset, buf.len()) {
            return Err(HeaderFaultVfs::injected());
        }
        self.inner.write_at(offset, buf).await
    }

    async fn write_at_vectored(&mut self, reqs: &[WriteReq<'_>]) -> crate::Result<()> {
        if reqs
            .iter()
            .any(|req| self.rejects(req.offset, req.buf.len()))
        {
            return Err(HeaderFaultVfs::injected());
        }
        self.inner.write_at_vectored(reqs).await
    }

    async fn sync(&mut self) -> crate::Result<()> {
        self.inner.sync().await
    }

    async fn sync_data(&mut self) -> crate::Result<()> {
        self.inner.sync_data().await
    }

    async fn truncate(&mut self, len: u64) -> crate::Result<()> {
        self.inner.truncate(len).await
    }

    async fn len(&self) -> crate::Result<u64> {
        self.inner.len().await
    }

    async fn is_empty(&self) -> crate::Result<bool> {
        self.inner.is_empty().await
    }

    fn supports_direct_io(&self) -> bool {
        self.inner.supports_direct_io()
    }
}

/// The stamp must beat the delta to disk. A byte copy interrupted at its image swap
/// holds no delta page in `main.db`, and it already refuses `Standalone`.
#[tokio::test(flavor = "current_thread")]
async fn a_byte_copy_interrupted_at_its_first_image_swap_already_refuses_standalone() {
    let src_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;
    let mut txn = source.begin_write().await.unwrap();
    txn.put(b"base", b"base-value").await.unwrap();
    let base_commit = txn.commit().await.unwrap();
    drop(source);
    std::fs::copy(src_dir.join("main.db"), dst_dir.join("main.db")).unwrap();

    let source = make_db(&src_dir).await;
    let mut txn = source.begin_write().await.unwrap();
    txn.put(b"target", b"target-value").await.unwrap();
    txn.commit().await.unwrap();
    source
        .snapshot_incremental_to(base_commit, &delta_dir)
        .await
        .unwrap();
    drop(source);

    let fault_vfs = RenameFaultVfs::new(&dst_dir);
    let follower = Db::open_follower(fault_vfs.clone(), KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap();
    fault_vfs.fail_main_db_renames(true);
    assert!(follower.apply_incremental(&delta_dir).await.is_err());
    fault_vfs.fail_main_db_renames(false);
    drop(follower);

    let standalone = Db::open(
        TokioVfs::new(&dst_dir),
        KEK,
        PAGE,
        REALM,
        OpenOptions::default(),
    )
    .await;
    assert!(matches!(standalone, Err(PagedbError::RestoredNotPromoted)));
    let reopened = Db::<TokioVfs>::open_read_only(
        TokioVfs::new(&dst_dir),
        KEK,
        PAGE,
        REALM,
        OpenOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(reopened.latest_commit(), base_commit);

    drop(reopened);
    for dir in [&src_dir, &delta_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
}

/// An apply interrupted at its commit point — the rename of the fully sealed
/// staged image over `main.db` — leaves the follower wholly at the base commit.
///
/// This is the boundary that matters most: on the far side of it the target is
/// complete on disk, header and all, and only the rename decides which of the
/// two states the store is. Nothing of the target may be observable until it
/// lands, and the retry must be able to run the whole apply again from the base.
#[tokio::test(flavor = "current_thread")]
async fn apply_interrupted_at_the_image_swap_stays_at_the_base_commit_then_retries_through() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;
    {
        let mut txn = source.begin_write().await.unwrap();
        txn.put(b"base", b"base-value").await.unwrap();
        txn.commit().await.unwrap();
    }
    let base_commit = source.latest_commit();
    source.snapshot_to(&snap_dir).await.unwrap();
    {
        let mut txn = source.begin_write().await.unwrap();
        txn.put(b"target", b"target-value").await.unwrap();
        txn.commit().await.unwrap();
    }
    let target_commit = source.latest_commit();
    source
        .snapshot_incremental_to(base_commit, &delta_dir)
        .await
        .unwrap();
    drop(source);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    drop(restored);

    let fault_vfs = RenameFaultVfs::new(&dst_dir);
    let follower = Db::open_read_only(fault_vfs.clone(), KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap()
        .promote_to_follower()
        .await
        .unwrap();
    fault_vfs.fail_main_db_renames(true);
    assert!(
        follower.apply_incremental(&delta_dir).await.is_err(),
        "a refused image swap must fail the apply"
    );
    fault_vfs.fail_main_db_renames(false);
    drop(follower);

    let reopened = Db::<TokioVfs>::open_read_only(
        TokioVfs::new(&dst_dir),
        KEK,
        PAGE,
        REALM,
        OpenOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        reopened.latest_commit(),
        base_commit,
        "an unswapped image leaves the follower at its base commit"
    );
    {
        let read = reopened.begin_read().await.unwrap();
        assert_eq!(
            read.get(b"base").await.unwrap().as_deref(),
            Some(b"base-value".as_slice())
        );
        assert!(
            read.get(b"target").await.unwrap().is_none(),
            "no part of the target commit may be observable before the swap"
        );
    }
    let report = run_deep_walk(&reopened).await.unwrap();
    assert!(
        report.is_clean(),
        "interrupted apply left the follower unsound: {report:?}"
    );

    let retried = reopened.promote_to_follower().await.unwrap();
    retried.apply_incremental(&delta_dir).await.unwrap();
    assert_eq!(
        retried.latest_commit(),
        target_commit,
        "the retry must carry the follower to the delta's target"
    );
    {
        let read = retried.begin_read().await.unwrap();
        assert_eq!(
            read.get(b"target").await.unwrap().as_deref(),
            Some(b"target-value".as_slice())
        );
        assert_eq!(
            read.get(b"base").await.unwrap().as_deref(),
            Some(b"base-value".as_slice())
        );
    }
    let report = run_deep_walk(&retried).await.unwrap();
    assert!(
        report.is_clean(),
        "completed apply after an interrupted swap: {report:?}"
    );
    assert!(
        !dst_dir.join("main.db.applying").exists(),
        "a completed apply must leave no staged image behind"
    );

    drop(retried);
    for dir in [&src_dir, &snap_dir, &delta_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
}

/// An incremental apply interrupted while sealing its staged image leaves the
/// follower wholly at the base commit, and a later apply of the very same delta
/// carries it all the way to the target.
///
/// The whole target is already assembled in the scratch when its header write is
/// refused — the last durable boundary before the rename that commits it — so
/// the two halves of the property are what matter: nothing of the target may be
/// observable while no durable header names it, and the scratch left behind must
/// not block the retry that finishes the transfer.
#[tokio::test(flavor = "current_thread")]
async fn apply_interrupted_at_the_header_swap_stays_at_the_base_commit_then_retries_through() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;
    {
        let mut txn = source.begin_write().await.unwrap();
        txn.put(b"base", b"base-value").await.unwrap();
        txn.commit().await.unwrap();
    }
    let base_commit = source.latest_commit();
    source.snapshot_to(&snap_dir).await.unwrap();
    {
        let mut txn = source.begin_write().await.unwrap();
        txn.put(b"target", b"target-value").await.unwrap();
        txn.commit().await.unwrap();
    }
    let target_commit = source.latest_commit();
    source
        .snapshot_incremental_to(base_commit, &delta_dir)
        .await
        .unwrap();
    drop(source);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    drop(restored);

    // Refuse the header swap the apply ends with, after its delta pages and
    // journal sidecar are already durable.
    let fault_vfs = HeaderFaultVfs::new(&dst_dir);
    let follower = Db::open_read_only(fault_vfs.clone(), KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap()
        .promote_to_follower()
        .await
        .unwrap();
    fault_vfs.fail_header_writes(true);
    assert!(
        follower.apply_incremental(&delta_dir).await.is_err(),
        "a refused header swap must fail the apply"
    );
    fault_vfs.fail_header_writes(false);
    drop(follower);

    let reopened = Db::<TokioVfs>::open_read_only(
        TokioVfs::new(&dst_dir),
        KEK,
        PAGE,
        REALM,
        OpenOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        reopened.latest_commit(),
        base_commit,
        "an unswapped header leaves the follower at its base commit"
    );
    {
        let read = reopened.begin_read().await.unwrap();
        assert_eq!(
            read.get(b"base").await.unwrap().as_deref(),
            Some(b"base-value".as_slice())
        );
        assert!(
            read.get(b"target").await.unwrap().is_none(),
            "no part of the target commit may be observable before its header is durable"
        );
    }
    let report = run_deep_walk(&reopened).await.unwrap();
    assert!(
        report.is_clean(),
        "interrupted apply left the follower unsound: {report:?}"
    );

    let retried = reopened.promote_to_follower().await.unwrap();
    retried.apply_incremental(&delta_dir).await.unwrap();
    assert_eq!(
        retried.latest_commit(),
        target_commit,
        "the retry must carry the follower to the delta's target"
    );
    {
        let read = retried.begin_read().await.unwrap();
        assert_eq!(
            read.get(b"target").await.unwrap().as_deref(),
            Some(b"target-value".as_slice())
        );
        assert_eq!(
            read.get(b"base").await.unwrap().as_deref(),
            Some(b"base-value".as_slice())
        );
    }
    let report = run_deep_walk(&retried).await.unwrap();
    assert!(
        report.is_clean(),
        "completed apply after an interruption: {report:?}"
    );
    assert!(
        !dst_dir.join("main.db.applying").exists(),
        "a completed apply must leave no staged image behind"
    );

    drop(retried);
    for dir in [&src_dir, &snap_dir, &delta_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
}

// ---------------------------------------------------------------------------
// Readers and the incremental image swap.
// ---------------------------------------------------------------------------

/// A reader pinned across a completed apply keeps reading its own generation.
///
/// The apply renames a different file over `main.db` and drops every cached
/// main page, so a pinned `ReadTxn` resolves its base page ids out of the
/// target image. That is safe by construction rather than by luck: a delta is
/// defined as target-reachable minus base-reader-visible and is refused if it
/// names a base-reader-visible page, and the image it is written into is a copy
/// of the base — so every page the pinned reader can reach still holds its base
/// bytes after the swap. This is the property that makes "a follower may apply
/// while it serves reads" coherent, so it is asserted on values rather than
/// left implied by the delta-planning code.
#[tokio::test(flavor = "current_thread")]
async fn a_reader_pinned_across_an_apply_keeps_reading_its_own_generation() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let db = make_db(&src_dir).await;
    {
        let mut txn = db.begin_write().await.unwrap();
        for index in 0u32..256 {
            txn.put(format!("k{index:05}").as_bytes(), b"base-generation")
                .await
                .unwrap();
        }
        txn.commit().await.unwrap();
    }
    let base_commit = db.latest_commit();
    db.snapshot_to(&snap_dir).await.unwrap();
    // Supersede every key the pinned reader will touch, so the target's own
    // pages carry visibly different bytes for the same keys.
    {
        let mut txn = db.begin_write().await.unwrap();
        for index in 0u32..256 {
            txn.put(format!("k{index:05}").as_bytes(), b"target-generation")
                .await
                .unwrap();
        }
        txn.commit().await.unwrap();
    }
    let target_commit = db.latest_commit();
    db.snapshot_incremental_to(base_commit, &delta_dir)
        .await
        .unwrap();
    drop(db);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();

    let pinned = follower.begin_read().await.unwrap();
    assert_eq!(pinned.commit_id(), base_commit);
    // Read one key before the swap and the rest after, so the pin is exercised
    // both warm (cached) and cold (re-read from whatever file is live).
    assert_eq!(
        pinned.get(b"k00000").await.unwrap().as_deref(),
        Some(b"base-generation".as_slice())
    );

    follower.apply_incremental(&delta_dir).await.unwrap();
    assert_eq!(follower.latest_commit(), target_commit);

    for index in 0u32..256 {
        let key = format!("k{index:05}");
        assert_eq!(
            pinned.get(key.as_bytes()).await.unwrap().as_deref(),
            Some(b"base-generation".as_slice()),
            "{key}: a pinned reader must never resolve its own page ids to target bytes"
        );
    }
    assert_eq!(
        pinned.commit_id(),
        base_commit,
        "the pin must not have moved"
    );
    drop(pinned);

    // And a reader admitted after the apply sees the target, so the two
    // generations are genuinely different bytes rather than an unchanged store.
    {
        let fresh = follower.begin_read().await.unwrap();
        assert_eq!(fresh.commit_id(), target_commit);
        assert_eq!(
            fresh.get(b"k00000").await.unwrap().as_deref(),
            Some(b"target-generation".as_slice())
        );
    }

    let report = run_deep_walk(&follower).await.unwrap();
    assert!(
        report.is_clean(),
        "follower after a pinned apply: {report:?}"
    );

    drop(follower);
    for dir in [&src_dir, &snap_dir, &delta_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
}

/// No reader may be admitted inside the apply's publication window.
///
/// Between the image swap and `publish_snapshot`, the live `main.db` is the
/// target image while the published snapshot still names base roots, and the
/// tombstone pin scan that decides whether a removed segment's file survives
/// has already run against `tracked_readers`. A reader admitted in that stretch
/// registers too late for the scan to see it and holds a base catalog that
/// names a segment file the apply has just renamed away — a snapshot that
/// describes a store that does not exist.
///
/// The apply is held inside that window and an admission is attempted there.
/// With reader admission closed for the whole stretch the attempt cannot
/// complete; the probe is bounded so a regression reports the inconsistency it
/// found rather than hanging.
#[tokio::test(flavor = "current_thread")]
async fn no_reader_is_admitted_inside_the_apply_publication_window() {
    let src_dir = tempdir();
    let snap_dir = tempdir();
    let delta_dir = tempdir();
    let dst_dir = tempdir();

    let source = make_db(&src_dir).await;
    let meta = {
        let mut writer = source
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        writer
            .append_page(SegmentPageKind::Data, b"window-segment")
            .await
            .unwrap();
        writer.seal().await.unwrap()
    };
    {
        let mut write = source.begin_write().await.unwrap();
        write.put(b"base", b"base-value").await.unwrap();
        write.link_segment("removed", &meta).await.unwrap();
        write.commit().await.unwrap();
    }
    let base_commit = source.latest_commit();
    source.snapshot_to(&snap_dir).await.unwrap();
    {
        let mut write = source.begin_write().await.unwrap();
        write.unlink_segment("removed").await.unwrap();
        write.commit().await.unwrap();
    }
    source
        .snapshot_incremental_to(base_commit, &delta_dir)
        .await
        .unwrap();
    drop(source);

    let restored = Db::<TokioVfs>::restore_from(&snap_dir, &dst_dir, OpenOptions::default(), KEK)
        .await
        .unwrap();
    let follower = restored.promote_to_follower().await.unwrap();
    let hook = Arc::new(VisibilityTestHook::default());
    follower.install_visibility_test_hook(hook.clone());

    let (applied, probe) = tokio::join!(follower.apply_incremental(&delta_dir), async {
        // Bounded so a build where the window is never reached fails on the
        // assertions below instead of hanging the suite.
        if tokio::time::timeout(
            std::time::Duration::from_secs(10),
            hook.apply_window_entered.notified(),
        )
        .await
        .is_err()
        {
            return None;
        }
        // `begin_read` also rendezvouses with this hook, after it has taken
        // admission and selected a snapshot. Leave the permit waiting so the
        // only thing that can hold the attempt up is admission itself.
        hook.allow_reader_registration.notify_one();
        let admitted =
            tokio::time::timeout(std::time::Duration::from_millis(250), follower.begin_read())
                .await;
        let observed = match admitted {
            // Admission stayed closed for the whole window: nothing to observe,
            // which is the outcome the gate exists to produce.
            Err(_elapsed) => None,
            Ok(reader) => {
                let reader = reader.expect("admission must not fail for any other reason");
                let names_removed = !reader.list_segments("removed").await.unwrap().is_empty();
                let opens_removed = reader.open_segment("removed").await.is_ok();
                let base_value = reader.get(b"base").await.unwrap();
                Some((names_removed, opens_removed, base_value))
            }
        };
        // Always release, so a failure surfaces as an assertion.
        hook.apply_window_release.notify_one();
        observed
    });

    // Every remaining read in this test is an ordinary one.
    follower.clear_visibility_test_hook();

    let stats = applied.expect("the apply itself must still complete");
    assert_eq!(
        stats.segments_tombstoned, 1,
        "this delta must remove a segment, or the publication window is never entered"
    );

    if let Some((names_removed, opens_removed, base_value)) = probe {
        assert_eq!(
            names_removed, opens_removed,
            "a reader admitted inside the publication window holds a catalog naming a \
             segment whose file the apply had already removed"
        );
        assert_eq!(
            base_value.as_deref(),
            Some(b"base-value".as_slice()),
            "an admitted reader must resolve its own generation's values"
        );
    }

    // The apply completed normally: the target is published and self-consistent.
    {
        let reader = follower.begin_read().await.unwrap();
        assert!(reader.list_segments("removed").await.unwrap().is_empty());
        assert!(reader.open_segment("removed").await.is_err());
        assert_eq!(
            reader.get(b"base").await.unwrap().as_deref(),
            Some(b"base-value".as_slice())
        );
    }
    let report = run_deep_walk(&follower).await.unwrap();
    assert!(
        report.is_clean(),
        "follower after a gated apply: {report:?}"
    );

    drop(follower);
    for dir in [&src_dir, &snap_dir, &delta_dir, &dst_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
}

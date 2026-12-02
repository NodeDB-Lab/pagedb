//! Secure delete for whole files: replaced `main.db` images, scratch images,
//! and transaction spill files.
//!
//! A handle opened before pagedb replaces or removes a file keeps that file's
//! bytes readable afterwards. These tests read through such a handle. Each "on"
//! test has an "off" twin that finds the bytes, so the scan can see what secure
//! delete removes. The store uses `PlaintextMac`, so row bytes reach disk as
//! plaintext.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pagedb::options::RetainPolicy;
use pagedb::vfs::memory::{MemFile, MemLockHandle, MemVfs};
use pagedb::vfs::{OpenMode, ReadReq, Vfs, VfsFile, WriteReq};
use pagedb::{CipherId, Db, OpenOptions, PagedbError, RealmId, run_deep_walk};

const PAGE: usize = 4096;
const KEK: [u8; 32] = [0x7B; 32];
const REALM: RealmId = RealmId::new([0x4D; 16]);
const MAIN_DB: &str = "/main.db";
const MARKER: &[u8] = b"PAGEDB-REPLACED-IMAGE-MARKER-c41e";
const ROWS: u32 = 60;

fn options(secure_delete: bool) -> OpenOptions {
    OpenOptions::default()
        .with_cipher(CipherId::PlaintextMac)
        .with_commit_history_retain(RetainPolicy::Disabled)
        .with_secure_delete(secure_delete)
}

async fn open<V: Vfs + Clone>(vfs: V, secure_delete: bool) -> Db<V> {
    Db::open(vfs, KEK, PAGE, REALM, options(secure_delete))
        .await
        .unwrap()
}

fn key(index: u32) -> String {
    format!("row{index:05}")
}

fn value() -> Vec<u8> {
    let mut value = MARKER.to_vec();
    value.resize(200, b'v');
    value
}

/// Commit rows whose values carry the marker. They stay live.
async fn write_marked_rows<V: Vfs + Clone>(db: &Db<V>) {
    let mut txn = db.begin_write().await.unwrap();
    for index in 0..ROWS {
        txn.put(key(index).as_bytes(), &value()).await.unwrap();
    }
    txn.commit().await.unwrap();
}

/// Delete half the rows, so the store holds free pages for compaction.
async fn delete_some_rows<V: Vfs + Clone>(db: &Db<V>) {
    let mut txn = db.begin_write().await.unwrap();
    for index in (0..ROWS).step_by(2) {
        assert!(txn.delete(key(index).as_bytes()).await.unwrap());
    }
    txn.commit().await.unwrap();
}

async fn assert_rows<V: Vfs + Clone>(db: &Db<V>, deleted_some: bool) {
    let read = db.begin_read().await.unwrap();
    for index in 0..ROWS {
        let got = read.get(key(index).as_bytes()).await.unwrap();
        if deleted_some && index % 2 == 0 {
            assert!(got.is_none());
        } else {
            assert_eq!(got.as_deref(), Some(value().as_slice()));
        }
    }
}

async fn assert_clean<V: Vfs + Clone>(db: &Db<V>) {
    let report = run_deep_walk(db).await.unwrap();
    assert!(report.is_clean(), "deep walk found damage: {report:?}");
}

async fn read_whole<F: VfsFile>(file: &F) -> Vec<u8> {
    let len = usize::try_from(file.len().await.unwrap()).unwrap();
    let mut bytes = vec![0u8; len];
    let mut offset = 0usize;
    while offset < len {
        let read = file
            .read_at(u64::try_from(offset).unwrap(), &mut bytes[offset..])
            .await
            .unwrap();
        assert_ne!(read, 0, "short read at {offset} of {len}");
        offset += read;
    }
    bytes
}

fn holds_marker(bytes: &[u8]) -> bool {
    bytes.windows(MARKER.len()).any(|window| window == MARKER)
}

fn all_zero(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&byte| byte == 0)
}

/// Whether any second name of `main.db` is still on disk.
async fn wipe_names_left(vfs: &MemVfs) -> bool {
    for slot in 0..8 {
        let path = format!("{MAIN_DB}.wipe.{slot}");
        if vfs.open(&path, OpenMode::Read).await.is_ok() {
            return true;
        }
    }
    false
}

/// Compact a store with live marked rows. Returns the bytes the replaced file
/// held afterwards.
async fn compact_and_read_replaced(secure_delete: bool) -> Vec<u8> {
    let vfs = MemVfs::new();
    let db = open(vfs.clone(), secure_delete).await;
    write_marked_rows(&db).await;
    delete_some_rows(&db).await;
    let replaced = vfs.open(MAIN_DB, OpenMode::Read).await.unwrap();

    let stats = db.compact_now().await.unwrap();
    assert!(!stats.declined_readers_pinned);
    assert_rows(&db, true).await;
    assert_clean(&db).await;
    assert!(
        !wipe_names_left(&vfs).await,
        "a finished wipe leaves no name"
    );
    read_whole(&replaced).await
}

#[tokio::test(flavor = "current_thread")]
async fn compaction_wipes_the_replaced_image() {
    let replaced = compact_and_read_replaced(true).await;
    assert!(all_zero(&replaced), "the replaced main.db kept bytes");
}

#[tokio::test(flavor = "current_thread")]
async fn compaction_without_secure_delete_keeps_the_replaced_image() {
    let replaced = compact_and_read_replaced(false).await;
    assert!(
        holds_marker(&replaced),
        "the replaced file must show its bytes, or the wipe test proves nothing"
    );
}

/// Rekey a store with live marked rows. Returns the bytes the replaced file
/// held afterwards.
async fn rekey_and_read_replaced(secure_delete: bool) -> Vec<u8> {
    let vfs = MemVfs::new();
    let db = open(vfs.clone(), secure_delete).await;
    write_marked_rows(&db).await;
    let replaced = vfs.open(MAIN_DB, OpenMode::Read).await.unwrap();

    db.rekey_db(KEK, 1).await.unwrap();
    assert_rows(&db, false).await;
    assert_clean(&db).await;
    assert!(
        !wipe_names_left(&vfs).await,
        "a finished wipe leaves no name"
    );
    read_whole(&replaced).await
}

#[tokio::test(flavor = "current_thread")]
async fn rekey_wipes_the_replaced_image() {
    let replaced = rekey_and_read_replaced(true).await;
    assert!(all_zero(&replaced), "the replaced main.db kept bytes");
}

#[tokio::test(flavor = "current_thread")]
async fn rekey_without_secure_delete_keeps_the_replaced_image() {
    let replaced = rekey_and_read_replaced(false).await;
    assert!(
        holds_marker(&replaced),
        "the replaced file must show its bytes, or the wipe test proves nothing"
    );
}

/// A `MemVfs` that can refuse to open a second name of `main.db` for writing.
/// That stops the zero fill, as a crash after the rename would.
#[derive(Clone)]
struct WipeFailVfs {
    inner: MemVfs,
    fail_wipes: Arc<AtomicBool>,
}

impl WipeFailVfs {
    fn new(inner: MemVfs) -> Self {
        Self {
            inner,
            fail_wipes: Arc::new(AtomicBool::new(false)),
        }
    }

    fn fail_wipes(&self, fail: bool) {
        self.fail_wipes.store(fail, Ordering::SeqCst);
    }
}

impl Vfs for WipeFailVfs {
    type File = WipeFailFile;
    type LockHandle = MemLockHandle;

    async fn open(&self, path: &str, mode: OpenMode) -> pagedb::Result<Self::File> {
        if path.contains(".wipe.")
            && !matches!(mode, OpenMode::Read)
            && self.fail_wipes.load(Ordering::SeqCst)
        {
            return Err(PagedbError::Io(std::io::Error::other(
                "injected wipe failure",
            )));
        }
        Ok(WipeFailFile {
            inner: self.inner.open(path, mode).await?,
        })
    }

    async fn remove(&self, path: &str) -> pagedb::Result<()> {
        self.inner.remove(path).await
    }

    async fn hard_link(&self, from: &str, to: &str) -> pagedb::Result<()> {
        self.inner.hard_link(from, to).await
    }

    async fn rename(&self, from: &str, to: &str) -> pagedb::Result<()> {
        self.inner.rename(from, to).await
    }

    async fn list_dir(&self, path: &str) -> pagedb::Result<Vec<String>> {
        self.inner.list_dir(path).await
    }

    async fn mkdir_all(&self, path: &str) -> pagedb::Result<()> {
        self.inner.mkdir_all(path).await
    }

    async fn sync_dir(&self, path: &str) -> pagedb::Result<()> {
        self.inner.sync_dir(path).await
    }

    async fn lock_exclusive(&self, path: &str) -> pagedb::Result<Self::LockHandle> {
        self.inner.lock_exclusive(path).await
    }

    async fn lock_shared(&self, path: &str) -> pagedb::Result<Self::LockHandle> {
        self.inner.lock_shared(path).await
    }
}

struct WipeFailFile {
    inner: MemFile,
}

impl VfsFile for WipeFailFile {
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> pagedb::Result<usize> {
        self.inner.read_at(offset, buf).await
    }

    async fn read_at_vectored(&self, reqs: &mut [ReadReq<'_>]) -> pagedb::Result<()> {
        self.inner.read_at_vectored(reqs).await
    }

    async fn write_at(&mut self, offset: u64, buf: &[u8]) -> pagedb::Result<usize> {
        self.inner.write_at(offset, buf).await
    }

    async fn write_at_vectored(&mut self, reqs: &[WriteReq<'_>]) -> pagedb::Result<()> {
        self.inner.write_at_vectored(reqs).await
    }

    async fn sync(&mut self) -> pagedb::Result<()> {
        self.inner.sync().await
    }

    async fn sync_data(&mut self) -> pagedb::Result<()> {
        self.inner.sync_data().await
    }

    async fn truncate(&mut self, len: u64) -> pagedb::Result<()> {
        self.inner.truncate(len).await
    }

    async fn len(&self) -> pagedb::Result<u64> {
        self.inner.len().await
    }

    async fn is_empty(&self) -> pagedb::Result<bool> {
        self.inner.is_empty().await
    }

    fn supports_direct_io(&self) -> bool {
        self.inner.supports_direct_io()
    }
}

/// A swap whose wipe cannot run leaves the replaced image under a second name.
/// Closing the handle stands in for a crash. The next open wipes the image and
/// keeps the live store.
#[tokio::test(flavor = "current_thread")]
async fn an_open_wipes_a_replaced_image_left_by_an_interrupted_wipe() {
    let mem = MemVfs::new();
    let vfs = WipeFailVfs::new(mem.clone());
    let db = open(vfs.clone(), true).await;
    write_marked_rows(&db).await;
    delete_some_rows(&db).await;
    let replaced = mem.open(MAIN_DB, OpenMode::Read).await.unwrap();

    vfs.fail_wipes(true);
    db.compact_now().await.unwrap();
    drop(db);
    assert!(
        wipe_names_left(&mem).await,
        "the interrupted wipe leaves its name"
    );
    assert!(holds_marker(&read_whole(&replaced).await));

    vfs.fail_wipes(false);
    let db = open(vfs, false).await;
    assert!(
        !wipe_names_left(&mem).await,
        "open resolves every pending wipe"
    );
    assert!(all_zero(&read_whole(&replaced).await));
    assert_rows(&db, true).await;
    assert_clean(&db).await;
}

/// A second name that reaches the live `main.db` stands for a crash before the
/// rename. Open removes the name and keeps every byte of the live file.
#[tokio::test(flavor = "current_thread")]
async fn an_open_keeps_the_live_file_behind_a_second_name() {
    let vfs = MemVfs::new();
    {
        let db = open(vfs.clone(), true).await;
        write_marked_rows(&db).await;
    }
    vfs.hard_link(MAIN_DB, &format!("{MAIN_DB}.wipe.0"))
        .await
        .unwrap();
    let live = vfs.open(MAIN_DB, OpenMode::Read).await.unwrap();

    let db = open(vfs.clone(), true).await;
    assert!(!wipe_names_left(&vfs).await);
    assert!(
        holds_marker(&read_whole(&live).await),
        "the live file was wiped"
    );
    assert_rows(&db, false).await;
    assert_clean(&db).await;
}

/// Leave scratch files that an interrupted compaction and an interrupted
/// transaction would leave, then reopen. Returns their bytes afterwards.
async fn bytes_after_open_sweep(secure_delete: bool) -> (Vec<u8>, Vec<u8>) {
    let vfs = MemVfs::new();
    drop(open(vfs.clone(), secure_delete).await);
    let compact_scratch = format!("{MAIN_DB}.compact");
    let spill_scratch = "tmp/scratch-9";
    for path in [compact_scratch.as_str(), spill_scratch] {
        let mut file = vfs.open(path, OpenMode::CreateOrOpen).await.unwrap();
        let mut bytes = MARKER.to_vec();
        bytes.resize(PAGE, b's');
        let mut offset = 0usize;
        while offset < bytes.len() {
            offset += file
                .write_at(u64::try_from(offset).unwrap(), &bytes[offset..])
                .await
                .unwrap();
        }
        file.sync().await.unwrap();
    }
    let held_compact = vfs.open(&compact_scratch, OpenMode::Read).await.unwrap();
    let held_spill = vfs.open(spill_scratch, OpenMode::Read).await.unwrap();

    let _db = open(vfs.clone(), secure_delete).await;
    assert!(vfs.open(&compact_scratch, OpenMode::Read).await.is_err());
    assert!(vfs.open(spill_scratch, OpenMode::Read).await.is_err());
    (
        read_whole(&held_compact).await,
        read_whole(&held_spill).await,
    )
}

#[tokio::test(flavor = "current_thread")]
async fn the_open_sweep_zero_fills_scratch_files() {
    let (compact, spill) = bytes_after_open_sweep(true).await;
    assert!(all_zero(&compact), "a swept compaction scratch kept bytes");
    assert!(all_zero(&spill), "a swept spill file kept bytes");
}

#[tokio::test(flavor = "current_thread")]
async fn the_open_sweep_without_secure_delete_leaves_scratch_bytes() {
    let (compact, spill) = bytes_after_open_sweep(false).await;
    assert!(holds_marker(&compact));
    assert!(holds_marker(&spill));
}

/// A transaction's spill file is removed when the transaction ends. Returns
/// its bytes afterwards.
async fn spill_bytes_after_commit(secure_delete: bool) -> Vec<u8> {
    let vfs = MemVfs::new();
    let db = open(vfs.clone(), secure_delete).await;
    let mut txn = db.begin_write().await.unwrap();
    let held = {
        let mut scope = txn.spill_scope();
        scope.append(&value()).await.unwrap();
        vfs.open("tmp/scratch-1", OpenMode::Read).await.unwrap()
    };
    txn.commit().await.unwrap();
    assert!(vfs.open("tmp/scratch-1", OpenMode::Read).await.is_err());
    read_whole(&held).await
}

#[tokio::test(flavor = "current_thread")]
async fn a_committed_transaction_zero_fills_its_spill_file() {
    assert!(all_zero(&spill_bytes_after_commit(true).await));
}

#[tokio::test(flavor = "current_thread")]
async fn without_secure_delete_a_spill_file_keeps_its_bytes() {
    let bytes = spill_bytes_after_commit(false).await;
    assert!(
        !bytes.is_empty() && bytes.iter().any(|&byte| byte != 0),
        "the spill file must show its bytes, or the zero-fill test proves nothing"
    );
}

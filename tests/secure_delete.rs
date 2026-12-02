//! Secure delete for `main.db` pages.
//!
//! Every test runs on a `PlaintextMac` store, so row bytes reach disk as
//! plaintext and a raw scan of the file can find them. Each "on" test has an
//! "off" twin that runs the same steps and still finds the marker. The twin
//! proves the scan can see the bytes that secure delete removes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pagedb::options::RetainPolicy;
use pagedb::vfs::memory::{MemFile, MemLockHandle, MemVfs};
use pagedb::vfs::{OpenMode, ReadReq, Vfs, VfsFile, WriteReq};
use pagedb::{CipherId, Db, OpenOptions, PagedbError, RealmId, run_deep_walk};

const PAGE: usize = 4096;
const KEK: [u8; 32] = [0x5E; 32];
const REALM: RealmId = RealmId::new([0x2C; 16]);
const MAIN_DB: &str = "/main.db";
const MARKER: &[u8] = b"PAGEDB-SECURE-DELETE-MARKER-1f6c";
const MARKED_ROWS: u32 = 120;
const KEPT_ROWS: u32 = 20;
const VALUE_LEN: usize = 200;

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

fn marked_key(index: u32) -> String {
    format!("m{index:05}")
}

fn kept_key(index: u32) -> String {
    format!("k{index:05}")
}

fn marked_value() -> Vec<u8> {
    let mut value = MARKER.to_vec();
    value.resize(VALUE_LEN, b'x');
    value
}

fn kept_value(index: u32) -> Vec<u8> {
    let mut value = format!("kept-{index:05}-").into_bytes();
    value.resize(VALUE_LEN, b'y');
    value
}

/// Commit the marked and kept rows.
async fn write_rows<V: Vfs + Clone>(db: &Db<V>) {
    let mut txn = db.begin_write().await.unwrap();
    for index in 0..MARKED_ROWS {
        txn.put(marked_key(index).as_bytes(), &marked_value())
            .await
            .unwrap();
    }
    for index in 0..KEPT_ROWS {
        txn.put(kept_key(index).as_bytes(), &kept_value(index))
            .await
            .unwrap();
    }
    txn.commit().await.unwrap();
}

/// Commit the deletion of every marked row.
async fn delete_marked_rows<V: Vfs + Clone>(db: &Db<V>) {
    let mut txn = db.begin_write().await.unwrap();
    for index in 0..MARKED_ROWS {
        assert!(txn.delete(marked_key(index).as_bytes()).await.unwrap());
    }
    txn.commit().await.unwrap();
}

/// Commit nothing. The commit still rewrites the free-list window, which is
/// where floor-safe pages are blanked.
async fn empty_commit<V: Vfs + Clone>(db: &Db<V>) {
    let txn = db.begin_write().await.unwrap();
    txn.commit().await.unwrap();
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

async fn main_db_bytes(vfs: &MemVfs) -> Vec<u8> {
    let file = vfs.open(MAIN_DB, OpenMode::Read).await.unwrap();
    read_whole(&file).await
}

fn holds_marker(bytes: &[u8]) -> bool {
    bytes.windows(MARKER.len()).any(|window| window == MARKER)
}

async fn assert_kept_rows<V: Vfs + Clone>(db: &Db<V>) {
    let read = db.begin_read().await.unwrap();
    for index in 0..KEPT_ROWS {
        assert_eq!(
            read.get(kept_key(index).as_bytes())
                .await
                .unwrap()
                .as_deref(),
            Some(kept_value(index).as_slice()),
        );
    }
    for index in 0..MARKED_ROWS {
        assert!(
            read.get(marked_key(index).as_bytes())
                .await
                .unwrap()
                .is_none()
        );
    }
}

async fn assert_clean<V: Vfs + Clone>(db: &Db<V>) {
    let report = run_deep_walk(db).await.unwrap();
    assert!(report.is_clean(), "deep walk found damage: {report:?}");
}

/// Write, delete, drain, close. Returns the closed store's file system.
async fn delete_and_drain(secure_delete: bool) -> MemVfs {
    let vfs = MemVfs::new();
    let db = open(vfs.clone(), secure_delete).await;
    write_rows(&db).await;
    assert!(holds_marker(&main_db_bytes(&vfs).await));
    delete_marked_rows(&db).await;
    empty_commit(&db).await;
    empty_commit(&db).await;
    drop(db);
    vfs
}

#[tokio::test(flavor = "current_thread")]
async fn secure_delete_blanks_freed_pages() {
    let vfs = delete_and_drain(true).await;
    assert!(
        !holds_marker(&main_db_bytes(&vfs).await),
        "a deleted row's bytes stayed in main.db"
    );

    let db = open(vfs, true).await;
    assert_kept_rows(&db).await;
    assert_clean(&db).await;
}

#[tokio::test(flavor = "current_thread")]
async fn without_secure_delete_freed_pages_keep_their_bytes() {
    let vfs = delete_and_drain(false).await;
    assert!(
        holds_marker(&main_db_bytes(&vfs).await),
        "the scan must see freed bytes, or the secure-delete test proves nothing"
    );

    let db = open(vfs, false).await;
    assert_kept_rows(&db).await;
    assert_clean(&db).await;
}

/// A reader pinned before the delete can still read the deleted rows. Their
/// pages stay intact until the reader drops.
#[tokio::test(flavor = "current_thread")]
async fn a_pinned_reader_holds_back_the_blanking() {
    let vfs = MemVfs::new();
    let db = open(vfs.clone(), true).await;
    write_rows(&db).await;
    let reader = db.begin_read().await.unwrap();
    delete_marked_rows(&db).await;
    empty_commit(&db).await;
    empty_commit(&db).await;

    assert!(
        holds_marker(&main_db_bytes(&vfs).await),
        "a page a live reader can reach was blanked"
    );
    for index in 0..MARKED_ROWS {
        assert_eq!(
            reader
                .get(marked_key(index).as_bytes())
                .await
                .unwrap()
                .as_deref(),
            Some(marked_value().as_slice()),
        );
    }

    drop(reader);
    empty_commit(&db).await;
    assert!(
        !holds_marker(&main_db_bytes(&vfs).await),
        "pages stayed intact after the last reader dropped"
    );
    assert_kept_rows(&db).await;
    assert_clean(&db).await;
}

/// Compaction replaces `main.db` by rename. The replaced file is released
/// unwritten, so secure delete blanks its free pages before the rename. A
/// handle opened before compaction keeps the replaced file readable.
async fn compact_and_read_replaced_file(secure_delete: bool) -> Vec<u8> {
    let vfs = MemVfs::new();
    let db = open(vfs.clone(), secure_delete).await;
    write_rows(&db).await;
    delete_marked_rows(&db).await;
    let replaced = vfs.open(MAIN_DB, OpenMode::Read).await.unwrap();

    let stats = db.compact_now().await.unwrap();
    assert!(!stats.declined_readers_pinned);
    assert!(
        !holds_marker(&main_db_bytes(&vfs).await),
        "the compacted file holds only live pages"
    );
    assert_kept_rows(&db).await;
    assert_clean(&db).await;
    read_whole(&replaced).await
}

#[tokio::test(flavor = "current_thread")]
async fn compaction_blanks_free_pages_of_the_replaced_file() {
    let replaced = compact_and_read_replaced_file(true).await;
    assert!(
        !holds_marker(&replaced),
        "the file compaction released still held a deleted row"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn compaction_without_secure_delete_releases_freed_bytes() {
    let replaced = compact_and_read_replaced_file(false).await;
    assert!(
        holds_marker(&replaced),
        "the replaced file must show freed bytes, or the compaction test proves nothing"
    );
}

/// A store written with secure delete on opens and reads under either setting.
#[tokio::test(flavor = "current_thread")]
async fn a_secure_delete_store_reopens_with_the_option_off() {
    let vfs = delete_and_drain(true).await;
    let db = open(vfs.clone(), false).await;
    assert_kept_rows(&db).await;
    assert_clean(&db).await;
    write_rows(&db).await;
    delete_marked_rows(&db).await;
    drop(db);

    let db = open(vfs, true).await;
    assert_kept_rows(&db).await;
    empty_commit(&db).await;
    assert_clean(&db).await;
}

/// A `MemVfs` that can refuse writes into the A/B header slots of `main.db`.
///
/// A commit then flushes its pages, blank pages included, and stops at the
/// header swap. That is the crash point a blank page must survive.
#[derive(Clone)]
struct HeaderFailVfs {
    inner: MemVfs,
    fail_header_writes: Arc<AtomicBool>,
}

impl HeaderFailVfs {
    fn new(inner: MemVfs) -> Self {
        Self {
            inner,
            fail_header_writes: Arc::new(AtomicBool::new(false)),
        }
    }

    fn fail_header_writes(&self, fail: bool) {
        self.fail_header_writes.store(fail, Ordering::SeqCst);
    }

    fn injected() -> PagedbError {
        PagedbError::Io(std::io::Error::other("injected header write failure"))
    }
}

impl Vfs for HeaderFailVfs {
    type File = HeaderFailFile;
    type LockHandle = MemLockHandle;

    async fn open(&self, path: &str, mode: OpenMode) -> pagedb::Result<Self::File> {
        Ok(HeaderFailFile {
            inner: self.inner.open(path, mode).await?,
            is_main_db: path == MAIN_DB,
            fail_header_writes: self.fail_header_writes.clone(),
        })
    }

    async fn remove(&self, path: &str) -> pagedb::Result<()> {
        self.inner.remove(path).await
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

struct HeaderFailFile {
    inner: MemFile,
    is_main_db: bool,
    fail_header_writes: Arc<AtomicBool>,
}

impl HeaderFailFile {
    /// Pages 0 and 1 of `main.db` are the A/B header slots. Data pages start at
    /// page 4, so this refuses the header swap and nothing before it.
    fn rejects(&self, offset: u64) -> bool {
        self.is_main_db
            && self.fail_header_writes.load(Ordering::SeqCst)
            && offset < 2 * PAGE as u64
    }
}

impl VfsFile for HeaderFailFile {
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> pagedb::Result<usize> {
        self.inner.read_at(offset, buf).await
    }

    async fn read_at_vectored(&self, reqs: &mut [ReadReq<'_>]) -> pagedb::Result<()> {
        self.inner.read_at_vectored(reqs).await
    }

    async fn write_at(&mut self, offset: u64, buf: &[u8]) -> pagedb::Result<usize> {
        if self.rejects(offset) {
            return Err(HeaderFailVfs::injected());
        }
        self.inner.write_at(offset, buf).await
    }

    async fn write_at_vectored(&mut self, reqs: &[WriteReq<'_>]) -> pagedb::Result<()> {
        if reqs.iter().any(|req| self.rejects(req.offset)) {
            return Err(HeaderFailVfs::injected());
        }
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

/// A commit that blanks pages and then fails its header swap leaves the store
/// at the previous commit. The blank pages reached disk first, and nothing the
/// durable header names was among them.
#[tokio::test(flavor = "current_thread")]
async fn a_commit_interrupted_after_its_blank_pages_reopens_at_the_previous_commit() {
    let mem = MemVfs::new();
    let vfs = HeaderFailVfs::new(mem.clone());
    let db = open(vfs.clone(), true).await;
    write_rows(&db).await;
    delete_marked_rows(&db).await;
    let durable_commit = db.latest_commit();

    {
        let mut txn = db.begin_write().await.unwrap();
        txn.put(b"interrupted", b"never-durable").await.unwrap();
        vfs.fail_header_writes(true);
        assert!(
            txn.commit().await.is_err(),
            "a refused header swap must fail the commit"
        );
    }
    vfs.fail_header_writes(false);
    drop(db);

    assert!(
        !holds_marker(&main_db_bytes(&mem).await),
        "the interrupted commit flushed its blank pages before the header swap"
    );

    let db = open(vfs.clone(), true).await;
    assert_eq!(db.latest_commit(), durable_commit);
    assert_kept_rows(&db).await;
    {
        let read = db.begin_read().await.unwrap();
        assert!(read.get(b"interrupted").await.unwrap().is_none());
    }
    assert_clean(&db).await;

    write_rows(&db).await;
    delete_marked_rows(&db).await;
    empty_commit(&db).await;
    drop(db);

    let db = open(vfs, true).await;
    assert_kept_rows(&db).await;
    assert_clean(&db).await;
    drop(db);
    assert!(!holds_marker(&main_db_bytes(&mem).await));
}

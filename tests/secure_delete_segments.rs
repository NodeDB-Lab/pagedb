//! Secure delete for segment files.
//!
//! A segment file that pagedb removes is zero-filled and synced before the
//! unlink. A handle opened before the removal keeps the file's bytes readable
//! after the unlink, which is what these tests inspect. The store uses
//! `PlaintextMac`, so segment page bytes reach disk as plaintext.

use pagedb::options::RetainPolicy;
use pagedb::vfs::memory::MemVfs;
use pagedb::vfs::{OpenMode, Vfs, VfsFile};
use pagedb::{CipherId, Db, OpenOptions, RealmId, SegmentKind, SegmentPageKind};

const PAGE: usize = 4096;
const KEK: [u8; 32] = [0x6A; 32];
const REALM: RealmId = RealmId::new([0x3E; 16]);
const MARKER: &[u8] = b"PAGEDB-SEGMENT-ERASE-MARKER-90d2";
const SEGMENT: &str = "engine.idx";

fn options(secure_delete: bool) -> OpenOptions {
    OpenOptions::default()
        .with_cipher(CipherId::PlaintextMac)
        .with_commit_history_retain(RetainPolicy::Disabled)
        .with_secure_delete(secure_delete)
}

async fn open(vfs: MemVfs, secure_delete: bool) -> Db<MemVfs> {
    Db::open(vfs, KEK, PAGE, REALM, options(secure_delete))
        .await
        .unwrap()
}

/// Write, seal, and link a segment whose data pages carry the marker. Returns
/// the live path of its file.
async fn link_marked_segment(db: &Db<MemVfs>) -> String {
    let mut writer = db
        .create_segment(REALM, SegmentKind::Unspecified)
        .await
        .unwrap();
    for _ in 0..3 {
        writer
            .append_page(SegmentPageKind::Data, MARKER)
            .await
            .unwrap();
    }
    let meta = writer.seal().await.unwrap();
    let mut txn = db.begin_write().await.unwrap();
    txn.link_segment(SEGMENT, &meta).await.unwrap();
    txn.commit().await.unwrap();
    format!("seg/{}", pagedb::hex::to_hex_lower(&meta.segment_id))
}

async fn unlink_segment(db: &Db<MemVfs>) {
    let mut txn = db.begin_write().await.unwrap();
    txn.unlink_segment(SEGMENT).await.unwrap();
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

fn holds_marker(bytes: &[u8]) -> bool {
    bytes.windows(MARKER.len()).any(|window| window == MARKER)
}

/// Unlink the segment with no reader pinning it, so the commit removes the
/// file at once. Returns the bytes the removed file held afterwards.
async fn bytes_after_immediate_removal(secure_delete: bool) -> Vec<u8> {
    let vfs = MemVfs::new();
    let db = open(vfs.clone(), secure_delete).await;
    let live = link_marked_segment(&db).await;
    let held = vfs.open(&live, OpenMode::Read).await.unwrap();
    assert!(holds_marker(&read_whole(&held).await));

    unlink_segment(&db).await;
    assert!(
        vfs.open(&live, OpenMode::Read).await.is_err(),
        "the unlinked segment file must be gone"
    );
    read_whole(&held).await
}

#[tokio::test(flavor = "current_thread")]
async fn secure_delete_zero_fills_a_removed_segment() {
    let released = bytes_after_immediate_removal(true).await;
    assert!(!released.is_empty());
    assert!(
        released.iter().all(|&byte| byte == 0),
        "a removed segment kept non-zero bytes"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn without_secure_delete_a_removed_segment_keeps_its_bytes() {
    let released = bytes_after_immediate_removal(false).await;
    assert!(
        holds_marker(&released),
        "the held handle must show the bytes, or the zero-fill test proves nothing"
    );
}

/// A reader pins the segment across the unlink, so the removal waits for
/// `gc_now`. The deferred removal zero-fills the file the same way.
#[tokio::test(flavor = "current_thread")]
async fn a_deferred_removal_zero_fills_the_segment() {
    let vfs = MemVfs::new();
    let db = open(vfs.clone(), true).await;
    let live = link_marked_segment(&db).await;
    let held = vfs.open(&live, OpenMode::Read).await.unwrap();

    let reader = db.begin_read().await.unwrap();
    unlink_segment(&db).await;
    assert!(
        holds_marker(&read_whole(&held).await),
        "a segment a live reader pins must stay intact"
    );
    drop(reader);

    let stats = db.gc_now().await.unwrap();
    assert_eq!(stats.reclaimed_segments, 1);
    assert!(vfs.open(&live, OpenMode::Read).await.is_err());
    let released = read_whole(&held).await;
    assert!(!released.is_empty());
    assert!(released.iter().all(|&byte| byte == 0));
}

/// An unpublished staged segment that open sweeps as an orphan is zero-filled
/// before its removal.
#[tokio::test(flavor = "current_thread")]
async fn an_orphan_staged_segment_is_zero_filled_at_open() {
    let vfs = MemVfs::new();
    let staged = {
        let db = open(vfs.clone(), true).await;
        let mut writer = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        writer
            .append_page(SegmentPageKind::Data, MARKER)
            .await
            .unwrap();
        let meta = writer.seal().await.unwrap();
        format!(
            "seg/.staging/{}",
            pagedb::hex::to_hex_lower(&meta.segment_id)
        )
    };
    let held = vfs.open(&staged, OpenMode::Read).await.unwrap();
    assert!(holds_marker(&read_whole(&held).await));

    let _db = open(vfs.clone(), true).await;
    assert!(
        vfs.open(&staged, OpenMode::Read).await.is_err(),
        "open must sweep the orphan"
    );
    let released = read_whole(&held).await;
    assert!(!released.is_empty());
    assert!(released.iter().all(|&byte| byte == 0));
}

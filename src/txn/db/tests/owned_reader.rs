//! Owned read transactions: a fixed commit, pins that hold back maintenance,
//! and a handle that outlives the borrow that opened it.

use std::sync::Arc;

use crate::catalog::codec::SegmentKind;
use crate::options::RetainPolicy;
use crate::segment::types::SegmentPageKind;
use crate::vfs::memory::MemVfs;
use crate::vfs::{OpenMode, Vfs, VfsFile};
use crate::{CipherId, Db, OpenOptions, OwnedReadTxn, PagedbError, ReadTxn, ReaderStallPolicy};

use super::owned_support::{REALM, fill_free_list, open, open_with, put};

fn assert_send_sync<T: Send + Sync>(_: &T) {}

#[tokio::test(flavor = "current_thread")]
async fn read_handles_are_send_and_sync() {
    let db = open().await;
    let borrowed: ReadTxn<'_, MemVfs> = db.begin_read().await.unwrap();
    assert_send_sync(&borrowed);
    let owned: OwnedReadTxn<MemVfs> = db.begin_read_owned(false).await.unwrap();
    assert_send_sync(&owned);
}

#[tokio::test(flavor = "current_thread")]
async fn an_owned_reader_keeps_its_commit_across_later_commits() {
    let db = open().await;
    let pinned = put(&db, b"row", b"v0").await;
    let reader = db.begin_read_owned(false).await.unwrap();
    assert_eq!(reader.commit_id(), pinned);

    for round in 1..=20_u32 {
        put(&db, b"row", format!("v{round}").as_bytes()).await;
        put(&db, format!("added-{round:02}").as_bytes(), b"x").await;
        assert_eq!(
            reader.get(b"row").await.unwrap().as_deref(),
            Some(b"v0".as_slice()),
            "the reader saw a later commit after round {round}"
        );
    }

    assert_eq!(reader.commit_id(), pinned);
    assert!(reader.scan_prefix(b"added-").await.unwrap().is_empty());
    assert_eq!(db.latest_commit().value(), pinned.value() + 40);
}

/// Commit fresh rows, then overwrite them, so freed pages pile up behind the
/// readers. Returns the first commit error.
async fn churn(db: &Db<MemVfs>) -> Option<PagedbError> {
    for round in 0..30_u32 {
        for value in [[0_u8; 200].as_slice(), b"x".as_slice()] {
            let mut txn = db.begin_write().await.unwrap();
            for index in 0..8_u32 {
                let key = format!("churn-{round:04}-{index:04}");
                txn.put(key.as_bytes(), value).await.unwrap();
            }
            if let Err(error) = txn.commit().await {
                return Some(error);
            }
        }
    }
    None
}

#[tokio::test(flavor = "current_thread")]
async fn a_non_abortable_owned_reader_survives_abort_oldest() {
    let options = OpenOptions::default()
        .with_buffer_pool_pages(256)
        .with_reader_stall_threshold_pages(5);
    let db = open_with(options).await;
    db.set_reader_stall_policy(ReaderStallPolicy::AbortOldest);
    put(&db, b"hello", b"world").await;

    let kept = db.begin_read_owned(true).await.unwrap();
    let abortable = db.begin_read_owned(false).await.unwrap();
    let outcome = churn(&db).await;
    assert!(outcome.is_none(), "a commit failed: {outcome:?}");

    assert!(
        matches!(abortable.get(b"hello").await, Err(PagedbError::Aborted)),
        "setup error: the stall policy never fired"
    );
    assert_eq!(
        kept.get(b"hello").await.unwrap().as_deref(),
        Some(b"world".as_slice())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn full_compaction_declines_while_an_owned_reader_is_held() {
    let db = open().await;
    fill_free_list(&db).await;

    let reader = db.begin_read_owned(false).await.unwrap();
    let stats = db.compact_now().await.unwrap();
    assert!(stats.declined_readers_pinned);
    assert_eq!(stats.bytes_truncated, 0);
    assert_eq!(
        reader.get(b"key-079").await.unwrap().as_deref(),
        Some([79_u8; 64].as_slice())
    );

    drop(reader);
    let stats = db.compact_now().await.unwrap();
    assert!(!stats.declined_readers_pinned);
}

#[tokio::test(flavor = "current_thread")]
async fn gc_defers_a_segment_an_owned_reader_pins() {
    let db = open().await;
    let mut writer = db
        .create_segment(REALM, SegmentKind::Unspecified)
        .await
        .unwrap();
    writer
        .append_page(SegmentPageKind::Data, b"retired-page")
        .await
        .unwrap();
    let meta = writer.seal().await.unwrap();
    let mut txn = db.begin_write().await.unwrap();
    txn.link_segment("retired", &meta).await.unwrap();
    txn.commit().await.unwrap();

    let reader = db.begin_read_owned(false).await.unwrap();
    let mut txn = db.begin_write().await.unwrap();
    txn.unlink_segment("retired").await.unwrap();
    txn.commit().await.unwrap();
    assert_eq!(db.pending_tombstones.lock().len(), 1);

    assert_eq!(db.gc_now().await.unwrap().reclaimed_segments, 0);
    assert_eq!(db.pending_tombstones.lock().len(), 1);
    let page = reader
        .open_segment("retired")
        .await
        .unwrap()
        .read_page(1)
        .await
        .unwrap();
    assert!(page.starts_with(b"retired-page"));

    drop(reader);
    assert_eq!(db.gc_now().await.unwrap().reclaimed_segments, 1);
    assert_eq!(db.pending_tombstones.lock().len(), 0);
}

const MARKER: &[u8] = b"PAGEDB-OWNED-READER-MARKER-5b2e";
const MARKED_ROWS: u32 = 120;

fn marked_value() -> Vec<u8> {
    let mut value = MARKER.to_vec();
    value.resize(200, b'x');
    value
}

async fn main_db_holds_marker(db: &Db<MemVfs>) -> bool {
    let file = db.vfs.open(&db.main_db_path, OpenMode::Read).await.unwrap();
    let len = usize::try_from(file.len().await.unwrap()).unwrap();
    let mut bytes = vec![0_u8; len];
    let mut offset = 0;
    while offset < len {
        let read = file
            .read_at(u64::try_from(offset).unwrap(), &mut bytes[offset..])
            .await
            .unwrap();
        assert_ne!(read, 0, "short read at {offset} of {len}");
        offset += read;
    }
    bytes.windows(MARKER.len()).any(|window| window == MARKER)
}

async fn empty_commit(db: &Db<MemVfs>) {
    db.begin_write().await.unwrap().commit().await.unwrap();
}

/// The store is `PlaintextMac`, so a raw scan of `main.db` finds row bytes.
#[tokio::test(flavor = "current_thread")]
async fn a_secure_delete_wipe_waits_for_an_owned_reader() {
    let options = OpenOptions::default()
        .with_cipher(CipherId::PlaintextMac)
        .with_commit_history_retain(RetainPolicy::Disabled)
        .with_secure_delete(true);
    let db = open_with(options).await;
    let mut txn = db.begin_write().await.unwrap();
    for index in 0..MARKED_ROWS {
        txn.put(format!("m{index:05}").as_bytes(), &marked_value())
            .await
            .unwrap();
    }
    txn.commit().await.unwrap();

    let reader = db.begin_read_owned(false).await.unwrap();
    let mut txn = db.begin_write().await.unwrap();
    for index in 0..MARKED_ROWS {
        assert!(txn.delete(format!("m{index:05}").as_bytes()).await.unwrap());
    }
    txn.commit().await.unwrap();
    empty_commit(&db).await;
    empty_commit(&db).await;

    assert!(
        main_db_holds_marker(&db).await,
        "a page an owned reader can reach was wiped"
    );
    assert_eq!(
        reader.get(b"m00000").await.unwrap().as_deref(),
        Some(marked_value().as_slice())
    );

    drop(reader);
    empty_commit(&db).await;
    assert!(
        !main_db_holds_marker(&db).await,
        "freed pages kept their bytes after the owned reader dropped"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn an_owned_reader_outlives_the_scope_that_opened_it() {
    let db = open().await;
    let pinned = put(&db, b"row", b"pinned").await;
    let reader = {
        let opener = Arc::clone(&db);
        opener.begin_read_owned(false).await.unwrap()
    };
    put(&db, b"row", b"later").await;
    let weak = Arc::downgrade(&db);
    drop(db);

    let task = tokio::spawn(async move {
        let value = reader.get(b"row").await.unwrap();
        (reader.commit_id(), value)
    });
    let (commit, value) = task.await.unwrap();
    assert_eq!(commit, pinned);
    assert_eq!(value.as_deref(), Some(b"pinned".as_slice()));
    assert!(
        weak.upgrade().is_none(),
        "the dropped reader kept its share of the Db"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_dropped_owned_reader_unregisters() {
    let db = open().await;
    let reader = db.begin_read_owned(true).await.unwrap();
    assert_eq!(db.tracked_readers.lock().len(), 1);
    assert!(db.tracked_readers.lock()[0].non_abortable);
    drop(reader);
    assert!(db.tracked_readers.lock().is_empty());
}

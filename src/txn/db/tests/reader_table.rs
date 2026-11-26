//! The reader table: an observer's pin holds back a writer's page reuse in
//! the same process, a lost pin turns a recycled read into a typed error, a
//! dead slot frees, and a full table refuses an observer.

use crate::options::RetainPolicy;
use crate::pager::format::data_page::extract_page_birth;
use crate::txn::db::reader_table::layout::SLOT_COUNT;
use crate::txn::db::reader_table::{ReaderPin, ReaderTableRole};
use crate::vfs::memory::MemVfs;
use crate::vfs::{OpenMode, Vfs, read_exact_at};
use crate::{CommitId, Db, OpenOptions, PagedbError, RealmId};

pub(super) const PAGE: usize = 4096;
pub(super) const KEK: [u8; 32] = [0x5C; 32];
pub(super) const REALM: RealmId = RealmId::new([0x5D; 16]);
/// Rows the seed commit writes. Enough for internal nodes above the leaves.
pub(super) const ROWS: u32 = 300;
/// Bytes of the one value that takes an overflow chain.
pub(super) const BIG: usize = 9_000;

pub(super) fn options() -> OpenOptions {
    OpenOptions::default().with_commit_history_retain(RetainPolicy::Disabled)
}

pub(super) fn row_key(index: u32) -> Vec<u8> {
    format!("row-{index:05}").into_bytes()
}

pub(super) fn row_value(index: u32, round: u32) -> Vec<u8> {
    format!("value-{index:05}-round-{round:04}-{}", "x".repeat(60)).into_bytes()
}

pub(super) fn big_value(round: u32) -> Vec<u8> {
    let byte = u8::try_from(round % 251).unwrap();
    vec![byte; BIG]
}

/// Write every row and the overflow value as `round`.
pub(super) async fn write_round<V: Vfs + Clone>(db: &Db<V>, round: u32) -> CommitId {
    let mut txn = db.begin_write().await.unwrap();
    for index in 0..ROWS {
        txn.put(&row_key(index), &row_value(index, round))
            .await
            .unwrap();
    }
    txn.put(b"big", &big_value(round)).await.unwrap();
    txn.commit().await.unwrap()
}

/// Assert that `db` reads every row and the overflow value of `round`, from
/// disk rather than from its cache.
pub(super) async fn assert_reads_round<V: Vfs + Clone>(db: &Db<V>, round: u32) {
    db.pager.evict_clean_main_pages().unwrap();
    let read = db.begin_read().await.unwrap();
    for index in 0..ROWS {
        assert_eq!(
            read.get(&row_key(index)).await.unwrap().as_deref(),
            Some(row_value(index, round).as_slice()),
            "row {index} does not read as round {round}"
        );
    }
    assert_eq!(
        read.get(b"big").await.unwrap().as_deref(),
        Some(big_value(round).as_slice())
    );
    let rows = read.scan_prefix(b"row-").await.unwrap();
    assert_eq!(rows.len(), ROWS as usize);
}

/// The birth the page at `page_id` carries on disk.
pub(super) async fn disk_birth<V: Vfs>(vfs: &V, page_id: u64) -> u64 {
    let mut file = vfs.open("/main.db", OpenMode::Read).await.unwrap();
    let mut page = vec![0u8; PAGE];
    read_exact_at(&mut file, page_id * PAGE as u64, &mut page)
        .await
        .unwrap();
    extract_page_birth(&page).unwrap()
}

/// Commit full rewrites until the page at `page_id` holds a birth above
/// `pinned`, which proves the writer reused it. Returns the rounds it took.
pub(super) async fn churn_until_reused<V: Vfs + Clone>(
    db: &Db<V>,
    page_id: u64,
    pinned: CommitId,
) -> u32 {
    for round in 1..=60 {
        write_round(db, round).await;
        if disk_birth(&*db.vfs, page_id).await > pinned.value() {
            return round;
        }
    }
    panic!("60 full rewrites never reused page {page_id}");
}

async fn writer(vfs: MemVfs) -> Db<MemVfs> {
    Db::open(vfs, KEK, PAGE, REALM, options()).await.unwrap()
}

async fn observer(vfs: MemVfs) -> Db<MemVfs> {
    Db::open_observer(vfs, KEK, PAGE, REALM, options())
        .await
        .unwrap()
}

/// With every free page recyclable, a writer still reuses none an observer's
/// commit reaches. The observer reads its exact view throughout.
#[tokio::test(flavor = "current_thread")]
async fn an_observer_keeps_its_view_while_a_writer_recycles_every_free_page() {
    let vfs = MemVfs::new();
    let db = writer(vfs.clone()).await;
    let seed = write_round(&db, 0).await;
    let view = observer(vfs.clone()).await;
    assert_eq!(view.latest_commit(), seed);
    assert_eq!(db.oldest_external_pin().await.unwrap(), Some(seed.value()));
    let root = view.snapshot.read().root_page_id;

    for round in 1..=30 {
        write_round(&db, round).await;
        assert!(
            disk_birth(&vfs, root).await <= seed.value(),
            "round {round} reused the observer's root page"
        );
    }
    assert_reads_round(&view, 0).await;
    assert_reads_round(&db, 30).await;

    // The slot frees with the handle, and reuse resumes.
    drop(view);
    assert_eq!(db.oldest_external_pin().await.unwrap(), None);
    churn_until_reused(&db, root, seed).await;
}

/// The same guarantee on a filesystem store, where two handles in one process
/// meet through the process-wide lock table.
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "current_thread")]
async fn an_observer_on_a_filesystem_store_keeps_its_view() {
    let dir = tempfile::tempdir().unwrap();
    let open = || crate::vfs::open_default(dir.path()).unwrap();
    let db = Db::open(open(), KEK, PAGE, REALM, options()).await.unwrap();
    let seed = write_round(&db, 0).await;
    let view = Db::open_observer(open(), KEK, PAGE, REALM, options())
        .await
        .unwrap();
    assert_eq!(db.oldest_external_pin().await.unwrap(), Some(seed.value()));
    let root = view.snapshot.read().root_page_id;
    for round in 1..=30 {
        write_round(&db, round).await;
    }
    assert!(disk_birth(&open(), root).await <= seed.value());
    assert_reads_round(&view, 0).await;
    drop(view);
    assert_eq!(db.oldest_external_pin().await.unwrap(), None);
}

/// Without its pin the observer's pages are reused. A read of one returns the
/// typed error, never the newer bytes.
#[tokio::test(flavor = "current_thread")]
async fn a_lost_pin_makes_a_recycled_read_fail_with_a_typed_error() {
    let vfs = MemVfs::new();
    let db = writer(vfs.clone()).await;
    let seed = write_round(&db, 0).await;
    let mut view = observer(vfs.clone()).await;
    let root = view.snapshot.read().root_page_id;

    // Dropping the role drops the slot lock, the way a lost pin does.
    view.reader_table = ReaderTableRole::Detached;
    churn_until_reused(&db, root, seed).await;

    view.pager.evict_clean_main_pages().unwrap();
    let read = view.begin_read().await.unwrap();
    match read.get(&row_key(0)).await {
        Err(PagedbError::PageNewerThanSnapshot {
            page_id,
            birth,
            pinned,
        }) => {
            assert_eq!(page_id, root);
            assert_eq!(pinned, seed);
            assert!(birth > seed);
        }
        other => panic!("expected PageNewerThanSnapshot, got {other:?}"),
    }
    assert!(matches!(
        read.scan_prefix(b"row-").await,
        Err(PagedbError::PageNewerThanSnapshot { .. })
    ));
}

/// A slot whose holder dropped without clearing its record is free. The next
/// scan clears the record and counts no pin.
#[tokio::test(flavor = "current_thread")]
async fn a_dead_slot_is_reclaimed_by_the_next_scan() {
    let vfs = MemVfs::new();
    let db = writer(vfs.clone()).await;
    let seed = write_round(&db, 0).await;

    let pin = ReaderPin::claim(&vfs).await.unwrap();
    pin.publish(seed).await.unwrap();
    let index = pin.index();
    assert_eq!(db.oldest_external_pin().await.unwrap(), Some(seed.value()));
    drop(pin);

    let record = slot_record(&vfs, index).await;
    assert_ne!(record, [0u8; 16], "the drop leaves the record in place");
    assert_eq!(db.oldest_external_pin().await.unwrap(), None);
    let cleared = slot_record(&vfs, index).await;
    assert_eq!(
        &cleared[..8],
        &0u64.to_le_bytes(),
        "the scan clears the record"
    );

    // The freed slot is the first one the next observer claims.
    let view = observer(vfs.clone()).await;
    let ReaderTableRole::Observer(pin) = &view.reader_table else {
        panic!("an observer holds a slot");
    };
    assert_eq!(pin.index(), index);
}

/// A slot claimed and not yet published holds back every free page.
#[tokio::test(flavor = "current_thread")]
async fn a_pending_slot_holds_back_every_free_page() {
    let vfs = MemVfs::new();
    let db = writer(vfs.clone()).await;
    write_round(&db, 0).await;
    let pin = ReaderPin::claim(&vfs).await.unwrap();
    assert_eq!(db.oldest_external_pin().await.unwrap(), Some(0));
    let state = db.writer.lock().await;
    assert_eq!(db.reclamation_floor(&state).await.unwrap(), 0);
    drop(state);
    drop(pin);
}

/// Every slot held: an observer open returns the typed error. One freed slot
/// lets the open through.
#[tokio::test(flavor = "current_thread")]
async fn a_full_table_refuses_an_observer() {
    let vfs = MemVfs::new();
    let db = writer(vfs.clone()).await;
    write_round(&db, 0).await;
    let mut pins = Vec::new();
    for _ in 0..SLOT_COUNT {
        pins.push(ReaderPin::claim(&vfs).await.unwrap());
    }
    match Db::open_observer(vfs.clone(), KEK, PAGE, REALM, options()).await {
        Err(PagedbError::ReaderTableFull { slots }) => assert_eq!(slots, SLOT_COUNT),
        Err(error) => panic!("expected ReaderTableFull, got {error:?}"),
        Ok(_) => panic!("expected ReaderTableFull, the open succeeded"),
    }
    pins.pop();
    observer(vfs.clone()).await;
}

/// A writer that opens after an observer still sees its pin.
#[tokio::test(flavor = "current_thread")]
async fn a_writer_opened_after_an_observer_sees_its_pin() {
    let vfs = MemVfs::new();
    let seed = {
        let db = writer(vfs.clone()).await;
        write_round(&db, 0).await
    };
    let view = observer(vfs.clone()).await;
    let db = writer(vfs.clone()).await;
    assert_eq!(db.oldest_external_pin().await.unwrap(), Some(seed.value()));
    for round in 1..=10 {
        write_round(&db, round).await;
    }
    assert_reads_round(&view, 0).await;
}

/// Compaction, rekey, and a later reopen leave an observer's view and the
/// store intact. Both rename a rebuilt image over `main.db`. The observer keeps
/// the image its header named.
#[tokio::test(flavor = "current_thread")]
async fn compaction_and_rekey_beside_an_observer_keep_every_view() {
    let vfs = MemVfs::new();
    let db = writer(vfs.clone()).await;
    let seed = write_round(&db, 0).await;
    let view = observer(vfs.clone()).await;
    for round in 1..=4 {
        write_round(&db, round).await;
    }
    let stats = db.compact_now().await.unwrap();
    assert!(!stats.declined_readers_pinned);
    assert_reads_round(&view, 0).await;
    assert_reads_round(&db, 4).await;

    db.rekey_db(KEK, 1).await.unwrap();
    write_round(&db, 5).await;
    assert_reads_round(&view, 0).await;
    assert_reads_round(&db, 5).await;
    assert_eq!(view.latest_commit(), seed);
    drop(view);
    drop(db);

    let db = writer(vfs.clone()).await;
    assert_reads_round(&db, 5).await;
    write_round(&db, 6).await;
    let later = observer(vfs.clone()).await;
    assert_reads_round(&later, 6).await;
}

/// A reader of this handle pinned before a rekey keeps reading its commit.
/// The rebuilt image keeps each page's birth, so the pinned reads pass the
/// birth check.
#[tokio::test(flavor = "current_thread")]
async fn a_rekey_keeps_the_births_a_pinned_reader_checks() {
    let vfs = MemVfs::new();
    let db = writer(vfs.clone()).await;
    let seed = write_round(&db, 0).await;
    write_round(&db, 1).await;
    let reader = db.begin_read().await.unwrap();
    let pinned = reader.commit_id();
    let root = reader.root_page_id();
    let before = disk_birth(&vfs, root).await;
    db.rekey_db(KEK, 1).await.unwrap();
    assert_eq!(disk_birth(&vfs, root).await, before);
    assert!(before <= pinned.value() && before > seed.value());
    db.pager.evict_clean_main_pages().unwrap();
    assert_eq!(
        reader.get(&row_key(7)).await.unwrap().as_deref(),
        Some(row_value(7, 1).as_slice())
    );
    assert_eq!(
        reader.get(b"big").await.unwrap().as_deref(),
        Some(big_value(1).as_slice())
    );
}

async fn slot_record(vfs: &MemVfs, index: u32) -> [u8; 16] {
    let mut file = vfs.open("/.readers/table", OpenMode::Read).await.unwrap();
    let mut record = [0u8; 16];
    read_exact_at(&mut file, u64::from(index) * 16, &mut record)
        .await
        .unwrap();
    record
}

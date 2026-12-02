//! Each page kind a reader walks records the commit that wrote it, and a read
//! pinned below that commit returns the typed error, warm or cold.

use crate::btree::BTree;
use crate::btree::internal::InternalAccessor;
use crate::btree::leaf::{LeafAccessor, LeafValueLoc};
use crate::btree::overflow;
use crate::catalog::codec::SegmentKind;
use crate::options::RetainPolicy;
use crate::pager::PageKind;
use crate::pager::format::data_page::ENVELOPE_OVERHEAD;
use crate::vfs::memory::MemVfs;
use crate::{CommitId, Db, OpenOptions, PagedbError, Result};

use super::reader_table::{BIG, KEK, PAGE, REALM, disk_birth, row_key, write_round};

fn assert_newer<T>(outcome: Result<T>, page: u64, birth: CommitId) {
    match outcome {
        Err(PagedbError::PageNewerThanSnapshot {
            page_id,
            birth: found,
            pinned,
        }) => {
            assert_eq!(page_id, page);
            assert_eq!(found, birth);
            assert!(pinned < birth);
        }
        Err(other) => panic!("page {page}: expected PageNewerThanSnapshot, got {other:?}"),
        Ok(_) => panic!("page {page}: expected PageNewerThanSnapshot, the read succeeded"),
    }
}

/// A store whose first commit writes internal nodes, leaves, an overflow
/// chain, catalog rows, and a history index, all in one commit.
async fn store() -> (Db<MemVfs>, CommitId) {
    let options = OpenOptions::default().with_commit_history_retain(RetainPolicy::Count(4));
    let db = Db::open(MemVfs::new(), KEK, PAGE, REALM, options)
        .await
        .unwrap();
    let mut segment = db
        .create_segment(REALM, SegmentKind::Unspecified)
        .await
        .unwrap();
    segment
        .append_extent(&[b"extent".as_slice()])
        .await
        .unwrap();
    let meta = segment.seal().await.unwrap();
    let mut txn = db.begin_write().await.unwrap();
    txn.link_segment("seg", &meta).await.unwrap();
    for index in 0..super::reader_table::ROWS {
        txn.put(&row_key(index), &super::reader_table::row_value(index, 0))
            .await
            .unwrap();
    }
    txn.put(b"big", &super::reader_table::big_value(0))
        .await
        .unwrap();
    let commit = txn.commit().await.unwrap();
    (db, commit)
}

/// The leaf `key` descends to, from the internal root at `root`.
async fn leaf_for(db: &Db<MemVfs>, root: u64, key: &[u8]) -> u64 {
    let (guard, kind) = db.pager.read_main_node(root, REALM).await.unwrap();
    assert_eq!(kind, PageKind::BTreeInternal, "the seed root is internal");
    let mut page = InternalAccessor::from_guard(&guard).unwrap().child_for(key);
    loop {
        let (guard, kind) = db.pager.read_main_node(page, REALM).await.unwrap();
        if kind == PageKind::BTreeLeaf {
            return page;
        }
        page = InternalAccessor::from_guard(&guard).unwrap().child_for(key);
    }
}

/// Run every page-kind check, once against the cache and once from disk.
#[tokio::test(flavor = "current_thread")]
async fn every_page_kind_a_reader_walks_checks_its_birth() {
    let (db, commit) = store().await;
    let (root, catalog_root, history_root, next) = {
        let state = db.writer.lock().await;
        (
            state.root_page_id,
            state.catalog_root_page_id,
            state.commit_history_root_page_id,
            state.next_page_id,
        )
    };
    assert_ne!(history_root, 0);
    let below = Some(commit.value() - 1);
    let at = Some(commit.value());
    let leaf = leaf_for(&db, root, &row_key(0)).await;
    let big_leaf = leaf_for(&db, root, b"big").await;
    let (overflow_root, total_len) = {
        let guard = db
            .pager
            .read_main_page(big_leaf, REALM, PageKind::BTreeLeaf)
            .await
            .unwrap();
        let accessor = LeafAccessor::from_guard(&guard).unwrap();
        let index = accessor.find(b"big").unwrap();
        match accessor.value_loc(index) {
            LeafValueLoc::Overflow {
                root_page_id,
                total_len,
            } => (root_page_id, total_len),
            LeafValueLoc::Inline(_) => panic!("the big value is inline"),
        }
    };
    assert_eq!(total_len, BIG as u64);
    let chain_page = overflow::read_root_page(&db.pager, REALM, overflow_root, None)
        .await
        .unwrap()
        .next;
    assert_ne!(chain_page, 0, "the big value spans a chain page");

    for cold in [false, true] {
        if cold {
            db.pager.evict_clean_main_pages().unwrap();
        }
        let pager = &db.pager;
        // Internal node, leaf, catalog node, and history index node.
        for page in [root, catalog_root, history_root] {
            assert_newer(
                pager.read_main_node_at(page, REALM, below).await,
                page,
                commit,
            );
            assert!(pager.read_main_node_at(page, REALM, at).await.is_ok());
        }
        assert_eq!(disk_birth(&*db.vfs, catalog_root).await, commit.value());
        assert_newer(
            pager
                .read_main_page_at(leaf, REALM, PageKind::BTreeLeaf, below)
                .await,
            leaf,
            commit,
        );
        // Overflow root and chain pages.
        assert_newer(
            overflow::read_root_page(pager, REALM, overflow_root, below).await,
            overflow_root,
            commit,
        );
        assert_newer(
            pager
                .read_main_page_at(chain_page, REALM, PageKind::Overflow, below)
                .await,
            chain_page,
            commit,
        );
        assert_newer(
            overflow::read_chain(pager, REALM, overflow_root, total_len, below).await,
            overflow_root,
            commit,
        );
        assert_eq!(
            overflow::read_chain(pager, REALM, overflow_root, total_len, at)
                .await
                .unwrap()
                .len(),
            BIG
        );
        // A page read under another kind than its own still names the reuse.
        assert_newer(
            pager
                .read_main_page_at(leaf, REALM, PageKind::Overflow, below)
                .await,
            leaf,
            commit,
        );
        assert_newer(
            pager.read_main_node_at(overflow_root, REALM, below).await,
            overflow_root,
            commit,
        );
        // A snapshot tree checks every page it descends through.
        let tree = BTree::open_snapshot(
            pager.clone(),
            REALM,
            root,
            next,
            PAGE,
            CommitId::new(commit.value() - 1),
        );
        assert_newer(tree.get(&row_key(1)).await, root, commit);
    }
}

/// A retained row whose page a later commit overwrote: `begin_read_at`
/// returns the typed error instead of the newer bytes.
#[tokio::test(flavor = "current_thread")]
async fn a_historical_read_of_an_overwritten_page_fails_with_a_typed_error() {
    let (db, first) = store().await;
    let first_root = db.writer.lock().await.root_page_id;
    let second = write_round(&db, 1).await;
    {
        // Hold the writer lock while forging the newer page.
        let _writer = db.writer.lock().await;
        let _births = db.pager.birth_scope(second.value() + 3);
        let body = vec![0u8; PAGE - ENVELOPE_OVERHEAD];
        db.pager
            .write_main_page(first_root, REALM, PageKind::BTreeLeaf, &body)
            .await
            .unwrap();
        db.pager.flush_main(REALM).await.unwrap();
    }
    db.pager.evict_clean_main_pages().unwrap();
    let read = db.begin_read_at(first).await.unwrap();
    match read.get(&row_key(0)).await {
        Err(PagedbError::PageNewerThanSnapshot {
            page_id,
            birth,
            pinned,
        }) => {
            assert_eq!(page_id, first_root);
            assert_eq!(birth, CommitId::new(second.value() + 3));
            assert_eq!(pinned, first);
        }
        other => panic!("expected PageNewerThanSnapshot, got {other:?}"),
    }
}

/// A compaction stamps its pages with the commit it publishes, so readers of
/// that commit and later ones pass the check, and a reopen reads every row.
#[tokio::test(flavor = "current_thread")]
async fn compaction_stamps_the_commit_it_publishes() {
    let vfs = MemVfs::new();
    let options = OpenOptions::default().with_commit_history_retain(RetainPolicy::Disabled);
    let db = Db::open(vfs.clone(), KEK, PAGE, REALM, options.clone())
        .await
        .unwrap();
    for round in 0..4 {
        write_round(&db, round).await;
    }
    let stats = db.compact_now().await.unwrap();
    assert!(stats.main_db_pages_reclaimed > 0);
    let compacted = db.latest_commit();
    let root = db.writer.lock().await.root_page_id;
    assert_eq!(disk_birth(&vfs, root).await, compacted.value());
    super::reader_table::assert_reads_round(&db, 3).await;
    write_round(&db, 4).await;
    drop(db);
    let db = Db::open(vfs, KEK, PAGE, REALM, options).await.unwrap();
    super::reader_table::assert_reads_round(&db, 4).await;
}

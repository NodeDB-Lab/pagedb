//! Leaf sibling links on disk.
//!
//! A commit relocates a leaf by copy-on-write and rewrites only its parent
//! spine. The left neighbour still names the old page. So no walk reads a
//! sibling link, and every leaf pagedb writes carries zero links. These tests
//! cover both halves: the bulk loader writes zero links, and a walk over an
//! image with stale links returns every key.

use bytes::Bytes;

use crate::RealmId;
use crate::btree::BTree;
use crate::btree::internal::{Internal, InternalEntry};
use crate::btree::leaf::{Leaf, LeafValue};
use crate::btree::node::body_capacity;
use crate::pager::{PageKind, Pager};
use crate::vfs::memory::MemVfs;

use super::basic::fresh_pager;

const PAGE: usize = 4096;
const REALM: RealmId = RealmId::new([1; 16]);

/// Every leaf page reachable from `root`, found through the parents.
async fn leaf_page_ids(pager: &Pager<MemVfs>, root: u64) -> Vec<u64> {
    let mut leaves = Vec::new();
    let mut pending = vec![root];
    while let Some(page_id) = pending.pop() {
        let (guard, kind) = pager.read_main_node(page_id, REALM).await.unwrap();
        let body = guard.body();
        match kind {
            PageKind::BTreeLeaf => leaves.push(page_id),
            PageKind::BTreeInternal => {
                let internal = Internal::decode(&body).unwrap();
                pending.push(internal.leftmost_child);
                pending.extend(internal.entries.iter().map(|entry| entry.right_child));
            }
            other => panic!("page {page_id} is a {other:?}, not a tree node"),
        }
    }
    leaves
}

async fn assert_no_leaf_links(pager: &Pager<MemVfs>, root: u64) -> usize {
    let leaves = leaf_page_ids(pager, root).await;
    for &page_id in &leaves {
        let guard = pager
            .read_main_page(page_id, REALM, PageKind::BTreeLeaf)
            .await
            .unwrap();
        let leaf = Leaf::decode(&guard.body()).unwrap();
        assert_eq!(
            (leaf.left_sibling, leaf.right_sibling),
            (0, 0),
            "leaf {page_id} carries sibling links that no write path keeps current"
        );
    }
    leaves.len()
}

fn records(count: u32) -> Vec<(Vec<u8>, Bytes)> {
    (0..count)
        .map(|i| {
            (
                format!("key-{i:05}").into_bytes(),
                Bytes::from(vec![0x5Au8; 100]),
            )
        })
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn bulk_loaded_leaves_carry_no_sibling_links() {
    let pager = fresh_pager().await;
    let mut tree = BTree::open(pager.clone(), REALM, 0, 4, PAGE);
    tree.bulk_load(records(400)).await.unwrap();

    let leaves = assert_no_leaf_links(&pager, tree.root_page_id()).await;
    assert!(
        leaves > 2,
        "the load must span several leaves for the links to matter; got {leaves}"
    );
}

/// The shape a compaction leaves behind: a bulk-loaded tree, then a commit that
/// relocates one leaf that is not the first. A bounded key scan and a range
/// delete over the whole tree must both see every key.
#[tokio::test(flavor = "current_thread")]
async fn key_scan_after_relocating_a_bulk_loaded_leaf_returns_every_key() {
    let pager = fresh_pager().await;
    let mut tree = BTree::open(pager.clone(), REALM, 0, 4, PAGE);
    let loaded = records(400);
    let expected: Vec<Vec<u8>> = loaded.iter().map(|(key, _)| key.clone()).collect();
    tree.bulk_load(loaded).await.unwrap();
    assert!(leaf_page_ids(&pager, tree.root_page_id()).await.len() > 2);

    // The last key lives in the last leaf. Rewriting it relocates that leaf,
    // and the leaf before it keeps naming the old page.
    let last = expected.last().unwrap().clone();
    tree.put(&last, b"rewritten").await.unwrap();
    tree.materialize_dirty().await.unwrap();

    let scanned = tree
        .collect_keys_batch_in_range(None, None, usize::MAX)
        .await
        .unwrap();
    assert_eq!(scanned, expected);
    assert_eq!(
        tree.get(&last).await.unwrap().as_deref(),
        Some(b"rewritten".as_slice())
    );
    assert_no_leaf_links(&pager, tree.root_page_id()).await;

    let deleted = tree.delete_range(b"key-", b"key-~").await.unwrap();
    assert_eq!(deleted, expected.len() as u64);
    assert!(
        tree.collect_keys_batch_in_range(None, None, usize::MAX)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A leaf in an existing image can hold any value in its links: a link to
/// itself, a link back to an earlier leaf, or a link to a page that was never
/// allocated. Every walk ignores them. A leaf the write path relocates drops
/// them.
#[tokio::test(flavor = "current_thread")]
async fn stale_sibling_links_in_an_existing_image_are_ignored() {
    const LEFT: u64 = 40;
    const RIGHT: u64 = 41;
    const ROOT: u64 = 42;
    let pager = fresh_pager().await;

    let mut left = Leaf::new();
    left.right_sibling = LEFT;
    left.left_sibling = 99;
    left.upsert(b"a", LeafValue::Inline(b"va".as_slice().into()));
    left.upsert(b"b", LeafValue::Inline(b"vb".as_slice().into()));
    let mut right = Leaf::new();
    right.right_sibling = LEFT;
    right.left_sibling = RIGHT;
    right.upsert(b"m", LeafValue::Inline(b"vm".as_slice().into()));
    right.upsert(b"n", LeafValue::Inline(b"vn".as_slice().into()));
    for (page_id, leaf) in [(LEFT, &left), (RIGHT, &right)] {
        let mut body = vec![0u8; body_capacity(PAGE)];
        leaf.encode(&mut body).unwrap();
        pager
            .write_main_page(page_id, REALM, PageKind::BTreeLeaf, &body)
            .await
            .unwrap();
    }
    let root = Internal {
        leftmost_child: LEFT,
        entries: vec![InternalEntry {
            key: b"m".to_vec(),
            right_child: RIGHT,
        }],
    };
    let mut body = vec![0u8; body_capacity(PAGE)];
    root.encode(&mut body).unwrap();
    pager
        .write_main_page(ROOT, REALM, PageKind::BTreeInternal, &body)
        .await
        .unwrap();

    let mut tree = BTree::open(pager.clone(), REALM, ROOT, ROOT + 1, PAGE);
    let all = vec![b"a".to_vec(), b"b".to_vec(), b"m".to_vec(), b"n".to_vec()];
    assert_eq!(
        tree.collect_keys_batch_in_range(None, None, usize::MAX)
            .await
            .unwrap(),
        all
    );
    assert_eq!(
        tree.collect_keys_batch_in_range(Some(b"b".as_slice()), Some(b"n".as_slice()), usize::MAX)
            .await
            .unwrap(),
        vec![b"b".to_vec(), b"m".to_vec()]
    );

    tree.put(b"a", b"va2").await.unwrap();
    tree.put(b"n", b"vn2").await.unwrap();
    tree.materialize_dirty().await.unwrap();
    assert_eq!(
        assert_no_leaf_links(&pager, tree.root_page_id()).await,
        2,
        "both relocated leaves must drop the stale links they were read with"
    );

    assert_eq!(tree.delete_range(b"a", b"z").await.unwrap(), 4);
    assert!(tree.get(b"m").await.unwrap().is_none());
}

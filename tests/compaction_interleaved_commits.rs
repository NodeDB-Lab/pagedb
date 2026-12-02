//! Compaction interleaved with many small commits.
//!
//! An embedder runs `compact_now` then `gc_now` on a timer while its writer
//! commits one small `put_batch` or `delete_batch` per transaction. Both calls
//! take the writer lock, so the interleaving is a sequence of whole commits
//! and whole compactions. This suite drives that sequence directly, with no
//! timer, so every run takes the same path.
//!
//! A repack bulk-loads a dense tree. Each later commit relocates the leaves it
//! touches by copy-on-write. The store must keep every key readable, and a
//! bounded key scan must return the model's keys, after every step and after
//! a reopen.

use std::collections::BTreeMap;

use bytes::Bytes;
use pagedb::vfs::memory::MemVfs;
use pagedb::{Db, OpenOptions, RealmId};

const PAGE: usize = 4096;
const REALM: RealmId = RealmId::new([0xC4; 16]);
const KEK: [u8; 32] = [0x3D; 32];
/// Commits between two compactions. It does not divide the op count, so
/// commits follow the last compaction.
const COMMITS_PER_COMPACTION: usize = 16;
const KEYS: u32 = 200;
const DELETED: u32 = 150;

enum Op {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

fn key(i: u32) -> Vec<u8> {
    format!("kv/col/k{i}").into_bytes()
}

/// Inserts, then overwrites, then deletes: one op per commit.
fn workload() -> Vec<Op> {
    let mut ops = Vec::new();
    ops.extend((0..KEYS).map(|i| Op::Put(key(i), vec![0xAB; 256])));
    ops.extend((0..KEYS).map(|i| Op::Put(key(i), vec![0xCD; 256])));
    ops.extend((0..DELETED).map(|i| Op::Delete(key(i))));
    ops
}

async fn commit(db: &Db<MemVfs>, op: &Op, model: &mut BTreeMap<Vec<u8>, Vec<u8>>) {
    let mut w = db.begin_write().await.unwrap();
    match op {
        Op::Put(k, v) => {
            w.put_batch(vec![(Bytes::from(k.clone()), Bytes::from(v.clone()))])
                .await
                .unwrap();
            model.insert(k.clone(), v.clone());
        }
        Op::Delete(k) => {
            w.delete_batch(vec![k.clone()]).await.unwrap();
            model.remove(k);
        }
    }
    w.commit().await.unwrap();
}

/// Read every key back and run the bounded key scan over the whole tree.
async fn assert_matches_model(db: &Db<MemVfs>, model: &BTreeMap<Vec<u8>, Vec<u8>>, step: &str) {
    let r = db.begin_read().await.unwrap();
    let scanned = r
        .scan_keys(None, None, usize::MAX)
        .await
        .unwrap_or_else(|e| panic!("{step}: scan_keys failed: {e:?}"));
    let expected: Vec<Vec<u8>> = model.keys().cloned().collect();
    assert_eq!(
        scanned, expected,
        "{step}: scan_keys disagrees with the model"
    );
    for (k, v) in model {
        assert_eq!(
            r.get(k).await.unwrap().as_deref(),
            Some(v.as_slice()),
            "{step}: value for {} is wrong",
            String::from_utf8_lossy(k)
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn compaction_between_small_commits_keeps_every_key_scannable() {
    let vfs = MemVfs::new();
    let db = Db::open(vfs.clone(), KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap();
    let ops = workload();
    assert_ne!(ops.len() % COMMITS_PER_COMPACTION, 0);

    let mut model = BTreeMap::new();
    let mut reclaimed = 0u64;
    let mut compactions = 0u32;
    for (index, op) in ops.iter().enumerate() {
        commit(&db, op, &mut model).await;
        assert_matches_model(&db, &model, &format!("after commit {index}")).await;

        if (index + 1) % COMMITS_PER_COMPACTION == 0 {
            let stats = db.compact_now().await.unwrap();
            assert!(
                !stats.declined_readers_pinned,
                "no reader is open, so compaction must run"
            );
            reclaimed += stats.main_db_pages_reclaimed;
            compactions += 1;
            db.gc_now().await.unwrap();
            assert_matches_model(&db, &model, &format!("after compaction {compactions}")).await;
        }
    }
    assert!(
        reclaimed > 0,
        "the repacks must relocate the tree for this test to prove anything; \
         {compactions} compactions reclaimed nothing"
    );

    drop(db);
    let reopened = Db::open(vfs, KEK, PAGE, REALM, OpenOptions::default())
        .await
        .unwrap();
    assert_matches_model(&reopened, &model, "after reopen").await;

    // A commit and a compaction on the reopened image keep it consistent.
    commit(&reopened, &Op::Put(key(0), vec![0xEF; 256]), &mut model).await;
    reopened.compact_now().await.unwrap();
    reopened.gc_now().await.unwrap();
    commit(&reopened, &Op::Delete(key(KEYS - 1)), &mut model).await;
    assert_matches_model(&reopened, &model, "after reopen, commit, and compaction").await;
}

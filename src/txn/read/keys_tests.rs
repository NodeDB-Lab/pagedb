// SPDX-License-Identifier: Apache-2.0
//! Bounded snapshot key scans without overflow value reads.

use std::sync::atomic::Ordering;

use crate::vfs::memory::MemVfs;
use crate::{Db, OpenOptions, PagedbError, ReaderStallPolicy, RealmId};

async fn open_db() -> Db<MemVfs> {
    Db::open(
        MemVfs::new(),
        [9; 32],
        4096,
        RealmId::new([1; 16]),
        OpenOptions::default(),
    )
    .await
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn key_scan_handles_binary_bounds_and_continuation() {
    let db = open_db().await;
    let keys = [
        vec![],
        vec![0],
        vec![0, 0],
        vec![0, 255],
        vec![255],
        vec![255, 0],
    ];
    let mut write = db.begin_write().await.unwrap();
    for key in &keys {
        write.put(key, b"value").await.unwrap();
    }
    write.commit().await.unwrap();
    let read = db.begin_read().await.unwrap();
    assert_eq!(read.scan_keys(None, None, usize::MAX).await.unwrap(), keys);
    assert_eq!(
        read.scan_keys(Some(&[0]), Some(&[255]), 10).await.unwrap(),
        keys[1..4]
    );
    assert_eq!(
        read.scan_keys(None, Some(&[0]), 10).await.unwrap(),
        keys[..1]
    );
    assert_eq!(
        read.scan_keys(Some(&[255]), None, 10).await.unwrap(),
        keys[4..]
    );
    for (start, end) in [(vec![0], vec![0]), (vec![255], vec![0]), (vec![], vec![])] {
        assert_eq!(
            read.scan_keys(Some(&start), Some(&end), 10).await.unwrap(),
            Vec::<Vec<u8>>::new()
        );
    }
    assert_eq!(
        read.scan_keys(None, None, 0).await.unwrap(),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(
        read.scan_keys(Some(&[255, 255]), None, 10).await.unwrap(),
        Vec::<Vec<u8>>::new()
    );

    let mut collected = Vec::new();
    let mut start = None;
    loop {
        let batch = read.scan_keys(start.as_deref(), None, 2).await.unwrap();
        if let Some(last) = batch.last() {
            let mut next = last.clone();
            next.push(0);
            start = Some(next);
        }
        let ended = batch.len() < 2;
        collected.extend(batch);
        if ended {
            break;
        }
    }
    assert_eq!(collected, keys);
}

#[tokio::test(flavor = "current_thread")]
async fn key_scan_of_an_empty_tree_returns_no_keys() {
    let db = open_db().await;
    let read = db.begin_read().await.unwrap();
    assert_eq!(
        read.scan_keys(None, None, 10).await.unwrap(),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(
        read.scan_keys(None, None, 0).await.unwrap(),
        Vec::<Vec<u8>>::new()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn key_scan_keeps_its_multileaf_snapshot_after_a_commit() {
    let db = open_db().await;
    let keys: Vec<_> = (0..64)
        .map(|n| format!("row:{n:03}").into_bytes())
        .collect();
    let mut write = db.begin_write().await.unwrap();
    for key in &keys {
        write.put(key, &[42; 900]).await.unwrap();
    }
    write.commit().await.unwrap();
    let old = db.begin_read().await.unwrap();
    assert_eq!(old.scan_keys(None, None, 17).await.unwrap(), keys[..17]);

    let mut write = db.begin_write().await.unwrap();
    write.delete(&keys[20]).await.unwrap();
    write.put(b"row:020-new", &[7; 900]).await.unwrap();
    write.put(b"row:064", &[7; 900]).await.unwrap();
    write.commit().await.unwrap();
    assert_eq!(old.scan_keys(None, None, 100).await.unwrap(), keys);
    assert_eq!(
        old.scan_keys(Some(&keys[17]), None, 100).await.unwrap(),
        keys[17..]
    );

    let mut expected = keys;
    expected.remove(20);
    expected.push(b"row:020-new".to_vec());
    expected.push(b"row:064".to_vec());
    expected.sort();
    let current = db.begin_read().await.unwrap();
    assert_eq!(current.scan_keys(None, None, 100).await.unwrap(), expected);
}

#[tokio::test(flavor = "current_thread")]
async fn key_scan_reads_only_the_leaf_when_values_overflow() {
    let db = open_db().await;
    let value = vec![42; 32 * 1024];
    let mut write = db.begin_write().await.unwrap();
    for key in [b"a", b"b", b"c"] {
        write.put(key, &value).await.unwrap();
    }
    write.commit().await.unwrap();
    db.pager.evict_clean_main_pages().unwrap();
    let read = db.begin_read().await.unwrap();
    let misses = || db.pager.inner.buffer_pool_misses.load(Ordering::Relaxed);
    let before = misses();
    assert_eq!(
        read.scan_keys(None, None, 10).await.unwrap(),
        vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
    );
    assert_eq!(
        misses() - before,
        1,
        "only the root leaf enters the cold cache"
    );
    let after_keys = misses();
    assert_eq!(
        read.get(b"b").await.unwrap().as_deref(),
        Some(value.as_slice())
    );
    assert!(
        misses() > after_keys,
        "the value fetch reads previously untouched overflow pages"
    );
    assert_eq!(
        read.get(b"a").await.unwrap().as_deref(),
        Some(value.as_slice())
    );
    assert_eq!(
        read.get(b"c").await.unwrap().as_deref(),
        Some(value.as_slice())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn key_scan_checks_one_shot_abort_before_empty_results() {
    let db = open_db().await;
    db.set_reader_stall_policy(ReaderStallPolicy::AbortOldest);
    let read = db.begin_read().await.unwrap();
    let backlog = db.options.reader_stall_threshold_pages + 1;
    for (start, end, limit) in [
        (None, None, 0),
        (Some(b"z".as_slice()), Some(b"a".as_slice()), 10),
        (None, None, 10),
    ] {
        db.evaluate_stall_policy(backlog).unwrap();
        assert!(matches!(
            read.scan_keys(start, end, limit).await,
            Err(PagedbError::Aborted)
        ));
        assert_eq!(
            read.scan_keys(start, end, limit).await.unwrap(),
            Vec::<Vec<u8>>::new()
        );
    }
}

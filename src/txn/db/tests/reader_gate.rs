//! `begin_read_owned_with` runs its closure inside reader admission. A commit
//! racing the closure publishes only after the closure returns.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::txn::db::VisibilityTestHook;
use crate::{CommitId, CommitPublication};

use super::owned_support::{open, put};

/// Sets `published` to the commit `at_publish` names.
struct PublishedClock {
    published: Arc<AtomicU64>,
    after_durable: Option<tokio::sync::oneshot::Sender<CommitId>>,
}

impl CommitPublication for PublishedClock {
    fn after_durable(&mut self, commit: CommitId) {
        if let Some(signal) = self.after_durable.take() {
            let _ = signal.send(commit);
        }
    }

    fn at_publish(&mut self, commit: CommitId) {
        self.published.store(commit.value(), Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_publishes_only_after_the_capture_closure_returns() {
    let db = open().await;
    let pinned = put(&db, b"row", b"pinned").await;
    let published = Arc::new(AtomicU64::new(pinned.value()));
    let hook = Arc::new(VisibilityTestHook::default());
    db.install_visibility_test_hook(hook.clone());

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let reader_db = Arc::clone(&db);
    let reader_published = Arc::clone(&published);
    let reader = tokio::spawn(async move {
        let closure_db = Arc::clone(&reader_db);
        reader_db
            .begin_read_owned_with(false, move |commit| {
                let _ = entered_tx.send(());
                // Blocks this worker. The commit runs on the other one.
                release_rx.recv().unwrap();
                (
                    commit,
                    closure_db.latest_commit(),
                    reader_published.load(Ordering::SeqCst),
                )
            })
            .await
            .unwrap()
    });
    hook.reader_selected.notified().await;
    hook.allow_reader_registration.notify_one();
    entered_rx.await.unwrap();

    let (begun_tx, begun_rx) = tokio::sync::oneshot::channel();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let (durable_tx, durable_rx) = tokio::sync::oneshot::channel();
    let writer_db = Arc::clone(&db);
    let writer_published = Arc::clone(&published);
    let writer = tokio::spawn(async move {
        let mut txn = writer_db.begin_write().await.unwrap();
        begun_tx.send(()).unwrap();
        go_rx.await.unwrap();
        txn.put(b"row", b"later").await.unwrap();
        let mut publication = PublishedClock {
            published: writer_published,
            after_durable: Some(durable_tx),
        };
        txn.commit_with(&mut publication).await.unwrap()
    });
    begun_rx.await.unwrap();
    // `begin_write` raised `writer_waiting`. Take that signal first.
    hook.writer_waiting.notified().await;
    go_tx.send(()).unwrap();
    let durable = durable_rx.await.unwrap();
    assert_eq!(durable.value(), pinned.value() + 1);
    // Raised right before the commit waits on the gate the closure holds.
    hook.writer_waiting.notified().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!writer.is_finished(), "the commit passed a held gate");
    assert_eq!(db.latest_commit(), pinned);
    assert_eq!(published.load(Ordering::SeqCst), pinned.value());

    release_tx.send(()).unwrap();
    let (read, (commit, latest_inside, published_inside)) = reader.await.unwrap();
    let committed = writer.await.unwrap();
    db.clear_visibility_test_hook();

    assert_eq!(commit, pinned);
    assert_eq!(read.commit_id(), pinned);
    assert_eq!(latest_inside, pinned);
    assert_eq!(published_inside, pinned.value());
    assert_eq!(committed, durable);
    assert_eq!(db.latest_commit(), committed);
    assert_eq!(published.load(Ordering::SeqCst), committed.value());
    assert_eq!(
        read.get(b"row").await.unwrap().as_deref(),
        Some(b"pinned".as_slice())
    );
}

/// Each capture records whether `at_publish` had run for the commit it pinned.
/// The pinned commit and the published clock always agree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capture_racing_commits_sees_one_side_of_each_publication() {
    const COMMITS: u64 = 200;
    let db = open().await;
    let base = put(&db, b"round", &0_u64.to_le_bytes()).await;
    let published = Arc::new(AtomicU64::new(base.value()));
    let done = Arc::new(AtomicBool::new(false));

    let writer_db = Arc::clone(&db);
    let writer_published = Arc::clone(&published);
    let writer_done = Arc::clone(&done);
    let writer = tokio::spawn(async move {
        for round in 1..=COMMITS {
            let mut txn = writer_db.begin_write().await.unwrap();
            txn.put(b"round", &round.to_le_bytes()).await.unwrap();
            let mut publication = PublishedClock {
                published: Arc::clone(&writer_published),
                after_durable: None,
            };
            let commit = txn.commit_with(&mut publication).await.unwrap();
            assert_eq!(commit.value(), base.value() + round);
        }
        writer_done.store(true, Ordering::SeqCst);
    });

    let mut captures = 0_u64;
    while !done.load(Ordering::SeqCst) {
        let clock = Arc::clone(&published);
        let (read, published_at_capture) = db
            .begin_read_owned_with(false, move |_| clock.load(Ordering::SeqCst))
            .await
            .unwrap();
        assert_eq!(
            read.commit_id().value(),
            published_at_capture,
            "the capture mixed two commits"
        );
        let round = read.get(b"round").await.unwrap().unwrap();
        let round = u64::from_le_bytes(<[u8; 8]>::try_from(&round[..]).unwrap());
        assert_eq!(read.commit_id().value(), base.value() + round);
        captures += 1;
        tokio::task::yield_now().await;
    }
    writer.await.unwrap();
    assert!(captures > 0);
}

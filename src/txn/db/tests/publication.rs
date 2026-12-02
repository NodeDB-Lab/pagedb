//! `WriteTxn::commit_with` hook order and poisoning, and
//! `Db::compact_now_quiescent`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::txn::db::VisibilityTestHook;
use crate::vfs::gated::cancel_when;
use crate::vfs::memory::MemVfs;
use crate::{CommitId, CommitPublication, Db};

use super::owned_support::{Hook, Recorder, fill_free_list, open, poisoned_commit, put};

/// Records what the gate and the published commit were at each hook.
struct GateProbe {
    db: Arc<Db<MemVfs>>,
    calls: Vec<(Hook, CommitId, bool)>,
}

impl CommitPublication for GateProbe {
    fn after_durable(&mut self, commit: CommitId) {
        let gate_free = self.db.visibility_gate.try_read().is_ok();
        self.calls.push((
            Hook::AfterDurable(commit),
            self.db.latest_commit(),
            gate_free,
        ));
    }

    fn at_publish(&mut self, commit: CommitId) {
        let gate_free = self.db.visibility_gate.try_read().is_ok();
        self.calls
            .push((Hook::AtPublish(commit), self.db.latest_commit(), gate_free));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn after_durable_runs_before_at_publish_with_the_commit_id() {
    let db = open().await;
    let prior = put(&db, b"row", b"v0").await;
    let mut probe = GateProbe {
        db: Arc::clone(&db),
        calls: Vec::new(),
    };
    let mut txn = db.begin_write().await.unwrap();
    txn.put(b"row", b"v1").await.unwrap();
    let commit = txn.commit_with(&mut probe).await.unwrap();

    assert_eq!(commit.value(), prior.value() + 1);
    assert_eq!(
        probe.calls,
        vec![
            (Hook::AfterDurable(commit), prior, true),
            (Hook::AtPublish(commit), commit, false),
        ],
        "after_durable sees the prior snapshot and a free gate; \
         at_publish sees the new snapshot under the held gate"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_commit_dropped_at_the_gate_poisons_and_skips_at_publish() {
    let db = open().await;
    let hook = Arc::new(VisibilityTestHook::default());
    db.install_visibility_test_hook(hook.clone());
    let mut recorder = Recorder::default();
    let mut txn = db.begin_write().await.unwrap();
    // `begin_write` raised `writer_waiting`. Take that signal first.
    hook.writer_waiting.notified().await;
    txn.put(b"row", b"lost").await.unwrap();
    let (hold, _) = db.hold_published_snapshot().await.unwrap();

    cancel_when(
        Box::pin(txn.commit_with(&mut recorder)),
        hook.writer_waiting.notified(),
    )
    .await;
    drop(hold);
    db.clear_visibility_test_hook();

    let calls = recorder.calls();
    let [Hook::AfterDurable(commit)] = calls.as_slice() else {
        panic!("expected after_durable alone, got {calls:?}");
    };
    assert_eq!(poisoned_commit(db.begin_read().await), *commit);
}

/// Panics in `after_durable`, and records whether `at_publish` ran.
struct PanicAfterDurable {
    published: Arc<AtomicBool>,
}

impl CommitPublication for PanicAfterDurable {
    fn after_durable(&mut self, _commit: CommitId) {
        panic!("after_durable test panic");
    }

    fn at_publish(&mut self, _commit: CommitId) {
        self.published.store(true, Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_panic_in_after_durable_poisons_and_skips_at_publish() {
    let db = open().await;
    let prior = put(&db, b"row", b"v0").await;
    let published = Arc::new(AtomicBool::new(false));
    let task_db = Arc::clone(&db);
    let task_published = Arc::clone(&published);
    let outcome = tokio::spawn(async move {
        let mut txn = task_db.begin_write().await.unwrap();
        txn.put(b"row", b"v1").await.unwrap();
        let mut publication = PanicAfterDurable {
            published: task_published,
        };
        txn.commit_with(&mut publication).await
    })
    .await;

    assert!(outcome.unwrap_err().is_panic());
    assert!(!published.load(Ordering::SeqCst));
    assert_eq!(db.latest_commit(), prior);
    assert_eq!(
        poisoned_commit(db.begin_read().await).value(),
        prior.value() + 1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn quiescent_compaction_runs_once_the_readers_drop() {
    let db = open().await;
    fill_free_list(&db).await;
    let reader = db.begin_read_owned(false).await.unwrap();
    let hook = Arc::new(VisibilityTestHook::default());
    db.install_visibility_test_hook(hook.clone());

    let compact_db = Arc::clone(&db);
    let compaction = tokio::spawn(async move {
        compact_db
            .compact_now_quiescent(Duration::from_secs(30))
            .await
    });
    // Raised once the compaction holds the writer lock, before the gate.
    hook.writer_waiting.notified().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !compaction.is_finished(),
        "the compaction ignored the reader"
    );
    assert_eq!(
        reader.get(b"key-079").await.unwrap().as_deref(),
        Some([79_u8; 64].as_slice())
    );

    drop(reader);
    let stats = compaction.await.unwrap().unwrap();
    db.clear_visibility_test_hook();
    assert!(!stats.declined_readers_pinned);
    assert_eq!(
        db.begin_read()
            .await
            .unwrap()
            .get(b"key-079")
            .await
            .unwrap()
            .as_deref(),
        Some([79_u8; 64].as_slice())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn quiescent_compaction_declines_when_a_reader_outlasts_the_timeout() {
    let db = open().await;
    fill_free_list(&db).await;
    let reader = db.begin_read_owned(false).await.unwrap();

    let stats = db
        .compact_now_quiescent(Duration::from_millis(50))
        .await
        .unwrap();
    assert!(stats.declined_readers_pinned);
    assert_eq!(stats.bytes_truncated, 0);
    assert_eq!(
        reader.get(b"key-079").await.unwrap().as_deref(),
        Some([79_u8; 64].as_slice())
    );

    drop(reader);
    db.begin_write().await.unwrap().commit().await.unwrap();
}

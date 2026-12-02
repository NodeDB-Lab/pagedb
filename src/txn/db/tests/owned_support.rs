//! Fixtures shared by the owned-reader and commit-publication tests.

use std::sync::{Arc, Mutex};

use crate::vfs::memory::MemVfs;
use crate::{CommitId, CommitPublication, Db, OpenOptions, PagedbError, RealmId, Result};

pub(super) const PAGE: usize = 4096;
pub(super) const KEK: [u8; 32] = [0x71; 32];
pub(super) const REALM: RealmId = RealmId::new([0x72; 16]);

pub(super) async fn open_with(options: OpenOptions) -> Arc<Db<MemVfs>> {
    Arc::new(
        Db::open(MemVfs::new(), KEK, PAGE, REALM, options)
            .await
            .unwrap(),
    )
}

pub(super) async fn open() -> Arc<Db<MemVfs>> {
    open_with(OpenOptions::default()).await
}

pub(super) async fn put(db: &Db<MemVfs>, key: &[u8], value: &[u8]) -> CommitId {
    let mut txn = db.begin_write().await.unwrap();
    txn.put(key, value).await.unwrap();
    txn.commit().await.unwrap()
}

/// Write 80 rows, then delete 70, so the free list is not empty and a
/// compaction has pages to reclaim.
pub(super) async fn fill_free_list(db: &Db<MemVfs>) {
    let mut txn = db.begin_write().await.unwrap();
    for index in 0..80_u8 {
        txn.put(format!("key-{index:03}").as_bytes(), &[index; 64])
            .await
            .unwrap();
    }
    txn.commit().await.unwrap();
    let mut txn = db.begin_write().await.unwrap();
    for index in 0..70_u8 {
        txn.delete(format!("key-{index:03}").as_bytes())
            .await
            .unwrap();
    }
    txn.commit().await.unwrap();
    assert_ne!(
        db.writer.lock().await.free_list_root_page_id,
        0,
        "setup error: the free list is empty"
    );
}

/// The commit a poison error names. Panics on any other outcome.
pub(super) fn poisoned_commit<T>(outcome: Result<T>) -> CommitId {
    match outcome {
        Err(PagedbError::DurablyCommittedButUnpublished { commit }) => commit,
        Err(error) => panic!("expected the durable-but-unpublished error, got {error:?}"),
        Ok(_) => panic!("expected the durable-but-unpublished error, the call succeeded"),
    }
}

/// One publication hook call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Hook {
    AfterDurable(CommitId),
    AtPublish(CommitId),
}

/// Records every hook call, in order, into a list the test keeps a share of.
#[derive(Default)]
pub(super) struct Recorder {
    pub(super) calls: Arc<Mutex<Vec<Hook>>>,
}

impl Recorder {
    pub(super) fn calls(&self) -> Vec<Hook> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommitPublication for Recorder {
    fn after_durable(&mut self, commit: CommitId) {
        self.calls.lock().unwrap().push(Hook::AfterDurable(commit));
    }

    fn at_publish(&mut self, commit: CommitId) {
        self.calls.lock().unwrap().push(Hook::AtPublish(commit));
    }
}

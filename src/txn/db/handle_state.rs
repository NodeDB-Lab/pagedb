//! Handle state: the writer-lock guard, poison, and durable publication.

use std::sync::Arc;

use crate::errors::PagedbError;
use crate::vfs::Vfs;
use crate::{CommitId, Result};

use super::core::{Db, HandlePoison, WriterState};
use super::segment::SegmentReconciliation;
use crate::txn::write::{CommitPublication, SegmentSideEffect};

impl<V: Vfs + Clone> Db<V> {
    /// Whether this handle currently holds a writer sentinel lock
    /// (`.writer.lock`, acquired for `Standalone`/`Follower` mode).
    fn holds_write_lock(&self) -> bool {
        !self.sentinel_locks.is_empty()
    }

    /// Debug-only write-path guard: true unless this handle was opened
    /// through a path that was supposed to hold the writer sentinel
    /// (`lock_required`) but doesn't. Handles opened through locking-exempt
    /// entry points (`lock_required == false`) always pass — see the
    /// `lock_required` field doc for which those are. Used by
    /// `debug_assert!`; release builds pay nothing for this check.
    pub(crate) fn write_lock_satisfied(&self) -> bool {
        !self.lock_required || self.holds_write_lock()
    }

    pub(crate) fn ensure_usable(&self) -> Result<()> {
        match &*self.poisoned_commit.lock() {
            Some(HandlePoison::Unpublished(commit)) => {
                Err(PagedbError::durably_committed_but_unpublished(*commit))
            }
            Some(HandlePoison::HeaderOutcomeUnknown { commit, source }) => Err(
                PagedbError::commit_outcome_unknown_shared(*commit, Arc::clone(source)),
            ),
            None => Ok(()),
        }
    }

    pub(crate) fn poison(&self, commit: CommitId) {
        self.poison_with(HandlePoison::Unpublished(commit));
    }

    /// Record a header write that returned an error. The durable header is unknown.
    pub(crate) fn poison_header_outcome_unknown(&self, commit: CommitId, source: Arc<PagedbError>) {
        self.poison_with(HandlePoison::HeaderOutcomeUnknown { commit, source });
    }

    /// The first poison stands, because it names the earliest unknown state.
    fn poison_with(&self, poison: HandlePoison) {
        let mut poisoned = self.poisoned_commit.lock();
        if poisoned.is_none() {
            *poisoned = Some(poison);
        }
    }

    /// Finish a commit whose header is already durable and whose writer state
    /// already names that durable snapshot. The prior reader snapshot remains
    /// visible until the nonce anchor and all required segment effects succeed.
    /// A failed post-header operation leaves the handle poisoned: advancing it
    /// again could expose a catalog whose filesystem side effects are unknown.
    ///
    /// `publication` runs its `at_publish` hook right after the snapshot is
    /// published, with the gate still held. A poisoning path never runs it.
    pub(crate) async fn finish_durable_commit(
        &self,
        state: &WriterState,
        commit: CommitId,
        counter_anchor: u64,
        effects: &[SegmentSideEffect],
        publication: Option<&mut dyn CommitPublication>,
    ) -> Result<SegmentReconciliation> {
        #[cfg(test)]
        self.notify_writer_waiting();
        let visibility = self.visibility_gate.write().await;
        self.finish_durable_commit_visible(
            &visibility,
            state,
            commit,
            counter_anchor,
            effects,
            publication,
        )
        .await
    }

    /// Complete a durable commit while the caller holds `visibility_gate`'s
    /// write guard. Compaction, rekey, and segment repack use this, so the gate
    /// they took earlier stays held through publication.
    pub(crate) async fn finish_durable_commit_visible(
        &self,
        _visibility: &tokio::sync::RwLockWriteGuard<'_, ()>,
        state: &WriterState,
        commit: CommitId,
        counter_anchor: u64,
        effects: &[SegmentSideEffect],
        publication: Option<&mut dyn CommitPublication>,
    ) -> Result<SegmentReconciliation> {
        if let Err(error) = self.pager.commit_anchor(counter_anchor) {
            tracing::error!(commit = commit.0, error = %error, "durable commit anchor failed");
            self.poison(commit);
            return Err(PagedbError::durably_committed_but_unpublished(commit));
        }
        match self.reconcile_segment_effects(effects, commit.0).await {
            Ok(outcome) => {
                self.publish_snapshot(state);
                if let Some(publication) = publication {
                    publication.at_publish(commit);
                }
                Ok(outcome)
            }
            Err(error) => {
                tracing::error!(commit = commit.0, error = %error, "durable commit reconciliation failed");
                self.poison(commit);
                Err(PagedbError::durably_committed_but_unpublished(commit))
            }
        }
    }

    /// Parent directory whose metadata contains `main.db` and its compaction
    /// scratch replacement.
    #[must_use]
    pub(crate) fn main_db_parent_dir(&self) -> &str {
        match self.main_db_path.rsplit_once('/') {
            Some(("", _)) | None => "/",
            Some((parent, _)) => parent,
        }
    }
}

//! Caller hooks that run at the two publication points of a commit.

use crate::vfs::Vfs;
use crate::{CommitId, Result};

use super::txn::WriteTxn;

/// Code an embedder runs at fixed points of [`WriteTxn::commit_with`].
///
/// - `after_durable` runs once the header is durable and the writer state names
///   the commit. Readers still see the prior commit. The visibility gate is not
///   held, so readers keep being admitted at the prior commit.
/// - `at_publish` runs right after the new snapshot is published, while the
///   visibility gate's write side is held. No reader is admitted during it.
///   A reader admitted after it pins this commit.
///
/// Both hooks are synchronous and must not block for long. `at_publish` delays
/// every reader admission while it runs. It must not open a reader on this `Db`,
/// or it deadlocks on the gate it holds.
///
/// When the commit is durable but cannot be published, the handle poisons and
/// `at_publish` never runs. That covers a failed anchor write, a failed segment
/// reconciliation, a dropped future, and a panic in `after_durable`. The caller
/// must fence: work `after_durable` started for this commit must stay invisible
/// until `at_publish`, and a poisoned handle must be reopened.
///
/// A panic in `at_publish` poisons the handle after the snapshot is published.
///
/// A commit that fails before its header is durable runs neither hook.
pub trait CommitPublication: Send {
    /// The header naming `commit` is durable. Readers still see the prior commit.
    fn after_durable(&mut self, commit: CommitId);

    /// The snapshot naming `commit` is published, under the visibility gate.
    fn at_publish(&mut self, commit: CommitId);
}

/// The publication a plain [`WriteTxn::commit`] runs: no hooks.
struct NoPublication;

impl CommitPublication for NoPublication {
    fn after_durable(&mut self, _commit: CommitId) {}

    fn at_publish(&mut self, _commit: CommitId) {}
}

impl<V: Vfs + Clone> WriteTxn<'_, V> {
    /// Flush dirty pages, write the A/B header, apply pending segment side
    /// effects, and publish the new root to readers. Returns the assigned
    /// `CommitId`.
    pub async fn commit(self) -> Result<CommitId> {
        self.commit_with(&mut NoPublication).await
    }

    /// Commit like [`Self::commit`], running `publication`'s hooks at the two
    /// publication points. See [`CommitPublication`] for where each runs.
    pub async fn commit_with(
        mut self,
        publication: &mut dyn CommitPublication,
    ) -> Result<CommitId> {
        let outcome = self.commit_body(publication).await;
        // The per-transaction spill file and the byte gauge it feeds belong to
        // this transaction whichever way it ended: a refused commit that left
        // `tmp/scratch-<seq>` on disk and the gauge non-zero would be a
        // candidate leaving a trace behind, the same class of bug as an
        // advanced allocation cursor. Cleaned up here, once, so no exit from
        // the body can forget it.
        self.cleanup_spill_async().await;
        self.db
            .spill_bytes_in_use
            .store(0, std::sync::atomic::Ordering::Relaxed);
        outcome
    }
}

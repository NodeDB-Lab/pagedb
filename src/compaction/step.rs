//! Budgeted compaction exposed under the [`compact_step`] entry point.
//!
//! Each call checks [`CompactBudget`] between bounded `stream_dense_tree`
//! batches during a `main.db` repack and between segment repacks. If the
//! budget expires mid-`main.db` repack, the scratch file is discarded cleanly
//! and `more_work = true` is returned. Between segments the catalog cursor is
//! saved so the next call resumes where the previous call stopped.

use crate::Result;
use crate::txn::db::Db;
use crate::vfs::Vfs;

use super::types::{CompactBudget, CompactProgress};

/// Run one budgeted compaction step and report what it reclaimed.
///
/// While any reader is registered the pass declines and sets
/// `declined_readers_pinned = true` with `more_work = false` so callers do not
/// spin waiting on pinned readers.
///
/// Returns `PagedbError::WrongMode` if the handle is not in `Standalone` mode.
pub async fn compact_step<V: Vfs + Clone>(
    db: &Db<V>,
    budget: CompactBudget,
) -> Result<CompactProgress> {
    let (progress, _) = super::full::compact_run(db, Some(budget)).await?;
    Ok(progress)
}

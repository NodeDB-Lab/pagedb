//! Full compaction that first waits for registered readers to drain.

use std::time::Duration;

use crate::Result;
use crate::txn::db::Db;
use crate::vfs::Vfs;

use super::full::{acquire_compaction_locks, compact_locked};
use super::types::CompactStats;

impl<V: Vfs + Clone> Db<V> {
    /// Run a full compaction once the registered readers drop.
    ///
    /// [`Self::compact_now`] declines while any reader is registered. This call
    /// takes the writer lock and the visibility gate's write side first. No
    /// commit runs and no reader is admitted while it waits. It waits up to
    /// `timeout` for every registered reader to drop, then runs the pass.
    ///
    /// A reader still registered at the deadline makes the pass decline. The
    /// stats then set
    /// [`declined_readers_pinned`](crate::CompactStats::declined_readers_pinned).
    ///
    /// Every commit, reader admission, and metadata walk waits behind this call.
    /// A task that holds a reader and then waits on this `Db` cannot drop that
    /// reader, so the call declines at the deadline.
    ///
    /// Returns `PagedbError::WrongMode` if the handle is not in `Standalone` mode.
    pub async fn compact_now_quiescent(&self, timeout: Duration) -> Result<CompactStats> {
        use tracing::Instrument;
        async {
            let (mut state, visibility_guard) = acquire_compaction_locks(self).await?;
            let drained = wait_for_readers_to_drain(self, timeout).await;
            tracing::debug!(drained, "quiescent compaction finished waiting for readers");
            self.ensure_usable()?;
            compact_locked(self, &mut state, &visibility_guard).await
        }
        .instrument(tracing::debug_span!("compaction.quiescent"))
        .await
    }
}

/// Wait until no reader is registered or `timeout` passes. Returns whether the
/// readers drained. The caller holds the visibility gate's write side.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
async fn wait_for_readers_to_drain<V: Vfs + Clone>(db: &Db<V>, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, readers_drained(db))
        .await
        .is_ok()
}

/// Resolves once no reader is registered.
///
/// The waiter is enabled before the reader check. A reader that unregisters
/// between the check and the await still wakes it.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
async fn readers_drained<V: Vfs + Clone>(db: &Db<V>) {
    loop {
        let notified = db.readers_drained.notified();
        let mut notified = std::pin::pin!(notified);
        notified.as_mut().enable();
        let drained = db.tracked_readers.lock().is_empty();
        if drained {
            return;
        }
        notified.await;
    }
}

/// Wait until no reader is registered or `timeout` passes. Returns whether the
/// readers drained.
///
/// `wasm32-unknown-unknown` runs on an embedder's executor with no Tokio time
/// driver, and `tokio::time` panics without one. The drain notify races a
/// `setTimeout` timer instead. WASI keeps the Tokio timer, which its runtime
/// drives.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
async fn wait_for_readers_to_drain<V: Vfs + Clone>(db: &Db<V>, timeout: Duration) -> bool {
    use crate::clock::Instant;

    let deadline = Instant::now().checked_add(timeout);
    loop {
        let notified = db.readers_drained.notified();
        let mut notified = std::pin::pin!(notified);
        notified.as_mut().enable();
        let drained = db.tracked_readers.lock().is_empty();
        if drained {
            return true;
        }
        let Some(deadline) = deadline else {
            notified.await;
            continue;
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        // A wake from either side re-checks the readers and the deadline. That
        // covers a timer capped below `remaining` and one that fires early.
        let mut timer = super::js_timer::JsTimer::arm(remaining);
        tokio::select! {
            () = notified.as_mut() => {}
            () = timer.fired() => {}
        }
    }
}

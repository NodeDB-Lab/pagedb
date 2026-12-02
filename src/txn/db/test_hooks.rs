//! Test-only rendezvous hooks and fault points on a `Db` handle.

use std::sync::Arc;

use crate::Result;
use crate::errors::PagedbError;
use crate::vfs::Vfs;

use super::core::Db;

/// Rendezvous points a test installs to stage one reader and writer order.
#[derive(Default)]
pub(crate) struct VisibilityTestHook {
    pub(crate) reader_selected: tokio::sync::Notify,
    pub(crate) allow_reader_registration: tokio::sync::Notify,
    pub(crate) reader_registered: tokio::sync::Notify,
    pub(crate) reader_may_read: tokio::sync::Notify,
    pub(crate) writer_waiting: tokio::sync::Notify,
    /// Raised by an incremental apply once it is inside its publication
    /// window: the tombstone pin scan has run, the live file is the target
    /// image, and the target snapshot is not published yet.
    pub(crate) apply_window_entered: tokio::sync::Notify,
    /// Lets the apply leave that window. A test admits (or fails to admit) a
    /// reader in between.
    pub(crate) apply_window_release: tokio::sync::Notify,
}

/// A point where a test interrupts a rekey, the way a crash there does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RekeyTestFault {
    /// The intent is durable in the live file, and no scratch exists.
    Intent,
    /// Every named page is in the scratch. Its header and intent are not.
    MainPagesTargetReadable,
    /// The scratch is a complete `main.db`, and the rename has not run.
    HeaderTargetPublished,
    /// The rename has landed, and the directory sync has not run.
    MainFileRenamed,
    /// The main database is fully target-sealed and the intent says so, but no
    /// segment has been touched yet. Without a fault here a crash landing in
    /// `MainDone` cannot be produced at all, so the resume path that starts
    /// from it is never entered.
    MainDone,
    /// The intent has been advanced to segments-pending and made durable, and
    /// the segment migration has not begun.
    SegmentsPending,
    SegmentSeal,
    ProgressRowCommit,
    CatalogSwapEffects,
    ProgressDeletion,
}

/// Runs inside `retire_rekey_source_when_safe`'s critical section, once it has
/// decided to defer and before the obligation is recorded. That instant is the
/// only place a test can stand to prove the two are indivisible, because the
/// failure it guards against needs the last reader to leave precisely there.
pub(crate) type RetirementDeferHook<V> = Arc<dyn Fn(&Db<V>) + Send + Sync>;

impl<V: Vfs + Clone> Db<V> {
    pub(crate) fn install_visibility_test_hook(&self, hook: Arc<VisibilityTestHook>) {
        *self.visibility_test_hook.lock() = Some(hook);
    }

    pub(crate) fn install_retirement_defer_hook(&self, hook: RetirementDeferHook<V>) {
        *self.retirement_defer_hook.lock() = Some(hook);
    }

    /// Detach the deferral hook, for the same reason as
    /// [`Self::clear_visibility_test_hook`]: it is a rendezvous, and a later
    /// deferral would park on a counterpart that is no longer coming.
    pub(crate) fn clear_retirement_defer_hook(&self) {
        *self.retirement_defer_hook.lock() = None;
    }

    pub(super) fn await_retirement_defer_hook(&self) {
        let hook = self.retirement_defer_hook.lock().clone();
        if let Some(hook) = hook {
            hook(self);
        }
    }

    /// Detach the hook so the rest of a test runs on unrehearsed paths. Every
    /// pause point is a rendezvous that only completes when its counterpart
    /// notifies, so a hook left installed past the interleaving it was staging
    /// would park the next ordinary `begin_read`.
    pub(crate) fn clear_visibility_test_hook(&self) {
        *self.visibility_test_hook.lock() = None;
    }

    pub(crate) fn interrupt_rekey_after(&self, point: RekeyTestFault) {
        *self.rekey_test_fault.lock() = Some(point);
    }

    pub(crate) fn interrupt_rekey_if_requested(&self, point: RekeyTestFault) -> Result<()> {
        let mut fault = self.rekey_test_fault.lock();
        if *fault == Some(point) {
            *fault = None;
            return Err(PagedbError::Io(std::io::Error::other(
                "rekey test interruption",
            )));
        }
        Ok(())
    }

    pub(crate) async fn pause_after_snapshot_selection(&self) {
        let hook = self.visibility_test_hook.lock().clone();
        if let Some(hook) = hook {
            hook.reader_selected.notify_one();
            hook.allow_reader_registration.notified().await;
        }
    }

    /// Hold an incremental apply inside its publication window so a test can
    /// try to admit a reader there. Mirrors
    /// [`Self::pause_after_snapshot_selection`]: inert unless a hook is
    /// installed.
    pub(crate) async fn pause_in_apply_publication_window(&self) {
        let hook = self.visibility_test_hook.lock().clone();
        if let Some(hook) = hook {
            hook.apply_window_entered.notify_one();
            hook.apply_window_release.notified().await;
        }
    }

    pub(crate) fn notify_reader_registered(&self) {
        if let Some(hook) = self.visibility_test_hook.lock().clone() {
            hook.reader_registered.notify_one();
        }
    }

    pub(crate) fn notify_writer_waiting(&self) {
        if let Some(hook) = self.visibility_test_hook.lock().clone() {
            hook.writer_waiting.notify_one();
        }
    }
}

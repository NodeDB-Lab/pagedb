//! The birth a page write records, and the bound a snapshot read checks.
//!
//! Every `main.db` page records the commit that wrote it. A write session
//! stamps its pages with the commit it publishes, through a [`BirthScope`].
//! Any other write stamps the latest published commit. Both values are at or
//! below the commit that first publishes the page, so no snapshot that can
//! reach the page sees a birth above its own commit.
//!
//! A reader pinned at commit `C` rejects a page with a birth above `C`. A
//! writer reuses a page only after the commit that freed it, so a reused page
//! carries a birth above every snapshot that still names its old bytes.

use std::sync::Arc;
use std::sync::atomic::Ordering as AtomOrd;

use super::pager::Pager;
use crate::Result;
use crate::errors::PagedbError;
use crate::vfs::Vfs;

/// `scoped_birth` value while no [`BirthScope`] is open.
pub(super) const NO_SCOPE: u64 = u64::MAX;

impl<V: Vfs> Pager<V> {
    /// The birth a page write records at this point.
    pub(crate) fn write_birth(&self) -> u64 {
        match self.scoped_birth.load(AtomOrd::SeqCst) {
            NO_SCOPE => self.published_birth.load(AtomOrd::SeqCst),
            scoped => scoped,
        }
    }

    /// Record `commit` as the latest published commit. A write outside any
    /// scope records it as its birth. A restore can move it down.
    pub(crate) fn note_published_commit(&self, commit: u64) {
        self.published_birth.store(commit, AtomOrd::SeqCst);
    }

    /// Stamp every page written until the scope drops with `commit`.
    ///
    /// The caller holds the writer lock, so at most one scope is open, and it
    /// publishes `commit` or nothing.
    pub(crate) fn birth_scope(self: &Arc<Self>, commit: u64) -> BirthScope<V> {
        self.scoped_birth.store(commit, AtomOrd::SeqCst);
        BirthScope {
            pager: Arc::clone(self),
        }
    }
}

/// Reject a page a commit after `bound` wrote. `None` reads every birth.
pub(super) fn check_birth(page_id: u64, birth: u64, bound: Option<u64>) -> Result<()> {
    match bound {
        Some(pinned) if birth > pinned => {
            tracing::warn!(
                page_id,
                birth,
                pinned,
                "a snapshot read reached a page a later commit wrote"
            );
            Err(PagedbError::page_newer_than_snapshot(
                page_id, birth, pinned,
            ))
        }
        _ => Ok(()),
    }
}

/// A write session's birth. Dropping it returns writes to the published birth.
#[must_use]
pub(crate) struct BirthScope<V: Vfs> {
    pager: Arc<Pager<V>>,
}

impl<V: Vfs> Drop for BirthScope<V> {
    fn drop(&mut self) {
        self.pager.scoped_birth.store(NO_SCOPE, AtomOrd::SeqCst);
    }
}

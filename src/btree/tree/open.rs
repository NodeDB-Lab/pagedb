//! Opening a `BTree`: plain, snapshot-bound, rewrite, and write-session trees.

use std::sync::Arc;

use rustc_hash::FxHashMap;

use crate::RealmId;
use crate::pager::Pager;
use crate::vfs::Vfs;

use super::core::BTree;
use super::page_source::{ConsumedPages, PageSource};

impl<V: Vfs> BTree<V> {
    /// Open a tree that allocates only by bumping its own cursor and may
    /// recycle anything it frees. For a tree in a write session — one sharing
    /// the `Db`'s free-page cache, and holding back pages a reader snapshot or
    /// the last durable header may still name — use [`Self::open_session`].
    pub fn open(
        pager: Arc<Pager<V>>,
        realm_id: RealmId,
        root_page_id: u64,
        next_page_id: u64,
        page_size: usize,
    ) -> Self {
        Self::new(pager, realm_id, root_page_id, next_page_id, page_size, None)
    }

    /// Open a read-only view of the tree a snapshot at `commit` names.
    ///
    /// Each page read rejects a page whose birth is above `commit` with
    /// [`PagedbError::PageNewerThanSnapshot`](crate::PagedbError::PageNewerThanSnapshot).
    /// Use it for every read that pins
    /// a commit: a reader of the published snapshot, a historical read, and an
    /// observer.
    pub fn open_snapshot(
        pager: Arc<Pager<V>>,
        realm_id: RealmId,
        root_page_id: u64,
        next_page_id: u64,
        page_size: usize,
        commit: crate::CommitId,
    ) -> Self {
        let mut tree = Self::new(pager, realm_id, root_page_id, next_page_id, page_size, None);
        tree.birth_bound = Some(commit.0);
        tree
    }

    /// Open a durable tree for a rewrite outside a write transaction, such as
    /// a catalog row that publishes under its own header.
    ///
    /// The tree reuses no page below `next_page_id`, so the durable tree and
    /// every snapshot of it stay whole until the header that supersedes them.
    /// Its frees leave through [`Self::drain_freed`] for the caller's free list.
    pub fn open_rewrite(
        pager: Arc<Pager<V>>,
        realm_id: RealmId,
        root_page_id: u64,
        next_page_id: u64,
        page_size: usize,
    ) -> Self {
        let source = PageSource::new(
            next_page_id,
            Arc::new(parking_lot::Mutex::new(Vec::new())),
            &ConsumedPages::new(),
        );
        Self::open_session(
            pager,
            realm_id,
            root_page_id,
            next_page_id,
            page_size,
            source,
        )
    }

    /// Open a tree belonging to `source`'s write session.
    ///
    /// The source is supplied here and nowhere else. [`Self::free_page`]
    /// decides reuse eligibility at the moment of the free, so a threshold or a
    /// consumed-page sink that could arrive later would leave pages classified
    /// against state that has since changed; taking it at construction is what
    /// rules that out rather than asking callers to sequence their calls
    /// correctly.
    pub fn open_session(
        pager: Arc<Pager<V>>,
        realm_id: RealmId,
        root_page_id: u64,
        next_page_id: u64,
        page_size: usize,
        source: PageSource,
    ) -> Self {
        Self::new(
            pager,
            realm_id,
            root_page_id,
            next_page_id,
            page_size,
            Some(source),
        )
    }

    fn new(
        pager: Arc<Pager<V>>,
        realm_id: RealmId,
        root_page_id: u64,
        next_page_id: u64,
        page_size: usize,
        page_source: Option<PageSource>,
    ) -> Self {
        let next = next_page_id.max(4);
        Self {
            pager,
            realm_id,
            root_page_id,
            next_page_id: next,
            freed: Vec::new(),
            freed_reusable: Vec::new(),
            page_size,
            page_source,
            dirty_leaves: FxHashMap::default(),
            scheduled_frees: Vec::new(),
            dirty_parent_paths: FxHashMap::default(),
            fresh_leaves: FxHashMap::default(),
            append_last_key: None,
            append_cached_path: None,
            birth_bound: None,
        }
    }
}

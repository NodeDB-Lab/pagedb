use bytes::Bytes;
use tokio::sync::OnceCell;

use crate::btree::BTree;
use crate::btree::node::NodeKind;
use crate::catalog::codec::{Catalog, SegmentMeta};
use crate::errors::PagedbError;
use crate::pager::PageGuard;
use crate::segment::reader::SegmentReader;
use crate::vfs::Vfs;
use crate::{CommitId, RealmId, Result, ScanBatch};

use super::db_ref::DbRef;

/// A snapshot-isolated read handle. Holds the `BTree` root and allocation
/// cursor at the time the transaction was opened. Unregisters automatically
/// on drop.
///
/// A handle from [`Db::begin_read`](crate::Db::begin_read) borrows its `Db`.
/// A handle from [`Db::begin_read_owned`](crate::Db::begin_read_owned) shares
/// it through an `Arc` and is an [`OwnedReadTxn`].
pub struct ReadTxn<'db, V: Vfs + Clone> {
    db: DbRef<'db, V>,
    commit_id: CommitId,
    root_page_id: u64,
    next_page_id: u64,
    catalog_root_page_id: u64,
    entry_id: u64,
    cached_root: OnceCell<(PageGuard, NodeKind)>,
    cached_catalog_root: OnceCell<(PageGuard, NodeKind)>,
}

impl<'db, V: Vfs + Clone> ReadTxn<'db, V> {
    pub(crate) fn new(
        db: DbRef<'db, V>,
        commit_id: CommitId,
        root_page_id: u64,
        next_page_id: u64,
        catalog_root_page_id: u64,
        entry_id: u64,
    ) -> Self {
        Self {
            db,
            commit_id,
            root_page_id,
            next_page_id,
            catalog_root_page_id,
            entry_id,
            cached_root: OnceCell::new(),
            cached_catalog_root: OnceCell::new(),
        }
    }

    #[must_use]
    pub fn commit_id(&self) -> CommitId {
        self.commit_id
    }

    #[must_use]
    pub fn next_page_id(&self) -> u64 {
        self.next_page_id
    }

    #[must_use]
    pub fn catalog_root_page_id(&self) -> u64 {
        self.catalog_root_page_id
    }

    #[must_use]
    pub fn root_page_id(&self) -> u64 {
        self.root_page_id
    }

    /// The data tree at the pinned commit. Each page read rejects a page a
    /// later commit wrote.
    fn tree(&self) -> BTree<V> {
        BTree::open_snapshot(
            self.db.pager.clone(),
            self.db.realm_id,
            self.root_page_id,
            self.next_page_id,
            self.db.page_size,
            self.commit_id,
        )
    }

    /// The catalog tree at the pinned commit, with the same birth check.
    fn catalog_tree(&self) -> BTree<V> {
        BTree::open_snapshot(
            self.db.pager.clone(),
            self.db.realm_id,
            self.catalog_root_page_id,
            self.next_page_id,
            self.db.page_size,
            self.commit_id,
        )
    }

    fn check_abort(&self) -> Result<()> {
        if self.db.take_reader_abort(self.entry_id) {
            return Err(PagedbError::Aborted);
        }
        Ok(())
    }

    /// Look up `key` in this snapshot.
    ///
    /// The value is returned as [`Bytes`] sharing the cached page's buffer
    /// rather than copied out of it, so a hit allocates nothing. The handle
    /// keeps that buffer alive on its own and the bytes never change under it,
    /// so it stays valid and consistent after the transaction ends. It does
    /// hold the whole page though: code retaining one small value from each of
    /// many pages should copy it out with `to_vec`.
    pub async fn get(&self, key: &[u8]) -> Result<Option<Bytes>> {
        self.check_abort()?;
        if self.root_page_id == 0 {
            return Ok(None);
        }
        let tree = self.tree();
        let (root_guard, root_kind) = self
            .cached_root
            .get_or_try_init(|| tree.read_node_guard(self.root_page_id))
            .await?;
        tree.get_with_cached_root(key, root_guard, *root_kind).await
    }

    /// Forward range scan: `start` inclusive, `end` exclusive.
    ///
    /// Materialising: every record in `[start, end)` is decoded into the
    /// returned `Vec` before the caller sees any of it, so both time and peak
    /// memory scale with the range, not with what the caller ends up reading.
    /// Bound by count instead with [`scan_from`](Self::scan_from) forward or
    /// [`scan_rev_from`](Self::scan_rev_from) backward.
    pub async fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<(Bytes, Bytes)>> {
        self.check_abort()?;
        self.tree().collect_range(start, end).await
    }

    /// Return at most `limit` keys in ascending order without resolving values.
    ///
    /// `start` is inclusive and `end` is exclusive. `None` leaves that bound open.
    /// An empty or inverted range returns no keys, as does a zero limit.
    /// Overflow value pages remain unread.
    /// Resume with the last returned key followed by `0x00`.
    /// A batch shorter than a positive `limit` means the range ended.
    pub async fn scan_keys(
        &self,
        start: Option<&[u8]>,
        end: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>> {
        self.check_abort()?;
        self.tree()
            .collect_keys_batch_in_range(start, end, limit)
            .await
    }

    /// Forward scan of at most `limit` records at or after `start`, in
    /// ascending key order.
    ///
    /// The bounded counterpart to [`scan`](Self::scan). Prefer it whenever the
    /// caller only needs the first few rows at or after a key: `scan` is
    /// materialising — it decodes and returns every record in the range before
    /// the caller sees any of them — so bounding by count is the difference
    /// between reading `limit` records and reading the rest of the tree.
    ///
    /// Deliberately has no upper key bound. Keys are arbitrary byte strings
    /// with no reserved sentinel and no length ceiling, so no concrete maximum
    /// key lies outside the valid domain and any invented one would silently
    /// drop records at the top of the keyspace.
    ///
    /// Resume by passing the last returned key with a `0x00` byte appended:
    /// that is its immediate successor in the key ordering, so paging this way
    /// never skips a record and never returns one twice. A batch shorter than
    /// `limit` means the tree ended.
    pub async fn scan_from(&self, start: &[u8], limit: usize) -> Result<Vec<(Bytes, Bytes)>> {
        self.check_abort()?;
        self.tree().collect_batch_from(start, limit).await
    }

    /// Forward scan of at most `limit` records at or after `start` whose keys
    /// still carry `prefix`, in ascending key order.
    ///
    /// The bounded counterpart to [`scan_prefix`](Self::scan_prefix). Rows
    /// sharing a prefix sort contiguously, so the first key outside it ends the
    /// range. Pass `prefix` as `start` to begin at the first matching row, and
    /// resume exactly as in [`scan_from`](Self::scan_from).
    pub async fn scan_prefix_from(
        &self,
        prefix: &[u8],
        start: &[u8],
        limit: usize,
    ) -> Result<Vec<(Bytes, Bytes)>> {
        self.check_abort()?;
        self.tree()
            .collect_prefix_batch_from(prefix, start, limit)
            .await
    }

    /// Scan matching keys in ascending order, with `start` inclusive.
    ///
    /// Scanning begins at the greater of `prefix` and `start`.
    /// `max_bytes` counts each returned key and its complete value.
    /// The limits exclude vector capacity, allocation overhead, and cached pages.
    /// Values exceeding either limit remain unread, including overflow chains.
    /// `limit` identifies a matching record omitted by a budget.
    /// Record limits take precedence when both budgets exclude that record.
    /// Zero records returns an empty batch without resolving values.
    /// Resume with the last returned key followed by `0x00`.
    pub async fn scan_prefix_from_bounded(
        &self,
        prefix: &[u8],
        start: &[u8],
        max_records: usize,
        max_bytes: usize,
    ) -> Result<ScanBatch> {
        self.check_abort()?;
        self.tree()
            .collect_prefix_batch_bounded(prefix, start, max_records, max_bytes)
            .await
    }

    pub async fn scan_rev(&self, start: &[u8], end: &[u8]) -> Result<Vec<(Bytes, Bytes)>> {
        self.check_abort()?;
        self.tree().scan_rev(start, end).await
    }

    /// Reverse scan of at most `limit` records with keys strictly below
    /// `before`, descending. `before: None` starts at the largest key.
    ///
    /// The bounded counterpart to [`scan_rev`](Self::scan_rev), and the way to
    /// read the newest N records without materialising the range behind them.
    /// Resume by passing the last key returned; the bound is exclusive because
    /// a key has no representable predecessor to resume at.
    pub async fn scan_rev_from(
        &self,
        before: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Bytes, Bytes)>> {
        self.check_abort()?;
        self.tree().collect_rev_batch_before(before, limit).await
    }

    /// Smallest key in the tree, or `None` if empty. O(tree height).
    pub async fn first_key(&self) -> Result<Option<Vec<u8>>> {
        self.check_abort()?;
        self.tree().first_key().await
    }

    /// Largest key in the tree, or `None` if empty. O(tree height).
    pub async fn last_key(&self) -> Result<Option<Vec<u8>>> {
        self.check_abort()?;
        self.tree().last_key().await
    }

    /// Read `len` bytes of `key`'s value from byte `offset`. `None` if absent.
    ///
    /// Reads a window of a large value without materialising it, so a blob can
    /// be consumed in pieces. A range past the end is clamped.
    pub async fn get_range(&self, key: &[u8], offset: u64, len: u64) -> Result<Option<Bytes>> {
        self.check_abort()?;
        self.tree().get_range(key, offset, len).await
    }

    pub async fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Bytes, Bytes)>> {
        self.check_abort()?;
        self.tree().scan_prefix(prefix).await
    }

    pub async fn open_segment(&self, name: &str) -> Result<SegmentReader<V>> {
        self.check_abort()?;
        if self.catalog_root_page_id == 0 {
            return Err(PagedbError::NotFound);
        }
        let tree = self.catalog_tree();
        let key = Catalog::segment_key(self.db.realm_id, name.as_bytes())?;
        let (root_guard, root_kind) = self
            .cached_catalog_root
            .get_or_try_init(|| tree.read_node_guard(self.catalog_root_page_id))
            .await?;
        let value = tree
            .get_with_cached_root(&key, root_guard, *root_kind)
            .await?
            .ok_or(PagedbError::NotFound)?;
        let meta = Catalog::decode_segment_meta(&value)?;
        let limit = u64::try_from(self.db.options.mmap_view_scratch_bytes).unwrap_or(u64::MAX);
        SegmentReader::open_internal(
            self.db.pager.clone(),
            meta,
            self.db.mmap_bytes_in_use.clone(),
            limit,
        )
        .await
    }

    pub async fn list_segments(&self, prefix: &str) -> Result<Vec<SegmentMeta>> {
        self.check_abort()?;
        if self.catalog_root_page_id == 0 {
            return Ok(Vec::new());
        }
        let tree = self.catalog_tree();
        let start = Catalog::segment_key(self.db.realm_id, prefix.as_bytes())?;
        let rows = tree.scan_prefix(&start).await?;
        let mut out = Vec::with_capacity(rows.len());
        for (_k, v) in rows {
            out.push(Catalog::decode_segment_meta(&v)?);
        }
        Ok(out)
    }

    #[must_use]
    pub fn realm_id(&self) -> RealmId {
        self.db.realm_id
    }
}

/// A read transaction that owns a share of its `Db` and holds no borrow.
pub type OwnedReadTxn<V> = ReadTxn<'static, V>;

impl<V: Vfs + Clone> Drop for ReadTxn<'_, V> {
    fn drop(&mut self) {
        self.db.unregister_read(self.entry_id);
    }
}

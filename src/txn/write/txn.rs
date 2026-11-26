//! `WriteTxn` — exclusive write session backed by a `CoW` B+ tree. On commit,
//! flushes dirty pages, writes the new A/B header, and advances the
//! visibility commit id. The commit body lives in [`super::commit`].

use std::sync::atomic::Ordering;

use bytes::Bytes;
use tokio::sync::MutexGuard;

use crate::btree::BTree;
use crate::catalog::codec::{Catalog, RealmQuotas, SegmentMeta};
use crate::crypto::cipher::Cipher;
use crate::errors::{PagedbError, QuotaKind};
use crate::vfs::Vfs;
use crate::{RealmId, Result};

use super::super::db::{Db, WriterState};
use super::counter::CounterRef;
use super::spill::SpillSegmentMeta;

mod bulk;

/// Deferred filesystem operation applied after the A/B header is durable.
pub(crate) enum SegmentSideEffect {
    Promote {
        segment_id: [u8; 16],
    },
    Tombstone {
        segment_id: [u8; 16],
        /// `None` uses the enclosing durable commit. Apply-journal entries
        /// carry their recorded tombstone commit explicitly.
        tombstone_commit_id: Option<u64>,
    },
}

/// An exclusive write transaction. At most one `WriteTxn` exists per `Db` at
/// any time — the writer mutex enforces this. Either `commit` or `abort` must
/// be called; if the `WriteTxn` is dropped without either, dirty pages are
/// silently discarded (equivalent to abort).
///
/// Dropping the future of a mutating call can leave the trees partly updated. So
/// can an error from one, other than input validation. Every later read, mutation,
/// and `commit` on the transaction then returns
/// [`PagedbError::WriteTxnInterrupted`]. Dropping or aborting it stays clean.
pub struct WriteTxn<'db, V: Vfs + Clone> {
    pub(super) db: &'db Db<V>,
    pub(super) guard: MutexGuard<'db, WriterState>,
    pub(super) btree: BTree<V>,
    pub(super) catalog_tree: BTree<V>,
    pub(super) pending_segments: Vec<SegmentSideEffect>,
    pub(super) committed_or_aborted: bool,
    /// Set while a call changes a tree. Each call takes `&mut self`, so a set marker
    /// seen by any later call means an earlier change did not finish. This is a
    /// plain byte store on the hot path, with no allocation and no lock.
    pub(super) mutation_pending: bool,
    /// Monotonic per-txn sequence number; assigned at `begin` from
    /// `Db::txn_seq.fetch_add(1, Relaxed) + 1`. The first `WriteTxn` on a
    /// fresh Db gets `txn_seq == 1`, making `tmp/scratch-1` predictable in
    /// tests.
    pub(crate) txn_seq: u64,
    /// Lazily derived spill cipher. `None` until the first `spill_scope` append.
    pub(crate) spill_cipher: Option<Cipher>,
    /// Lazily created path to the per-txn spill tmp file (`tmp/scratch-<seq>`).
    pub(crate) spill_path: Option<String>,
    /// Cumulative bytes (ciphertext body + tag) written to the spill file.
    pub(crate) spill_bytes_used: u64,
    /// Per-append metadata used by `SpillScope::read` to reconstruct AAD/nonce.
    pub(crate) spill_segments: Vec<SpillSegmentMeta>,
    /// The `(commit_id, page_id)` entries carried by the bounded window of the
    /// durable free list that was scanned at begin. The commit path rewrites
    /// exactly that window (minus the pages reused this txn, plus the pages
    /// freed this txn) and splices it onto [`Self::retained_tail`].
    ///
    /// This is the *whole* set of page ids this transaction is allowed to hand
    /// to the allocator: an id the window did not name cannot be deleted from
    /// the chain by the rewrite, so the untouched tail would still name it.
    pub(crate) free_set_loaded: Vec<(u64, u64)>,
    /// Page ids the scanned window occupied at begin. They become free once
    /// this commit's new chain supersedes them.
    pub(crate) old_chain_pages: Vec<u64>,
    /// The part of the durable chain the window did not reach, and what it
    /// holds. It is neither read nor rewritten: the fresh prefix's last page
    /// simply links to it, and every page beyond carries its own `next`, count
    /// and suffix summary. Carrying its summary is what lets the rewrite encode
    /// the prefix's summaries without ever descending into it.
    pub(crate) retained_tail: crate::pager::freelist::ChainTail,
    /// Oldest live reader pin at begin, or `u64::MAX` when nothing is tracked.
    ///
    /// The reader-stall policy is evaluated against the entries at or above
    /// this — the backlog genuinely held by a reader — and deliberately not
    /// against the reclamation floor. The floor also folds in commit-history
    /// retention, and entries held back by retention are not something aborting
    /// a reader can release: counting them would abort readers for a condition
    /// no reader caused and no abort can relieve. It would also put the depth
    /// of retention on the cost of every commit, since the count walks what it
    /// reports.
    pub(crate) reader_floor: u64,
}

impl<'db, V: Vfs + Clone> WriteTxn<'db, V> {
    pub(crate) async fn begin(db: &'db Db<V>) -> Result<WriteTxn<'db, V>> {
        db.ensure_usable()?;
        let guard = db.writer.lock().await;
        db.ensure_usable()?;
        #[cfg(test)]
        db.notify_writer_waiting();
        // The visibility gate is NOT held for the body of the transaction, only
        // around publication in `commit`. Two things make that safe. Every
        // destructive operation (gc, journal apply, snapshot restore) takes the
        // writer mutex before the gate, and this txn holds that mutex
        // throughout, so they are already excluded. And a reader admitted
        // mid-transaction can only pin a commit at or above the floor scanned
        // below — `begin_read` pins the published commit, and `begin_read_at`
        // cannot reach past the retained history the floor already accounts
        // for — so it cannot make a recycled page observable.
        //
        // Holding it for the whole transaction instead blocked every new reader
        // for the duration of the write, which on a single-threaded runtime is
        // a deadlock rather than a wait.

        // Pages freed *within this txn* must never be recycled within the same
        // txn if they existed before it began: a copy-on-write free means the
        // page is still referenced by the last durable header, and its bytes
        // must stay intact on disk until the header that unreferences it is
        // itself durable. Overwriting such a page and then crashing (or failing
        // the commit after some pages flushed) leaves the durable header
        // pointing at foreign content — detected only later as an AEAD/MAC
        // failure on read, with the store unrecoverable.
        //
        // The threshold is therefore always `next_page_id` as of begin: only
        // pages bump-allocated *by this txn* (id >= threshold, referenced by no
        // header and no snapshot) are recyclable in-session. Pre-existing pages
        // freed here become reusable on a later txn's begin, via the shared
        // cache below, once the free-list naming them is durable and the
        // reclamation floor clears them.
        //
        // (Previously this was 0 when no reader was tracked, which recycled
        // durable-header-referenced pages in-session and silently corrupted the
        // store under crash or commit-failure timing.)
        let min_reader = {
            let readers = db.tracked_readers.lock();
            readers.iter().map(|r| r.commit_id.0).min()
        };
        let reuse_threshold = guard.next_page_id;

        // The reclamation floor: the older of the oldest live-reader pin and
        // the oldest retained commit-history root. Free-list entries tagged
        // below it are observable by no snapshot and safe to recycle now.
        //
        // The reader pin is kept separately. Recycling has to respect both
        // bounds, but the reader-stall policy is about readers alone — see
        // [`WriteTxn::reader_floor`].
        let history_bound = db.history_reclamation_bound(&guard).await?;
        let floor = min_reader
            .unwrap_or(u64::MAX)
            .min(history_bound.unwrap_or(u64::MAX));

        // Rebuild the shared allocator cache from the durable free list.
        //
        // Only a bounded *window* of the chain is materialised. Loading the
        // whole chain made both this scan and the commit that rewrites it cost
        // O(free pages) on the hottest path in the system, which is precisely
        // the residency the `OpenOptions` budgets exist to cap; a store with a
        // large free list would blow past them on every single write.
        //
        // The window is also the safety boundary. A page may enter the
        // allocator cache ONLY from here, and the commit deletes it from the
        // rewritten window in the same breath. Feeding the cache an id this
        // walk did not locate would re-add a page the untouched tail still
        // names — one id in the chain twice, later handed to two different live
        // structures. A leaked page is recoverable; a double-free is not.
        let window = crate::pager::freelist::read_chain_prefix(
            &db.pager,
            db.realm_id,
            guard.free_list_root_page_id,
            crate::pager::freelist::WINDOW_PAGES,
        )
        .await?;
        {
            // Scan order matters: the cache is popped from the back, so the
            // allocator consumes the deepest entries in the window first. That
            // empties the window at the end nearest the retained tail, which is
            // what lets the next rewrite's splice point move forward instead of
            // parking at a fixed depth.
            let mut cache = db.free_page_cache.lock();
            cache.clear();
            for (cid, pid) in &window.entries {
                if *cid < floor {
                    cache.push(*pid);
                }
            }
        }
        // Emptied here, at the boundary, and not again until commit: the trees
        // decide reuse eligibility against this sink as they free, so it must
        // only grow for as long as the session runs.
        db.free_page_consumed.take();

        // One source for every tree in the session, so all three draw from the
        // same cache and record into the same sink.
        let source = crate::btree::PageSource::new(
            reuse_threshold,
            db.free_page_cache.clone(),
            &db.free_page_consumed,
        );
        let btree = BTree::open_session(
            db.pager.clone(),
            db.realm_id,
            guard.root_page_id,
            guard.next_page_id,
            db.page_size,
            source.clone(),
        );
        let catalog_tree = BTree::open_session(
            db.pager.clone(),
            db.realm_id,
            guard.catalog_root_page_id,
            guard.next_page_id,
            db.page_size,
            source,
        );
        // Assign a txn_seq starting from 1: fetch_add returns the old value (0
        // for the first call), so we add 1 to produce 1-based ids.
        let txn_seq = db.txn_seq.fetch_add(1, Ordering::Relaxed) + 1;

        // `Drop` cannot await VFS removal, so it leaves the exact paths of the
        // scratch files it could not remove. This is the first point after
        // those drops that both holds the writer lock and can await, so it is
        // where they are collected. Removal is best effort for the same reason
        // it is in abort and commit: a scratch file nothing references cannot
        // make the durable store unopenable, and the next open sweeps whatever
        // survives. Paths that fail to remove are not requeued — a path that
        // cannot be removed now will not become removable by being retried on
        // every subsequent transaction.
        let orphaned = std::mem::take(&mut *db.orphaned_spill_paths.lock());
        let removal = db.pager.file_removal();
        for path in orphaned {
            let _ = crate::vfs::remove_file(&*db.vfs, &path, removal).await;
        }

        Ok(Self {
            db,
            guard,
            btree,
            catalog_tree,
            pending_segments: Vec::new(),
            committed_or_aborted: false,
            mutation_pending: false,
            txn_seq,
            spill_cipher: None,
            spill_path: None,
            spill_bytes_used: 0,
            spill_segments: Vec::new(),
            free_set_loaded: window.entries,
            old_chain_pages: window.chain_pages,
            retained_tail: window.tail,
            reader_floor: min_reader.unwrap_or(u64::MAX),
        })
    }

    /// Refuse the call when an earlier mutation's future was dropped.
    #[inline]
    pub(super) fn ensure_mutations_finished(&self) -> Result<()> {
        if self.mutation_pending {
            return Err(PagedbError::write_txn_interrupted());
        }
        Ok(())
    }

    /// Mark a mutation as running. A future dropped before
    /// [`Self::finish_mutation`] leaves the mark set.
    #[inline]
    fn start_mutation(&mut self) -> Result<()> {
        self.ensure_mutations_finished()?;
        self.mutation_pending = true;
        Ok(())
    }

    /// Validate an insert, then mark it as running. A rejected record changes no
    /// tree, so the transaction stays usable. The tree validates again, because
    /// other callers reach it directly.
    #[inline]
    fn start_insert(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.ensure_mutations_finished()?;
        self.btree.validate_insert_record_fits(key, value)?;
        self.mutation_pending = true;
        Ok(())
    }

    /// Clear the mark, unless the call can have left a tree partly updated.
    ///
    /// A split frees the old leaf and moves its records to fresh leaves before it
    /// updates the spine. A read error during that update leaves the spine naming a
    /// freed leaf, and the moved records reachable from nothing. An earlier error
    /// in a batch leaves part of the batch applied. So any `Err` keeps the mark.
    ///
    /// The one exception is [`PagedbError::AppendNotMonotonic`]. `BTree::put_append`
    /// raises it only before it changes the tree.
    #[inline]
    fn finish_mutation<T>(&mut self, outcome: &Result<T>) {
        if matches!(outcome, Ok(_) | Err(PagedbError::AppendNotMonotonic)) {
            self.mutation_pending = false;
        }
    }

    /// Write one catalog row under the mutation mark.
    async fn write_catalog_row(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.sync_allocator_to_catalog();
        self.start_mutation()?;
        let outcome = self.catalog_tree.put(key, value).await;
        self.finish_mutation(&outcome);
        outcome?;
        self.sync_allocator_from_catalog();
        Ok(())
    }

    /// Look up `key`, seeing this transaction's own uncommitted writes.
    ///
    /// Returns [`Bytes`] on the same terms as
    /// [`ReadTxn::get`](crate::ReadTxn::get), except that a value written
    /// earlier in this transaction is copied rather than shared: it has no
    /// committed page to borrow from yet.
    pub async fn get(&self, key: &[u8]) -> Result<Option<Bytes>> {
        self.ensure_mutations_finished()?;
        self.btree.get(key).await
    }

    pub async fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.start_insert(key, value)?;
        let outcome = self.btree.put(key, value).await;
        self.finish_mutation(&outcome);
        outcome
    }

    /// Append a key-value pair under the monotonic-key invariant.
    ///
    /// Subsequent calls within the same `WriteTxn` skip the
    /// `path_to_leaf_for_key` descent by reusing the cached rightmost
    /// path; splits and explicitly-invalidating operations (regular `put`,
    /// `delete`) force a re-descent on the next call.
    ///
    /// Intended for op-logs, time-series indexes, FTS posting-list builds
    /// — any workload where the embedder can guarantee monotonically
    /// increasing keys.
    ///
    /// # Errors
    ///
    /// Returns [`PagedbError::AppendNotMonotonic`] if `key` is not
    /// strictly greater than the previously-appended key in this txn.
    pub async fn put_append(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.start_insert(key, value)?;
        let outcome = self.btree.put_append(key, value).await;
        self.finish_mutation(&outcome);
        outcome
    }

    pub async fn delete(&mut self, key: &[u8]) -> Result<bool> {
        self.start_mutation()?;
        let outcome = self.btree.delete(key).await;
        self.finish_mutation(&outcome);
        outcome
    }

    /// Read `len` bytes of `key`'s value from byte `offset`. `None` if absent.
    ///
    /// Reads a window of a large value without materialising it.
    pub async fn get_range(&self, key: &[u8], offset: u64, len: u64) -> Result<Option<Bytes>> {
        self.ensure_mutations_finished()?;
        self.btree.get_range(key, offset, len).await
    }

    /// Forward range scan: `start` inclusive, `end` exclusive.
    ///
    /// Every scan on a write transaction observes that transaction's own
    /// uncommitted writes, so read-modify-write over a range is a single
    /// transaction rather than a read transaction paired with a write one.
    /// Materialising — see [`scan_from`](Self::scan_from) to bound by count.
    pub async fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<(Bytes, Bytes)>> {
        self.ensure_mutations_finished()?;
        self.btree.collect_range(start, end).await
    }

    /// Forward scan of at most `limit` records at or after `start`, ascending.
    /// Resume at the last key returned plus `0x00`.
    pub async fn scan_from(&self, start: &[u8], limit: usize) -> Result<Vec<(Bytes, Bytes)>> {
        self.ensure_mutations_finished()?;
        self.btree.collect_batch_from(start, limit).await
    }

    /// Records whose key starts with `prefix`, ascending.
    pub async fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Bytes, Bytes)>> {
        self.ensure_mutations_finished()?;
        self.btree.scan_prefix(prefix).await
    }

    /// At most `limit` records at or after `start` still carrying `prefix`.
    pub async fn scan_prefix_from(
        &self,
        prefix: &[u8],
        start: &[u8],
        limit: usize,
    ) -> Result<Vec<(Bytes, Bytes)>> {
        self.ensure_mutations_finished()?;
        self.btree
            .collect_prefix_batch_from(prefix, start, limit)
            .await
    }

    /// Reverse range scan: `start` inclusive, `end` exclusive, descending.
    pub async fn scan_rev(&self, start: &[u8], end: &[u8]) -> Result<Vec<(Bytes, Bytes)>> {
        self.ensure_mutations_finished()?;
        self.btree.scan_rev(start, end).await
    }

    /// At most `limit` records with keys strictly below `before`, descending.
    /// `before: None` starts at the largest key.
    pub async fn scan_rev_from(
        &self,
        before: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Bytes, Bytes)>> {
        self.ensure_mutations_finished()?;
        self.btree.collect_rev_batch_before(before, limit).await
    }

    /// Smallest key in the tree, or `None` if empty. O(tree height).
    pub async fn first_key(&self) -> Result<Option<Vec<u8>>> {
        self.ensure_mutations_finished()?;
        self.btree.first_key().await
    }

    /// Largest key in the tree, or `None` if empty. O(tree height).
    pub async fn last_key(&self) -> Result<Option<Vec<u8>>> {
        self.ensure_mutations_finished()?;
        self.btree.last_key().await
    }

    /// Takes the same row shape the scans return, so read output feeds
    /// straight back in without a conversion.
    ///
    /// Ascending key order is a performance property, not a precondition: it
    /// lets consecutive keys in one leaf share a single descent. Any other
    /// order costs a descent per key and is otherwise equivalent to calling
    /// [`put`](Self::put) for each pair.
    ///
    /// Every pair is validated before the first one is applied, so a rejected
    /// record leaves the whole batch unapplied and the transaction usable.
    pub async fn put_batch(&mut self, pairs: Vec<(Bytes, Bytes)>) -> Result<()> {
        self.ensure_mutations_finished()?;
        for (key, value) in &pairs {
            self.btree.validate_insert_record_fits(key, value)?;
        }
        self.start_mutation()?;
        let outcome = self.btree.put_batch(pairs).await;
        self.finish_mutation(&outcome);
        outcome
    }

    pub async fn delete_batch(&mut self, sorted: Vec<Vec<u8>>) -> Result<()> {
        self.start_mutation()?;
        let outcome = self.btree.delete_batch(sorted).await;
        self.finish_mutation(&outcome);
        outcome
    }

    pub async fn delete_range(&mut self, start: &[u8], end: &[u8]) -> Result<u64> {
        self.start_mutation()?;
        let outcome = self.btree.delete_range(start, end).await;
        self.finish_mutation(&outcome);
        outcome
    }

    /// Return a `CounterRef` scoped to this transaction for the named counter.
    ///
    /// The returned handle borrows `self` mutably for its lifetime. Use the
    /// counter, drop the handle, then continue with other transaction
    /// operations. The name must be at most `MAX_SEGMENT_NAME_LEN` bytes
    /// (`PagedbError::NameTooLong` otherwise).
    pub fn counter<'tx>(&'tx mut self, name: &str) -> Result<CounterRef<'tx, V>> {
        self.ensure_mutations_finished()?;
        let key = Catalog::counter_key(name.as_bytes())?;
        Ok(CounterRef {
            catalog_tree: &mut self.catalog_tree,
            main_tree: &mut self.btree,
            mutation_pending: &mut self.mutation_pending,
            key,
        })
    }

    /// Register a segment under `name` in the catalog and schedule promotion
    /// of its staging file to the live path on commit.
    pub async fn link_segment(&mut self, name: &str, meta: &SegmentMeta) -> Result<()> {
        self.ensure_mutations_finished()?;
        self.refuse_segment_from_another_epoch(meta)?;
        let key = Catalog::segment_key(self.db.realm_id, name.as_bytes())?;
        if self.catalog_tree.get(&key).await?.is_some() {
            return Err(PagedbError::AlreadyLinked);
        }
        self.enforce_segment_bytes_quota(meta.realm_id, meta.total_bytes, 0)
            .await?;
        let value = Catalog::encode_segment_meta(meta);
        self.write_catalog_row(&key, &value).await?;
        self.pending_segments.push(SegmentSideEffect::Promote {
            segment_id: meta.segment_id,
        });
        Ok(())
    }

    /// Refuse a segment sealed under an epoch other than the store's.
    ///
    /// A store derives only its header epoch's key at open. A row naming another
    /// epoch reads nowhere after that open, even while this handle's keyring still
    /// holds the key for a reader. This transaction holds the writer slot, so no
    /// rekey can move the epoch before its commit.
    fn refuse_segment_from_another_epoch(&self, meta: &SegmentMeta) -> Result<()> {
        let store_epoch = self.db.mk_epoch.load(std::sync::atomic::Ordering::SeqCst);
        if meta.mk_epoch != store_epoch {
            return Err(PagedbError::segment_epoch_stale(meta.mk_epoch, store_epoch));
        }
        Ok(())
    }

    /// Remove the catalog row for `name` and schedule a tombstone rename on commit.
    pub async fn unlink_segment(&mut self, name: &str) -> Result<()> {
        self.ensure_mutations_finished()?;
        let key = Catalog::segment_key(self.db.realm_id, name.as_bytes())?;
        let value = self
            .catalog_tree
            .get(&key)
            .await?
            .ok_or(PagedbError::NotLinked)?;
        let meta = Catalog::decode_segment_meta(&value)?;
        self.sync_allocator_to_catalog();
        self.start_mutation()?;
        let removed = self.catalog_tree.delete(&key).await;
        self.finish_mutation(&removed);
        let removed = removed?;
        self.sync_allocator_from_catalog();
        if !removed {
            return Err(PagedbError::NotLinked);
        }
        self.pending_segments.push(SegmentSideEffect::Tombstone {
            segment_id: meta.segment_id,
            tombstone_commit_id: None,
        });
        Ok(())
    }

    /// Atomically swap the segment recorded under `name`: tombstone the old
    /// segment id and promote `new_meta`'s staging file on commit.
    pub async fn replace_segment(&mut self, name: &str, new_meta: &SegmentMeta) -> Result<()> {
        self.ensure_mutations_finished()?;
        self.refuse_segment_from_another_epoch(new_meta)?;
        let key = Catalog::segment_key(self.db.realm_id, name.as_bytes())?;
        let existing = self
            .catalog_tree
            .get(&key)
            .await?
            .ok_or(PagedbError::NotLinked)?;
        let old_meta = Catalog::decode_segment_meta(&existing)?;
        self.enforce_segment_bytes_quota(
            new_meta.realm_id,
            new_meta.total_bytes,
            old_meta.total_bytes,
        )
        .await?;
        let value = Catalog::encode_segment_meta(new_meta);
        self.write_catalog_row(&key, &value).await?;
        self.pending_segments.push(SegmentSideEffect::Tombstone {
            segment_id: old_meta.segment_id,
            tombstone_commit_id: None,
        });
        self.pending_segments.push(SegmentSideEffect::Promote {
            segment_id: new_meta.segment_id,
        });
        Ok(())
    }

    /// Check if the realm's committed segment bytes plus `new_bytes` minus
    /// `delta_remove_bytes` would exceed the configured cap. Returns `Ok(())`
    /// when no cap is set or the projected total is within the limit.
    async fn enforce_segment_bytes_quota(
        &self,
        realm: RealmId,
        new_bytes: u64,
        delta_remove_bytes: u64,
    ) -> Result<()> {
        let quota_key = Catalog::quota_key(realm);
        let quotas = match self.catalog_tree.get(&quota_key).await? {
            Some(v) => Catalog::decode_realm_quotas(&v)?,
            None => RealmQuotas::default(),
        };
        let Some(limit) = quotas.max_segment_bytes else {
            return Ok(());
        };
        // Scan all catalog segment rows for this realm to sum committed bytes.
        let mut prefix = Vec::with_capacity(17);
        prefix.push(0x01u8); // CatalogRowKind::Segment
        prefix.extend_from_slice(&realm.0);
        let rows = self.catalog_tree.scan_prefix(&prefix).await?;
        let mut committed: u64 = 0;
        for (_, v) in rows {
            let meta = Catalog::decode_segment_meta(&v)?;
            committed = committed.saturating_add(meta.total_bytes);
        }
        let after_remove = committed.saturating_sub(delta_remove_bytes);
        let projected = after_remove.saturating_add(new_bytes);
        if projected > limit {
            return Err(PagedbError::quota(
                realm,
                QuotaKind::SegmentBytes,
                projected,
                limit,
            ));
        }
        Ok(())
    }

    /// Discard all in-flight dirty pages without writing anything durable.
    /// The spill tmp file (if created) is removed before returning (best-effort;
    /// errors are ignored).
    pub async fn abort(mut self) {
        tracing::debug!(name = "txn.abort", "write transaction aborted");
        self.db.pager.discard_dirty_main();
        self.committed_or_aborted = true;
        self.db
            .spill_bytes_in_use
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.cleanup_spill_async().await;
    }

    /// Before a catalog operation: ensure the catalog tree's allocator cursor
    /// is at least as high as the main tree's, so neither tree allocates the
    /// same page id.
    pub(super) fn sync_allocator_to_catalog(&mut self) {
        let main_next = self.btree.next_page_id();
        let cat_next = self.catalog_tree.next_page_id();
        let shared = main_next.max(cat_next);
        self.catalog_tree.set_next_page_id(shared);
    }

    /// After a catalog operation: propagate any catalog allocation advances
    /// back to the main tree so subsequent main-tree allocations stay above.
    pub(super) fn sync_allocator_from_catalog(&mut self) {
        let cat_next = self.catalog_tree.next_page_id();
        self.btree.set_next_page_id(cat_next);
    }
}

impl<V: Vfs + Clone> Drop for WriteTxn<'_, V> {
    fn drop(&mut self) {
        if !self.committed_or_aborted {
            self.db.pager.discard_dirty_main();
        }
        // These two run however the transaction ended. A caller can drop `commit`
        // or `abort` during their spill cleanup, after that flag is set.
        //
        // The gauge describes the live writer's scratch. This drop is about to
        // release the writer lock, so no other writer has scratch to account for.
        // A gauge left set reports bytes of a transaction that no longer exists.
        self.db
            .spill_bytes_in_use
            .store(0, std::sync::atomic::Ordering::Relaxed);
        // Removal has to await, which a drop cannot. Hand the exact path to the
        // next `begin_write`. If the handle closes first, the next open sweeps it.
        if let Some(path) = self.spill_path.take() {
            self.db.orphaned_spill_paths.lock().push(path);
        }
    }
}

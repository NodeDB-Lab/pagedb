//! Miscellaneous handle accessors: mode predicates, page/file-size queries,
//! cache eviction, compaction entry points, and runtime statistics.

use crate::Result;
use crate::btree::BTree;
use crate::catalog::codec::{Catalog, CatalogRowKind};
use crate::errors::PagedbError;
use crate::observability::DbStats;
use crate::vfs::types::OpenMode;
use crate::vfs::{Vfs, VfsFile};
use std::sync::atomic::Ordering as AtOrd;

use super::super::mode::DbMode;
use super::core::Db;

/// Point-in-time summary of the registered read transactions.
struct ReaderCensus {
    count: u32,
    oldest_commit_id: Option<u64>,
    oldest_age_ms: Option<u64>,
    non_abortable: u32,
}

/// Segment catalog rows read per batch while aggregating `stats()`. Rows are a
/// fixed-width authenticated value, so this is a few KiB resident regardless of
/// how many segments a realm has linked.
const SEGMENT_ROW_BATCH: usize = 512;

impl<V: Vfs + Clone> Db<V> {
    /// Return the mode this handle was opened with.
    pub fn mode(&self) -> DbMode {
        self.mode
    }

    /// Whether `vfs` holds a database. The probe reads only: it creates no
    /// file, lock, or directory.
    pub async fn exists(vfs: &V) -> Result<bool> {
        super::open::main_db_exists(vfs).await
    }

    /// Returns `true` iff this handle is a full writer (Standalone mode).
    ///
    /// Resolved against the same capability matrix the gates enforce, so this
    /// predicate and `begin_write`'s rejection can never disagree.
    pub fn is_writer(&self) -> bool {
        self.mode.open_capabilities().allows_user_writes()
    }

    /// Returns `true` iff `apply_incremental` is callable on this handle
    /// (Follower mode only).
    pub fn can_apply_incremental(&self) -> bool {
        self.mode
            .open_capabilities()
            .applies_incremental_snapshots()
    }

    /// Drop unpinned clean cached main pages so the next read goes to storage,
    /// leaving dirty and pinned entries untouched.
    ///
    /// Compiled only for the crate's own tests: nothing an embedder does is
    /// supposed to depend on whether a page is warm, and publishing the lever
    /// invites exactly that dependency. A test that needs a cold read from
    /// outside the crate reopens the handle instead.
    #[cfg(test)]
    pub(crate) fn evict_main_pages(&self) -> Result<()> {
        self.pager.evict_clean_main_pages()
    }

    /// Current size of `main.db` in bytes, read from the file rather than from
    /// the page allocator — so it reflects truncation a compaction performed.
    pub async fn main_db_byte_size(&self) -> Result<u64> {
        self.ensure_usable()?;
        let f = self.vfs.open(&self.main_db_path, OpenMode::Read).await?;
        f.len().await
    }

    /// Perform online compaction.
    ///
    /// Drains eligible deferred-free pages into the persistent free-list,
    /// repacks the main and catalog B+ trees into densely-allocated page space,
    /// truncates `main.db`, and repacks segment files whose garbage ratio
    /// exceeds 5%.
    ///
    /// Returns a [`crate::CompactStats`] summary of what was reclaimed. While
    /// any reader is registered the pass does not run, and the summary sets
    /// [`declined_readers_pinned`](crate::CompactStats::declined_readers_pinned).
    pub async fn compact_now(&self) -> Result<crate::compaction::CompactStats> {
        self.ensure_usable()?;
        crate::compaction::compact_now(self).await
    }

    /// Run the whole atomic compaction in one call.
    ///
    /// The pass rebuilds `main.db` through a scratch file and a rename, so it
    /// cannot split across writer-lock releases. `budget` is ignored.
    /// The call holds the compaction exclusion until the pass finishes.
    /// A crash mid-pass leaves the old `main.db` in place.
    ///
    /// Returns a [`crate::CompactProgress`] describing what was reclaimed.
    /// `more_work` is always `false`, so one call finishes the pass.
    /// A result with
    /// [`declined_readers_pinned`](crate::CompactProgress::declined_readers_pinned)
    /// set compacted nothing: a registered reader stopped the pass.
    /// Call again after the readers drop.
    pub async fn compact_step(
        &self,
        budget: crate::compaction::CompactBudget,
    ) -> Result<crate::compaction::CompactProgress> {
        self.ensure_usable()?;
        crate::compaction::compact_step(self, budget).await
    }

    /// Reader count, oldest pinned commit id, age of the oldest reader in
    /// milliseconds, and the non-abortable count, read under one lock.
    fn reader_census(&self) -> ReaderCensus {
        let readers = self.tracked_readers.lock();
        let oldest_age_ms = readers
            .iter()
            .map(|r| r.began_at)
            .min()
            .map(|began| u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX));
        ReaderCensus {
            count: u32::try_from(readers.len()).unwrap_or(u32::MAX),
            oldest_commit_id: readers.iter().map(|r| r.commit_id.value()).min(),
            oldest_age_ms,
            non_abortable: u32::try_from(readers.iter().filter(|r| r.non_abortable).count())
                .unwrap_or(u32::MAX),
        }
    }

    /// Collect a point-in-time snapshot of database runtime metrics.
    ///
    /// Waits while a compaction, an incremental apply, or a commit publication
    /// holds the visibility gate. Registers no reader, so a concurrent compaction
    /// waits for this call instead of declining.
    ///
    /// A poisoned handle returns the poison error. Its published roots can name
    /// pages in a file they do not describe, so a walk from them proves nothing.
    pub async fn stats(&self) -> Result<DbStats> {
        self.ensure_usable()?;
        let (_hold, snapshot) = self.hold_published_snapshot().await?;
        let (next_page_id, catalog_root, catalog_next) = (
            snapshot.next_page_id,
            snapshot.catalog_root_page_id,
            snapshot.next_page_id,
        );
        let latest_commit_id = snapshot.commit_id;

        // The commit that published this snapshot counted its free-list chain.
        // Only an open that failed to read the chain head leaves the count
        // unknown. The hold keeps that chain in place, and its read error
        // surfaces here instead of reading as zero.
        let free_list_pending_entries = match snapshot.free_list_entries {
            Some(entries) => entries,
            None => {
                crate::pager::freelist::count_chain(
                    &self.pager,
                    self.realm_id,
                    snapshot.free_list_root_page_id,
                )
                .await?
            }
        };

        let reader_pinned_free_pages = self
            .reader_pinned_free_pages(snapshot.free_list_root_page_id)
            .await?;

        // Main database file size.
        let main_db_bytes = self
            .vfs
            .open(&self.main_db_path, crate::vfs::types::OpenMode::Read)
            .await?
            .len()
            .await?;

        // Buffer pool stats from cache.
        let buffer_pool_pages = { self.pager.inner.buffer_pool.lock().len() as u64 };
        let buffer_pool_hits = self.pager.inner.buffer_pool_hits.load(AtOrd::Relaxed);
        let buffer_pool_misses = self.pager.inner.buffer_pool_misses.load(AtOrd::Relaxed);

        // Dirty pages across both cache classes.
        let dirty_pages = {
            let bp = self.pager.inner.buffer_pool.lock();
            let sc = self.pager.inner.segment_cache.lock();
            (bp.dirty_for_file(crate::pager::core::FileKey::Main).len() + sc.dirty_len()) as u64
        };

        // Tracked readers.
        let census = self.reader_census();

        // Pending tombstones.
        let pending_tombstones =
            u32::try_from(self.pending_tombstones.lock().len()).unwrap_or(u32::MAX);

        // Segment stats from catalog.
        let (segments_live, segments_total_bytes) = self
            .segment_stats(catalog_root, catalog_next, latest_commit_id)
            .await?;

        Ok(DbStats {
            latest_commit_id,
            mode: self.mode,
            main_db_bytes,
            main_db_next_page_id: next_page_id,
            buffer_pool_pages,
            buffer_pool_hits,
            buffer_pool_misses,
            dirty_pages,
            tracked_readers: census.count,
            oldest_reader_commit_id: census.oldest_commit_id,
            oldest_reader_age_ms: census.oldest_age_ms,
            tracked_readers_non_abortable: census.non_abortable,
            pending_tombstones,
            segments_live,
            segments_total_bytes,
            mmap_bytes_in_use: self.mmap_bytes_in_use.load(AtOrd::Relaxed),
            mk_epoch: self.mk_epoch.load(AtOrd::SeqCst),
            free_list_pending_entries,
            reader_pinned_free_pages,
            page_size: self.page_size as u64,
            spill_bytes_in_use: self.spill_bytes_in_use.load(AtOrd::Relaxed),
        })
    }

    /// Count free-list entries freed strictly after the oldest live reader pin
    /// (in-process or reader table), excluding pages already freed at or before
    /// the pinned commit and excluding commit-history retention.
    async fn reader_pinned_free_pages(&self, free_list_root_page_id: u64) -> Result<u64> {
        let Some(floor) = self.oldest_store_pin().await? else {
            return Ok(0);
        };
        let Some(strict_floor) = floor.checked_add(1) else {
            return Ok(0);
        };
        crate::pager::freelist::count_at_or_above_floor(
            &self.pager,
            self.realm_id,
            free_list_root_page_id,
            strict_floor,
        )
        .await
    }

    /// Count live catalog segments and sum their total bytes in bounded batches.
    async fn segment_stats(
        &self,
        catalog_root: u64,
        catalog_next: u64,
        latest_commit_id: u64,
    ) -> Result<(u32, u64)> {
        if catalog_root == 0 {
            return Ok((0, 0));
        }
        let tree = BTree::open_snapshot(
            self.pager.clone(),
            self.realm_id,
            catalog_root,
            catalog_next,
            self.page_size,
            crate::CommitId(latest_commit_id),
        );
        let seg_prefix = [CatalogRowKind::Segment as u8];
        let mut cursor: Vec<u8> = seg_prefix.to_vec();
        let mut seg_count = 0u32;
        let mut seg_bytes = 0u64;
        loop {
            let batch = tree
                .collect_prefix_batch_from(&seg_prefix, &cursor, SEGMENT_ROW_BATCH)
                .await?;
            let Some((last_key, _)) = batch.last() else {
                break;
            };
            cursor.clear();
            cursor.extend_from_slice(last_key);
            cursor.push(0);
            let exhausted = batch.len() < SEGMENT_ROW_BATCH;

            for (_key, value) in &batch {
                seg_count = seg_count.saturating_add(1);
                seg_bytes = seg_bytes
                    .checked_add(Catalog::decode_segment_meta(value)?.total_bytes)
                    .ok_or_else(|| {
                        PagedbError::arithmetic_overflow("stats.segments_total_bytes")
                    })?;
            }
            if exhausted {
                break;
            }
        }
        Ok((seg_count, seg_bytes))
    }
}

#[cfg(test)]
mod tests {
    use crate::btree::BTree;
    use crate::catalog::codec::Catalog;
    use crate::vfs::memory::MemVfs;
    use crate::{Db, PagedbError, RealmId, SegmentKind, SegmentPageKind};

    const PAGE: usize = 4096;
    const REALM: RealmId = RealmId::new([0xA5; 16]);

    #[tokio::test(flavor = "current_thread")]
    async fn evict_main_pages_forces_next_read_to_miss_cache() {
        let db = Db::open_internal(MemVfs::new(), [9u8; 32], PAGE, REALM)
            .await
            .unwrap();
        {
            let mut txn = db.begin_write().await.unwrap();
            txn.put(b"hello", b"world").await.unwrap();
            txn.commit().await.unwrap();
        }
        {
            let reader = db.begin_read().await.unwrap();
            assert_eq!(
                reader.get(b"hello").await.unwrap().as_deref(),
                Some(b"world".as_slice())
            );
        }
        let before = db.stats().await.unwrap();

        db.evict_main_pages().unwrap();

        let reader = db.begin_read().await.unwrap();
        assert_eq!(
            reader.get(b"hello").await.unwrap().as_deref(),
            Some(b"world".as_slice())
        );
        let after = db.stats().await.unwrap();
        assert!(
            after.buffer_pool_misses > before.buffer_pool_misses,
            "eviction must force a VFS-backed cache miss: before={before:?}, after={after:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stats_surfaces_malformed_segment_catalog_row() {
        let db = Db::open_internal(MemVfs::new(), [9u8; 32], PAGE, REALM)
            .await
            .unwrap();
        let mut segment = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        segment
            .append_page(SegmentPageKind::Data, b"stats")
            .await
            .unwrap();
        let meta = segment.seal().await.unwrap();
        {
            let mut txn = db.begin_write().await.unwrap();
            txn.link_segment("good", &meta).await.unwrap();
            txn.commit().await.unwrap();
        }

        let (catalog_root, next_page_id) = {
            let state = db.writer.lock().await;
            (state.catalog_root_page_id, state.next_page_id)
        };
        let mut tree = BTree::open(
            db.pager.clone(),
            db.realm_id,
            catalog_root,
            next_page_id,
            db.page_size,
        );
        tree.put(
            &Catalog::segment_key(REALM, b"bad").unwrap(),
            b"not a segment meta",
        )
        .await
        .unwrap();
        tree.flush().await.unwrap();
        {
            let mut state = db.writer.lock().await;
            state.catalog_root_page_id = tree.root_page_id();
            state.next_page_id = state.next_page_id.max(tree.next_page_id());
            db.publish_snapshot(&state);
        }

        let err = db
            .stats()
            .await
            .expect_err("malformed segment metadata must surface");
        assert!(matches!(err, PagedbError::Corruption(_)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stats_reader_pinned_free_pages_excludes_pre_reader_frees() {
        let db = Db::open_internal(MemVfs::new(), [9u8; 32], PAGE, REALM)
            .await
            .unwrap();

        // Populate and overwrite rows with no open reader to leave reusable
        // free-list entries created before any reader pins the store.
        for i in 0u32..40 {
            let mut w = db.begin_write().await.unwrap();
            w.put(format!("pre-{i:03}").as_bytes(), &vec![0x11u8; 512])
                .await
                .unwrap();
            w.commit().await.unwrap();
        }
        for i in 0u32..40 {
            let mut w = db.begin_write().await.unwrap();
            w.delete(format!("pre-{i:03}").as_bytes()).await.unwrap();
            w.commit().await.unwrap();
        }

        let no_reader = db.stats().await.unwrap();
        assert_eq!(no_reader.page_size, PAGE as u64);
        assert!(
            no_reader.free_list_pending_entries > 0,
            "expected pre-reader free-list entries: {no_reader:?}"
        );
        assert_eq!(no_reader.reader_pinned_free_pages, 0);

        // Open a reader, then commit a separate batch of writes and deletes so
        // only the post-reader frees are pinned by this reader.
        let reader = db.begin_read().await.unwrap();
        let after_open = db.stats().await.unwrap();
        assert_eq!(
            after_open.reader_pinned_free_pages, 0,
            "pre-reader free list must not count as reader-pinned: {after_open:?}"
        );

        let mut w = db.begin_write().await.unwrap();
        for i in 0u32..20 {
            w.put(format!("post-{i:03}").as_bytes(), &vec![0x22u8; 512])
                .await
                .unwrap();
        }
        w.commit().await.unwrap();
        let mut w = db.begin_write().await.unwrap();
        for i in 0u32..20 {
            w.delete(format!("post-{i:03}").as_bytes()).await.unwrap();
        }
        w.commit().await.unwrap();

        let with_reader = db.stats().await.unwrap();
        assert!(
            with_reader.reader_pinned_free_pages > 0,
            "post-reader frees must be counted: {with_reader:?}"
        );
        assert!(
            with_reader.reader_pinned_free_pages < with_reader.free_list_pending_entries,
            "pre-reader frees must be excluded from reader_pinned_free_pages: {with_reader:?}"
        );

        drop(reader);
        let after_drop = db.stats().await.unwrap();
        assert_eq!(after_drop.reader_pinned_free_pages, 0);
    }
}

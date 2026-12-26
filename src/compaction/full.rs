//! Full one-shot compaction (entry point: [`compact_now`]):
//!
//! 1. Refuses while any reader pins the page range (relocation/truncation is
//!    unsafe under a pinned reader).
//! 2. Crash-atomically repacks the main + catalog trees into a dense low-address
//!    layout and truncates the reclaimed tail (see [`super::repack`]).
//! 3. Repacks segment files whose garbage ratio exceeds 5%.

use crate::Result;
use crate::catalog::codec::{Catalog, CatalogRowKind, SegmentMeta};
use crate::errors::PagedbError;
use crate::segment::reader::SegmentReader;
use crate::segment::types::SegmentPageKind;
use crate::segment::writer::{STAGING_DIR, SegmentWriter};
use crate::txn::db::{Db, WriterState};
use crate::vfs::{Vfs, VfsFile};

use super::helpers::{
    BudgetClock, SEGMENT_ROW_BATCH, budget_exhausted, replace_segment_compact, segment_rows_from,
};
use super::types::{CompactBudget, CompactProgress, CompactStats};

/// Full online compaction. See module-level docs for the staged flow.
///
/// The body is instrumented via [`tracing::Instrument`] rather than an
/// `EnteredSpan` guard: an entered span guard is `!Send` and would be held
/// across the many `.await` points below, making the returned future `!Send`
/// and thus uncallable from `Send` async contexts (e.g. the nodedb-lite
/// `#[async_trait]` `StorageEngine` impl, which requires `Send` futures).
pub async fn compact_now<V: Vfs + Clone>(db: &Db<V>) -> Result<CompactStats> {
    use tracing::Instrument;
    compact_now_inner(db)
        .instrument(tracing::debug_span!("compaction.run"))
        .await
}

async fn compact_now_inner<V: Vfs + Clone>(db: &Db<V>) -> Result<CompactStats> {
    let (progress, segments_repacked) = compact_run(db, None).await?;
    Ok(CompactStats {
        main_db_pages_reclaimed: progress.pages_relocated,
        segments_repacked,
        bytes_truncated: progress.bytes_freed,
        declined_readers_pinned: progress.declined_readers_pinned,
    })
}

/// Run compaction with an optional [`CompactBudget`].
///
/// Holds `db.writer.lock()` across `main.db` repack so concurrent writes cannot
/// be dropped by the final rename, while keeping `visibility_gate.write()`
/// narrowed to `commit_swap` and per-segment catalog relink so concurrent
/// readers stay unblocked during tree rewrite and segment copy.
pub(super) async fn compact_run<V: Vfs + Clone>(
    db: &Db<V>,
    budget: Option<CompactBudget>,
) -> Result<(CompactProgress, u32)> {
    db.ensure_usable()?;
    db.require_mode(
        "compaction",
        crate::txn::mode::DbMode::Standalone,
        crate::txn::db::DbModeCapabilities::allows_store_maintenance,
    )?;
    let clock = BudgetClock::start();
    let budget_ctx = budget.map(|b| (b, clock));
    let mut progress = CompactProgress::default();
    let mut segments_done: u32 = 0;

    // ── 1. Main + catalog repack under writer lock only ──────────────────────
    {
        let mut state = db.writer.lock().await;
        db.ensure_usable()?;
        #[cfg(test)]
        db.notify_writer_waiting();
        db.free_page_cache.lock().clear();

        if !db.tracked_readers.lock().is_empty() {
            progress.declined_readers_pinned = true;
            return Ok((progress, segments_done));
        }

        if state.free_list_root_page_id != 0 {
            db.blank_free_pages_in_place(&state).await?;
            // Main+catalog repack runs atomically to completion on the isolated
            // scratch pager (leaving concurrent readers unblocked during the
            // rewrite). Segment repacks below are budgeted incrementally across
            // `compact_step` calls via `compaction_segment_cursor`.
            let repack = super::repack::atomic_dense_repack(db, &mut state, None, None).await?;
            if repack.declined_readers_pinned {
                progress.declined_readers_pinned = true;
                return Ok((progress, segments_done));
            }
            progress.pages_relocated = repack.pages_reclaimed;
            progress.bytes_freed = repack.bytes_truncated;
        }
    }

    // ── 2. Incremental segment repack ────────────────────────────────────────
    let segment_prefix = [CatalogRowKind::Segment as u8];
    let mut cursor = db
        .compaction_segment_cursor
        .lock()
        .clone()
        .unwrap_or_else(|| segment_prefix.to_vec());
    loop {
        let batch = {
            let state = db.writer.lock().await;
            segment_rows_from(&db.pager, db.realm_id, &state, &cursor).await?
        };
        let Some((last_key, _)) = batch.last() else {
            *db.compaction_segment_cursor.lock() = None;
            break;
        };
        let exhausted = batch.len() < SEGMENT_ROW_BATCH;
        let next_batch_cursor = {
            let mut next = last_key.clone();
            next.push(0);
            next
        };

        for (index, (key, meta)) in batch.iter().enumerate() {
            let mut next_cursor = key.clone();
            next_cursor.push(0);
            let mut state = db.writer.lock().await;
            db.ensure_usable()?;
            if !db.tracked_readers.lock().is_empty() {
                *db.compaction_segment_cursor.lock() = Some(key.clone());
                progress.declined_readers_pinned = true;
                progress.more_work = false;
                return Ok((progress, segments_done));
            }
            let mut seg_stats = CompactStats::default();
            repack_one_segment_narrow(db, &mut state, key, meta, &mut seg_stats).await?;
            if seg_stats.segments_repacked > 0 {
                segments_done = segments_done.saturating_add(seg_stats.segments_repacked);
                let more_in_batch = index + 1 < batch.len();
                if budget_exhausted(
                    budget_ctx,
                    progress
                        .pages_relocated
                        .saturating_add(u64::from(segments_done)),
                ) && (more_in_batch || !exhausted)
                {
                    *db.compaction_segment_cursor.lock() = Some(next_cursor);
                    progress.more_work = true;
                    return Ok((progress, segments_done));
                }
            }
        }

        cursor = next_batch_cursor;
        if exhausted {
            *db.compaction_segment_cursor.lock() = None;
            break;
        }
    }

    progress.more_work = false;
    Ok((progress, segments_done))
}

/// Check the handle, then take the writer lock and the visibility gate's write
/// side, in the global destructive-operation order.
pub(super) async fn acquire_compaction_locks<V: Vfs + Clone>(
    db: &Db<V>,
) -> Result<(
    tokio::sync::MutexGuard<'_, WriterState>,
    tokio::sync::RwLockWriteGuard<'_, ()>,
)> {
    db.ensure_usable()?;
    db.require_mode(
        "compaction",
        crate::txn::mode::DbMode::Standalone,
        crate::txn::db::DbModeCapabilities::allows_store_maintenance,
    )?;
    // Acquire exclusive writer lock for the entire compact operation.
    let state = db.writer.lock().await;
    db.ensure_usable()?;
    #[cfg(test)]
    db.notify_writer_waiting();
    // Keep reader admission closed from the pin scan through the main-file
    // swap, directory sync, and published replacement snapshot.
    let visibility_guard = db.visibility_gate.write().await;
    Ok((state, visibility_guard))
}

/// The compaction pass proper, run under the locks from
/// [`acquire_compaction_locks`]. Declines while any reader is registered.
pub(super) async fn compact_locked<V: Vfs + Clone>(
    db: &Db<V>,
    state: &mut WriterState,
    visibility_guard: &tokio::sync::RwLockWriteGuard<'_, ()>,
) -> Result<CompactStats> {
    let mut result = CompactStats::default();

    // Compaction relocates and/or truncates pages, invalidating every page id
    // cached for runtime reuse. Drop those reuse hints so a post-compaction
    // commit can't recycle a page the repack now uses for live data.
    db.free_page_cache.lock().clear();

    // ── 1. Refuse while readers are pinned ───────────────────────────────────
    // A dense repack relocates the current tree and truncates the file; pinned
    // in-process readers still reference the old pages, so neither is safe
    // under them. Runtime free-page reuse already
    // reclaims space on ordinary commits, so there is nothing for compaction to
    // do here until the readers drop.
    let has_readers = {
        let readers = db.tracked_readers.lock();
        !readers.is_empty()
    };
    if has_readers {
        // The flag separates a declined pass from a pass that ran and found
        // nothing to reclaim. Both report zero counts.
        result.declined_readers_pinned = true;
        return Ok(result);
    }

    // ── 2. Crash-atomic dense repack of the main + catalog trees ─────────────
    // An empty free-list means every page below the high-water mark is live —
    // the store is already dense, so there is nothing to reclaim and we skip the
    // repack entirely (no wasted rewrite). Otherwise repack via a scratch file +
    // atomic rename; main.db is never modified until the rename (see
    // `super::repack`).
    if state.free_list_root_page_id != 0 {
        // The rename releases the old file unwritten. Secure delete blanks its
        // free pages first.
        db.blank_free_pages_in_place(state).await?;
        let repack =
            super::repack::atomic_dense_repack(db, state, Some(visibility_guard), None).await?;
        result.main_db_pages_reclaimed = repack.pages_reclaimed;
        result.bytes_truncated = repack.bytes_truncated;
    }

    // ── 3. Repack segments ────────────────────────────────────────────────────
    // The catalog is streamed in bounded batches rather than listed: a repack
    // must not size an allocation by how many segments the embedder has linked.
    // Each replacement rewrites the row under its own key, so the cursor stays
    // valid across the mutation and resumes on `key ‖ 0x00`.
    let segment_prefix = [CatalogRowKind::Segment as u8];
    let mut cursor: Vec<u8> = segment_prefix.to_vec();
    loop {
        let batch = segment_rows_from(&db.pager, db.realm_id, state, &cursor).await?;
        let Some((last_key, _)) = batch.last() else {
            break;
        };
        cursor.clear();
        cursor.extend_from_slice(last_key);
        cursor.push(0);
        let exhausted = batch.len() < SEGMENT_ROW_BATCH;

        for (key, meta) in batch {
            repack_one_segment(db, state, visibility_guard, &key, &meta, &mut result).await?;
        }

        if exhausted {
            break;
        }
    }

    Ok(result)
}

/// Repack one catalog-linked segment when its file carries more than 5% garbage,
/// republishing the replacement under the row's own name.
async fn repack_one_segment<V: Vfs + Clone>(
    db: &Db<V>,
    state: &mut WriterState,
    visibility_guard: &tokio::sync::RwLockWriteGuard<'_, ()>,
    key: &[u8],
    meta: &SegmentMeta,
    result: &mut CompactStats,
) -> Result<()> {
    let live = crate::segment::writer::live_path(&meta.segment_id);
    let file_size = db
        .vfs
        .open(&live, crate::vfs::types::OpenMode::Read)
        .await?
        .len()
        .await?;
    // Skip segments with < 5% garbage.
    let threshold = meta.total_bytes.saturating_add(meta.total_bytes / 20);
    if file_size <= threshold {
        return Ok(());
    }

    // The row key is `[kind] || realm_id || name`, so the name the replacement
    // must be relinked under comes straight from the row that carried this
    // meta. Validating it against the meta rejects a malformed key before the
    // repack republishes anything.
    let seg_name = String::from_utf8_lossy(Catalog::validate_segment_key(key, meta)?).into_owned();

    let mmap_limit = u64::try_from(db.options.mmap_view_scratch_bytes).unwrap_or(u64::MAX);
    let reader = SegmentReader::open_internal(
        db.pager.clone(),
        meta.clone(),
        db.mmap_bytes_in_use.clone(),
        mmap_limit,
    )
    .await?;
    db.vfs.mkdir_all(STAGING_DIR).await?;
    let new_segment_id = crate::crypto::random::segment_id()?;
    let mut writer = SegmentWriter::create_internal(
        db.pager.clone(),
        meta.realm_id,
        new_segment_id,
        db.file_id,
        meta.segment_kind,
    )
    .await?;

    for page_id in 1..meta.page_count.saturating_sub(1) {
        match reader.read_page(page_id).await {
            Ok(page_bytes) => {
                writer
                    .append_page(SegmentPageKind::Data, &page_bytes)
                    .await?;
            }
            Err(PagedbError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }

    let new_meta = writer.seal().await?;
    replace_segment_compact(
        db,
        state,
        visibility_guard,
        &seg_name,
        &meta.segment_id,
        &new_meta,
    )
    .await?;
    result.segments_repacked += 1;
    Ok(())
}

/// Repack one segment while holding `visibility_gate.write()` strictly around
/// the catalog relink (`replace_segment_compact`), leaving readers unblocked
/// during the page copy.
async fn repack_one_segment_narrow<V: Vfs + Clone>(
    db: &Db<V>,
    state: &mut WriterState,
    key: &[u8],
    meta: &SegmentMeta,
    result: &mut CompactStats,
) -> Result<()> {
    let live = crate::segment::writer::live_path(&meta.segment_id);
    let file_size = db
        .vfs
        .open(&live, crate::vfs::types::OpenMode::Read)
        .await?
        .len()
        .await?;
    let threshold = meta.total_bytes.saturating_add(meta.total_bytes / 20);
    if file_size <= threshold {
        return Ok(());
    }

    let seg_name = String::from_utf8_lossy(Catalog::validate_segment_key(key, meta)?).into_owned();
    let mmap_limit = u64::try_from(db.options.mmap_view_scratch_bytes).unwrap_or(u64::MAX);
    let reader = SegmentReader::open_internal(
        db.pager.clone(),
        meta.clone(),
        db.mmap_bytes_in_use.clone(),
        mmap_limit,
    )
    .await?;
    db.vfs.mkdir_all(STAGING_DIR).await?;
    let new_segment_id = crate::crypto::random::segment_id()?;
    let mut writer = SegmentWriter::create_internal(
        db.pager.clone(),
        meta.realm_id,
        new_segment_id,
        db.file_id,
        meta.segment_kind,
    )
    .await?;

    for page_id in 1..meta.page_count.saturating_sub(1) {
        match reader.read_page(page_id).await {
            Ok(page_bytes) => {
                writer
                    .append_page(SegmentPageKind::Data, &page_bytes)
                    .await?;
            }
            Err(PagedbError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }

    let new_meta = writer.seal().await?;
    let visibility_guard = db.visibility_gate.write().await;
    replace_segment_compact(
        db,
        state,
        &visibility_guard,
        &seg_name,
        &meta.segment_id,
        &new_meta,
    )
    .await?;
    result.segments_repacked += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::memory::MemVfs;
    use crate::{OpenOptions, RealmId};

    const KEK: [u8; 32] = [0x44; 32];
    const REALM: RealmId = RealmId::new([0x55; 16]);
    const PAGE: usize = 4096;

    #[tokio::test(flavor = "current_thread")]
    async fn compact_step_converges_and_budgets_segments() {
        let vfs = MemVfs::new();
        let db = Db::open(vfs, KEK, PAGE, REALM, OpenOptions::default())
            .await
            .unwrap();
        let mut w = db.begin_write().await.unwrap();
        for i in 0u32..400 {
            w.put(format!("k{i:04}").as_bytes(), &[0xAB; 64])
                .await
                .unwrap();
        }
        w.commit().await.unwrap();

        // Create free-list pages so repack runs.
        let mut w = db.begin_write().await.unwrap();
        for i in 0u32..100 {
            w.delete(format!("k{i:04}").as_bytes()).await.unwrap();
        }
        w.commit().await.unwrap();

        // Even with a tiny budget, atomic main repack converges cleanly without
        // spinning forever.
        let finished = super::super::step::compact_step(&db, CompactBudget::new(1, 0))
            .await
            .unwrap();
        assert!(!finished.more_work);
        let r = db.begin_read().await.unwrap();
        assert_eq!(
            r.get(b"k0399").await.unwrap().as_deref(),
            Some(&[0xAB; 64][..])
        );
        assert!(r.get(b"k0000").await.unwrap().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn build_scratch_leaves_visibility_gate_readable() {
        let vfs = MemVfs::new();
        let db = Db::open(vfs, KEK, PAGE, REALM, OpenOptions::default())
            .await
            .unwrap();
        let mut w = db.begin_write().await.unwrap();
        for i in 0u32..64 {
            w.put(format!("k{i:03}").as_bytes(), &[0x11; 32])
                .await
                .unwrap();
        }
        w.commit().await.unwrap();
        let state = db.writer.lock().await;
        let scratch_pager = std::sync::Arc::new(
            db.pager
                .open_scratch_pager(state.latest_commit_id.saturating_add(1)),
        );
        let _ = super::super::repack::build_scratch(
            &db,
            &state,
            &scratch_pager,
            &format!("{}.compact", db.main_db_path),
            None,
        )
        .await
        .unwrap();
        assert!(
            db.visibility_gate.try_read().is_ok(),
            "visibility_gate must stay readable while building scratch"
        );
    }
}

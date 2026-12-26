//! Internal helpers shared by `compact_now` and `compact_step`: streaming tree
//! rebuild, catalog row paging, segment housekeeping, and header construction.

use std::sync::Arc;

use bytes::Bytes;

use crate::btree::BTree;
use crate::catalog::codec::{Catalog, CatalogRowKind, SegmentMeta};
use crate::errors::PagedbError;
use crate::pager::anchor::HeaderCursor;
use crate::pager::structural_header::MainDbHeaderFields;
use crate::txn::db::{Db, WriterState, encode_free_list_root};
use crate::txn::write::SegmentSideEffect;
use crate::vfs::Vfs;
use crate::{CommitId, Result};

/// Records read from the source tree per batch while a repack streams it.
///
/// One batch is the whole of what the repack holds of the source; the compacted
/// side holds one leaf plus one internal node per level. Neither scales with the
/// size of the store.
const REPACK_RECORD_BATCH: usize = 256;

use super::types::CompactBudget;

/// Monotonic timer safe on both native and `wasm32-unknown-unknown`.
#[derive(Clone, Copy)]
pub(super) struct BudgetClock {
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    started: std::time::Instant,
}

impl BudgetClock {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
            started: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_ms(&self) -> u64 {
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        {
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
        }
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        {
            0
        }
    }
}

/// Returns `true` when `budget` is present and either limit has been reached
/// after at least one unit of work has run.
pub(super) fn budget_exhausted(
    budget: Option<(CompactBudget, BudgetClock)>,
    units_done: u64,
) -> bool {
    if units_done == 0 {
        return false;
    }
    let Some((limit, clock)) = budget else {
        return false;
    };
    (limit.max_pages_relocated > 0 && units_done >= limit.max_pages_relocated)
        || (limit.max_duration_ms > 0 && clock.elapsed_ms() >= limit.max_duration_ms)
}

/// Source tree bounds and optional budget for [`stream_dense_tree`].
pub(super) struct StreamArgs<'a> {
    pub(super) scratch: &'a str,
    pub(super) source_root: u64,
    pub(super) source_next: u64,
    pub(super) budget: Option<(CompactBudget, BudgetClock)>,
}

/// Rebuild every record of the tree rooted at `args.source_root` into `dest`
/// as a dense tree, streaming the source in bounded batches.
///
/// `dest` writes through the isolated `scratch_pager` so compacted pages never
/// occupy `db.pager`'s buffer pool or block concurrent readers. When `budget`
/// expires between batches, returns `Ok(None)` so the caller can drop the
/// scratch file cleanly without losing commits.
pub(super) async fn stream_dense_tree<V: Vfs + Clone>(
    db: &Db<V>,
    scratch_pager: &Arc<crate::pager::Pager<V>>,
    args: StreamArgs<'_>,
    dest: &mut BTree<V>,
    keep: impl Fn(&[u8]) -> bool + Send,
) -> Result<Option<u64>> {
    let source = BTree::open(
        db.pager.clone(),
        db.realm_id,
        args.source_root,
        args.source_next,
        db.page_size,
    );
    let mut loader = dest.bulk_loader_to(args.scratch)?;
    let mut cursor: Vec<u8> = Vec::new();
    let mut moved: u64 = 0;
    loop {
        if budget_exhausted(args.budget, moved) {
            return Ok(None);
        }
        let batch = source
            .collect_batch_from(&cursor, REPACK_RECORD_BATCH)
            .await?;
        let Some((last_key, _)) = batch.last() else {
            break;
        };
        cursor.clear();
        cursor.extend_from_slice(last_key);
        cursor.push(0);
        let exhausted = batch.len() < REPACK_RECORD_BATCH;

        let kept: Vec<(Vec<u8>, Bytes)> = batch
            .into_iter()
            .filter(|(key, _)| keep(key))
            .map(|(key, value)| (key.to_vec(), value))
            .collect();
        if !kept.is_empty() {
            moved = moved.saturating_add(kept.len() as u64);
            loader.push_batch(kept).await?;
        }
        // Flush and evict only from the isolated scratch pager; the live
        // pager's cache stays intact for concurrent readers.
        if scratch_pager.main_dirty_at_budget() {
            scratch_pager
                .flush_main_to(db.realm_id, args.scratch)
                .await?;
            scratch_pager.reset_main_pages()?;
        }

        if exhausted {
            break;
        }
    }
    loader.finish().await?;
    Ok(Some(moved))
}

/// Catalog segment rows read per batch while compaction walks them. A row is a
/// fixed-width authenticated value plus a name capped at
/// `MAX_SEGMENT_NAME_LEN`, so one batch is a few hundred KiB resident however
/// many segments the catalog holds.
pub(super) const SEGMENT_ROW_BATCH: usize = 256;

/// Read one bounded batch of catalog segment rows at or after `cursor`, as
/// `(row key, decoded meta)` pairs.
///
/// Segment repack replaces a row's value under its own key, so key order is
/// stable across the mutations and a caller resumes on `key ‖ 0x00` — the exact
/// successor in the key ordering. The tree is opened per call from the live
/// writer state because each replacement commits a new catalog root. Holding one
/// batch is what keeps compaction's resident cost fixed instead of one
/// `SegmentMeta` per linked segment.
///
/// The row key carries the embedder name, so a caller that needs the name to
/// relink a replacement already has it here and never searches the catalog by
/// segment identity.
pub(super) async fn segment_rows_from<V: Vfs + Clone>(
    pager: &Arc<crate::pager::Pager<V>>,
    realm_id: crate::RealmId,
    state: &WriterState,
    cursor: &[u8],
) -> Result<Vec<(Vec<u8>, SegmentMeta)>> {
    if state.catalog_root_page_id == 0 {
        return Ok(Vec::new());
    }
    let tree = BTree::open(
        pager.clone(),
        realm_id,
        state.catalog_root_page_id,
        state.next_page_id,
        pager.page_size(),
    );
    let prefix = [CatalogRowKind::Segment as u8];
    let rows = tree
        .collect_prefix_batch_from(&prefix, cursor, SEGMENT_ROW_BATCH)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (key, value) in rows {
        let meta = Catalog::decode_segment_meta(&value)?;
        out.push((key.to_vec(), meta));
    }
    Ok(out)
}

/// Point the catalog row `name` at `new_meta` and publish that as one commit.
///
/// The header republishes the commit history and free list `state` holds. A
/// repack that ran has already emptied both in `state`. A skipped repack leaves
/// both live, and the header must not disagree with them.
///
/// A drop before the header write discards the staged catalog pages and changes
/// nothing else. A drop or error from the header write on poisons the handle.
pub(super) async fn replace_segment_compact<V: Vfs + Clone>(
    db: &Db<V>,
    state: &mut WriterState,
    visibility: &tokio::sync::RwLockWriteGuard<'_, ()>,
    name: &str,
    old_segment_id: &[u8; 16],
    new_meta: &SegmentMeta,
) -> Result<()> {
    let key = Catalog::segment_key(db.realm_id, name.as_bytes())?;
    let value = Catalog::encode_segment_meta(new_meta);

    let unpublished = db.discard_unpublished_pages_on_drop();
    let mut cat_tree = BTree::open_rewrite(
        db.pager.clone(),
        db.realm_id,
        state.catalog_root_page_id,
        state.next_page_id,
        db.page_size,
    );
    cat_tree.put(&key, &value).await?;
    cat_tree.flush().await?;

    let new_cat_root = cat_tree.root_page_id();
    let freed_pages = cat_tree.drain_freed();
    let folded = db
        .fold_freed_catalog_pages(
            state,
            &freed_pages,
            cat_tree.next_page_id().max(state.next_page_id),
        )
        .await?;
    db.pager.flush_main(db.realm_id).await?;
    let new_next = folded.next_page_id;
    let new_commit_id = state.latest_commit_id + 1;
    let header_cursor = db.pager.header_cursor()?;
    let new_seq = header_cursor.next_seq()?;
    let counter_anchor = db.pager.pending_anchor();

    let mut catalog_root_bytes = [0u8; 16];
    catalog_root_bytes[..8].copy_from_slice(&new_cat_root.to_le_bytes());
    catalog_root_bytes[8..].copy_from_slice(&new_commit_id.to_le_bytes());

    let fields = MainDbHeaderFields {
        format_version: crate::pager::structural_header::MAIN_FORMAT_VERSION,
        cipher_id: db.cipher_id.as_byte(),
        page_size_log2: page_size_log2(db.page_size)?,
        flags: db.header_flags,
        file_id: db.file_id,
        kek_salt: db.kek_salt,
        mk_epoch: db.mk_epoch.load(std::sync::atomic::Ordering::SeqCst),
        seq: new_seq,
        active_root_page_id: state.root_page_id,
        active_root_txn_id: state.latest_commit_id,
        counter_anchor,
        commit_id: CommitId(new_commit_id),
        free_list_root: encode_free_list_root(folded.root_page_id),
        catalog_root: catalog_root_bytes,
        apply_journal_root_page_id: 0,
        apply_journal_root_version: 0,
        commit_history_root_page_id: state.commit_history_root_page_id,
        commit_history_root_version: state.commit_history_root_version,
        restore_mode: state.restore_mode,
        next_page_id: new_next,
        commit_retain_policy_tag: state.commit_retain_policy_tag,
        commit_retain_policy_value: state.commit_retain_policy_value,
        realm_id: db.realm_id,
    };

    let hk_clone = { db.hk.read().clone() };
    let commit = CommitId(new_commit_id);
    let publish = db.arm_durable_publish(commit);
    let new_slot = match db
        .pager
        .commit_main_header(&hk_clone, &fields, header_cursor.slot)
        .await
    {
        Ok(slot) => slot,
        Err(error) => return Err(publish.header_write_failed(error)),
    };
    unpublished.disarm();
    db.pager.note_header_written(HeaderCursor {
        slot: new_slot,
        seq: new_seq,
    });
    // The catalog is durable at this point. Preserve its state internally but
    // retain the prior reader snapshot until segment replacement is reconciled.
    state.catalog_root_page_id = new_cat_root;
    state.catalog_root_txn_id = new_commit_id;
    state.next_page_id = new_next;
    state.latest_commit_id = new_commit_id;
    state.free_list_root_page_id = folded.root_page_id;
    state.free_list_entries = folded.entries;

    let effects = segment_swap_effects(old_segment_id, &new_meta.segment_id);
    let _ = db
        .finish_durable_commit_visible(visibility, state, commit, counter_anchor, &effects, None)
        .await?;
    publish.disarm();
    Ok(())
}

/// The filesystem work a segment replacement owes once its catalog is durable.
fn segment_swap_effects(old_id: &[u8; 16], new_id: &[u8; 16]) -> [SegmentSideEffect; 2] {
    [
        SegmentSideEffect::Tombstone {
            segment_id: *old_id,
            tombstone_commit_id: None,
        },
        SegmentSideEffect::Promote {
            segment_id: *new_id,
        },
    ]
}

/// Per-commit values for [`make_header_fields`].
#[derive(Clone, Copy)]
pub(super) struct HeaderFieldsParams {
    pub(super) new_commit_id: u64,
    pub(super) new_seq: u64,
    pub(super) counter_anchor: u64,
    pub(super) new_root: u64,
    pub(super) new_cat_root: u64,
    pub(super) new_next: u64,
    pub(super) free_list_root_page_id: u64,
}

/// Build [`MainDbHeaderFields`] for a compaction commit.
///
/// Compaction relocates/truncates pages, so it discards the commit-history
/// index (`commit_history_root = 0`) — exactly as `compact_now` does. Writing
/// the *old* history root here would leave the durable header pointing at a
/// history tree the repack just overwrote/truncated, so a later `begin_read_at`
/// would read garbage. `free_list_root` is supplied by the caller: an
/// intermediate step preserves the still-valid chain; the final dense repack
/// passes 0 (the relocated layout starts with an empty free-list).
pub(super) fn make_header_fields<V: Vfs + Clone>(
    db: &Db<V>,
    state: &WriterState,
    params: &HeaderFieldsParams,
) -> MainDbHeaderFields {
    let HeaderFieldsParams {
        new_commit_id,
        new_seq,
        counter_anchor,
        new_root,
        new_cat_root,
        new_next,
        free_list_root_page_id,
    } = *params;
    // The repack's header. `commit_swap` empties history and free list in `state`.
    let mut catalog_root_bytes = [0u8; 16];
    catalog_root_bytes[..8].copy_from_slice(&new_cat_root.to_le_bytes());
    catalog_root_bytes[8..].copy_from_slice(&new_commit_id.to_le_bytes());
    MainDbHeaderFields {
        format_version: crate::pager::structural_header::MAIN_FORMAT_VERSION,
        cipher_id: db.cipher_id.as_byte(),
        page_size_log2: page_size_log2(db.page_size).unwrap_or(12),
        flags: db.header_flags,
        file_id: db.file_id,
        kek_salt: db.kek_salt,
        mk_epoch: db.mk_epoch.load(std::sync::atomic::Ordering::SeqCst),
        seq: new_seq,
        active_root_page_id: new_root,
        active_root_txn_id: new_commit_id,
        counter_anchor,
        commit_id: CommitId(new_commit_id),
        free_list_root: crate::txn::db::encode_free_list_root(free_list_root_page_id),
        catalog_root: catalog_root_bytes,
        apply_journal_root_page_id: 0,
        apply_journal_root_version: 0,
        commit_history_root_page_id: 0,
        commit_history_root_version: 0,
        restore_mode: state.restore_mode,
        next_page_id: new_next,
        commit_retain_policy_tag: state.commit_retain_policy_tag,
        commit_retain_policy_value: state.commit_retain_policy_value,
        realm_id: db.realm_id,
    }
}

pub(super) fn page_size_log2(page_size: usize) -> Result<u8> {
    match page_size {
        4096 => Ok(12),
        8192 => Ok(13),
        16384 => Ok(14),
        32768 => Ok(15),
        65536 => Ok(16),
        _ => Err(PagedbError::Unsupported),
    }
}

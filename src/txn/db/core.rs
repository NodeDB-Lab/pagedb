//! `Db<V>` struct definition and its small companion types.
//!
//! The handle's behaviour lives in sibling files by concern: `handle_state`
//! (poison and durable publication), `header_fields` (header assembly and
//! root encodings), `commit_meta` (the commit-history row), `key_retirement`,
//! and `test_hooks`. Their items are re-exported here, so callers name them
//! through `core`.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock};

use crate::crypto::CipherId;
use crate::errors::PagedbError;
use crate::options::OpenOptions;
use crate::pager::Pager;
use crate::vfs::Vfs;
use crate::{CommitId, RealmId};

use super::super::mode::DbMode;
use super::super::policy::ReaderStallPolicy;
use super::reader_table::ReaderTableRole;

pub(crate) use super::commit_meta::{CommitHistoryMeta, decode_commit_meta, encode_commit_meta};
pub(super) use super::header_fields::{HeaderFieldsParams, encode_root_ref};
pub(crate) use super::header_fields::{decode_free_list_root, encode_free_list_root};
#[cfg(test)]
pub(crate) use super::test_hooks::{RekeyTestFault, RetirementDeferHook, VisibilityTestHook};

/// A segment tombstone that was deferred because a reader was pinning it at
/// commit time.
#[derive(Debug, Clone)]
pub(crate) struct PendingTombstone {
    pub segment_id: [u8; 16],
    pub commit_id: u64,
}

/// A source epoch that remains leased until all tracked pre-cutover readers
/// have released their snapshot pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingKeyRetirement {
    pub epoch: u64,
    pub cipher_id: CipherId,
}

/// One registered reader's pin record. Held in the `Db`'s tracked-reader `Vec`.
#[derive(Debug)]
pub(crate) struct TrackedReader {
    pub entry_id: u64,
    pub commit_id: CommitId,
    #[allow(dead_code)]
    pub root_page_id: u64,
    pub next_page_id: u64,
    pub catalog_root_page_id: u64,
    pub non_abortable: bool,
    /// When the reader registered; feeds the oldest-reader age in `DbStats`.
    pub began_at: crate::clock::Instant,
}

/// Writer state, guarded by the writer mutex. Holds the current root and
/// allocation cursor; on commit the new values get persisted to the header.
///
/// The A/B slot and sequence a header write must use are deliberately absent
/// here: they live in the Pager's header cursor, which an anchor refresh can
/// advance between two commits without the writer being involved. Two copies
/// would let a refresh and a commit disagree about which slot is live, and the
/// loser of that disagreement is a committed transaction.
pub(crate) struct WriterState {
    pub root_page_id: u64,
    pub next_page_id: u64,
    pub latest_commit_id: u64,
    pub catalog_root_page_id: u64,
    pub catalog_root_txn_id: u64,
    /// Head page id of the durable free-list chain (0 = empty). Stored in the
    /// A/B header's `free_list_root` slot and rewritten atomically with each
    /// commit. See [`crate::pager::freelist`].
    pub free_list_root_page_id: u64,
    /// Entries in the free-list chain, copied into [`ReaderSnapshot`] at
    /// publication. `None` until a commit or an open reads the chain head.
    pub free_list_entries: Option<u64>,
    /// Root page id of the commit-history B+ tree (0 = not yet created).
    pub commit_history_root_page_id: u64,
    /// Version / `txn_id` of the commit-history tree's last write.
    pub commit_history_root_version: u64,
    /// Cached number of entries in the commit-history tree. Maintained by
    /// `write_commit_history_entry` so pruning can skip the full
    /// `collect_range` scan when the count is provably below the retain
    /// limit. `None` means "not yet populated; refresh from disk on first
    /// use". Re-populated lazily after a reopen.
    pub commit_history_count: Option<u64>,
    /// Identity of the apply journal named by the durable header. A zero id
    /// means no apply sidecar is pending reconciliation.
    pub pending_apply_journal_id: [u8; 16],
    /// Header mode preserved by every recovery header rewrite.
    pub restore_mode: u8,
    /// The retention fields of the last header this store wrote. Every header
    /// that is not a commit repeats them. Tag 3 beside a non-zero history root
    /// marks abandoned rows, so a commit must update these with its own header.
    pub commit_retain_policy_tag: u8,
    pub commit_retain_policy_value: u64,
}

/// Top-level handle to an open database.
///
/// `V` must implement `Clone`; the `Db` keeps one `Arc<V>` for header
/// operations while the `Pager` owns a separate cloned instance for data I/O.
/// `MemVfs` satisfies this via its own `#[derive(Clone)]` (shared `Arc`
/// internals). Native VFS backends introduced in later slices will satisfy it
/// the same way.
pub struct Db<V: Vfs + Clone> {
    pub(crate) pager: Arc<Pager<V>>,
    pub(crate) realm_id: RealmId,
    pub(crate) page_size: usize,
    /// Header Key (HK) used to sign A/B header commits. Held in an `RwLock`
    /// so it can be updated atomically during an online rekey without
    /// rebuilding the `Db` handle, and behind an `Arc` because the Pager holds
    /// the same handle to sign the anchor refreshes it writes on its own.
    pub(crate) hk: Arc<parking_lot::RwLock<crate::crypto::keys::DerivedKey>>,
    pub(crate) main_db_path: String,
    pub(crate) vfs: Arc<V>,
    pub(crate) writer: Arc<AsyncMutex<WriterState>>,
    /// Serializes the complete incremental-apply protocol, including manifest
    /// validation, journal recovery, image staging, and segment staging.
    /// Its sole consumer, `snapshot::apply_incremental`, is native-only
    /// (`#![cfg(not(target_arch = "wasm32"))]`), so the field itself is gated
    /// the same way.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) apply_gate: AsyncMutex<()>,
    /// Serializes reader admission against destructive visibility changes.
    ///
    /// Lock ordering is fixed: writer and apply locks are acquired before this
    /// write lock; reader admission acquires only this read lock. Tokio guards
    /// may cross awaits, while no guard from `parking_lot` may do so.
    ///
    /// A metadata walk holds the read side instead of registering a reader. See
    /// [`Self::hold_published_snapshot`].
    pub(crate) visibility_gate: AsyncRwLock<()>,
    pub(crate) tracked_readers: parking_lot::Mutex<Vec<TrackedReader>>,
    /// Signalled each time the last tracked reader unregisters.
    pub(crate) readers_drained: tokio::sync::Notify,
    pub(crate) reader_seq: AtomicU64,
    pub(crate) stall_policy: parking_lot::Mutex<ReaderStallPolicy>,
    pub(crate) cipher_id: CipherId,
    /// Authenticated structural fields copied from the selected A/B header so
    /// non-ordinary writers (including rekey) can preserve them verbatim.
    pub(crate) format_version: u16,
    pub(crate) header_flags: u32,
    /// Whether the store's restore mode can still need its first-apply stamp.
    /// An apply prepares without the writer lock, so a store already stamped
    /// answers from here and takes no lock.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) first_apply_unstamped: std::sync::atomic::AtomicBool,
    pub(crate) mk_epoch: AtomicU64,
    pub(crate) file_id: [u8; 16],
    pub(crate) kek_salt: [u8; 16],
    pub(crate) pending_tombstones: parking_lot::Mutex<Vec<PendingTombstone>>,
    pub(crate) pending_key_retirements: parking_lot::Mutex<Vec<PendingKeyRetirement>>,
    pub(crate) options: OpenOptions,
    /// Running total of bytes currently charged to `mmap_view_scratch_bytes`.
    /// Shared with live `MmapView` handles via `Arc` so they can decrement on drop.
    pub(crate) mmap_bytes_in_use: std::sync::Arc<AtomicU64>,
    /// Cumulative spill bytes written to the current active write transaction's
    /// tmp file. Reset to 0 when the write transaction commits or aborts.
    pub(crate) spill_bytes_in_use: AtomicU64,
    /// Monotonically increasing counter assigned to each `WriteTxn` at begin.
    /// Each txn gets `txn_seq.fetch_add(1, Relaxed)` (first txn gets 1 since
    /// we start at 0 and add-then-use the pre-increment value + 1).
    pub(crate) txn_seq: AtomicU64,
    /// Random per-open identity mixed into every spill key derivation. The
    /// counter above restarts at 1 on each open and also supplies the spill
    /// nonce, so this is what stops two opens of one store from encrypting
    /// different scratch under the same key at the same nonce.
    pub(crate) spill_epoch: [u8; 16],
    /// Scratch paths belonging to write transactions that were dropped without
    /// `commit` or `abort`. `Drop` cannot await the VFS removal, so it records
    /// the exact path here and the next `begin_write` — which holds the writer
    /// lock and can await — removes it. Anything still listed when the handle
    /// closes is swept by the next open.
    pub(crate) orphaned_spill_paths: parking_lot::Mutex<Vec<String>>,
    /// The mode this handle was opened with (Standalone, Follower, `ReadOnly`, Observer).
    pub(crate) mode: DbMode,
    /// Set of reader `entry_id`s that have been aborted by `AbortOldest` stall
    /// policy. Checked at the start of every `ReadTxn` operation; the entry is
    /// removed once the reader observes the abort.
    pub(crate) aborted_readers: parking_lot::Mutex<std::collections::HashSet<u64>>,
    /// Whether [`Self::aborted_readers`] currently holds anything.
    ///
    /// Aborting a reader is rare; checking whether one was aborted happens at
    /// the head of every read operation. Without this the common answer — "no"
    /// — costs a mutex acquisition and a hash lookup. A reader that races an
    /// abort landing just after its load observes it on its next operation,
    /// which is already the guarantee: the abort is delivered to the reader's
    /// *next* call, not to one in flight.
    pub(crate) any_reader_aborted: std::sync::atomic::AtomicBool,
    /// Sentinel-lock handles acquired at open. Released (dropped) when the `Db` drops.
    pub(crate) sentinel_locks: Vec<<V as Vfs>::LockHandle>,
    /// Set only by open paths that actually run the sentinel-lock acquisition
    /// sequence for a writer mode (`open_with_mode`'s Standalone/Follower
    /// dispatch, the locking `open_internal_with_options_and_cipher` wrapper,
    /// and `promote_to_follower`). Constructors that bypass locking on
    /// purpose — `open_existing`'s direct entry points, meant to be reached
    /// through `Db::open` — leave this `false`, so the debug-only write guard
    /// only fires where a lock was actually supposed to be held.
    pub(crate) lock_required: bool,
    /// Snapshot of the reader-visible roots, published atomically at each
    /// writer commit. Read-only paths use this as their sole current-state
    /// publication channel, so readers see either the prior complete commit or
    /// the next complete commit.
    pub(crate) snapshot: Arc<parking_lot::RwLock<ReaderSnapshot>>,
    /// Why this handle stopped describing the durable store, if it did.
    /// Existing readers retain their pinned snapshots; all new state-dependent
    /// operations fail until the database is reopened.
    pub(crate) poisoned_commit: parking_lot::Mutex<Option<HandlePoison>>,
    /// Cross-commit cache of page IDs known to be safely reusable. Populated
    /// after each commit with the pages it freed that no live reader and no
    /// retained commit-history root can still observe; the next writer txn's
    /// `allocate_page` pops from here before bumping `next_page_id`, keeping the
    /// file size bounded under sustained writes. Shared with each session's
    /// `BTree` via the same `Arc` so all three trees in a txn (main, catalog,
    /// history) draw from the same pool. Cleared by `compact_now`'s full repack,
    /// which relocates pages and invalidates every cached id.
    pub(crate) free_page_cache: Arc<parking_lot::Mutex<Vec<u64>>>,
    /// Per-txn sink (emptied at `begin_write`) recording page ids the allocator
    /// drew from `free_page_cache`. The commit path removes them from the
    /// durable free-list — they now hold live committed data.
    ///
    /// The trees see it through a handle that cannot empty it: a page banked
    /// for in-session reuse on the strength of a record here must not have that
    /// record withdrawn under it, so emptying belongs to the transaction
    /// boundaries alone.
    pub(crate) free_page_consumed: Arc<crate::btree::ConsumedPages>,
    /// This handle's part in the store's reader table: a writer scans it, an
    /// observer holds a slot in it.
    pub(crate) reader_table: ReaderTableRole<V>,
    #[cfg(test)]
    pub(crate) visibility_test_hook: parking_lot::Mutex<Option<Arc<VisibilityTestHook>>>,
    /// Saved catalog cursor for resumable budgeted segment compaction in
    /// `compact_step`. `None` starts a fresh pass from the first segment.
    pub(crate) compaction_segment_cursor: parking_lot::Mutex<Option<Vec<u8>>>,
    #[cfg(test)]
    pub(crate) rekey_test_fault: parking_lot::Mutex<Option<RekeyTestFault>>,
    #[cfg(test)]
    pub(crate) retirement_defer_hook: parking_lot::Mutex<Option<RetirementDeferHook<V>>>,
}

/// Why a handle refuses every new state-dependent operation.
#[derive(Debug, Clone)]
pub(crate) enum HandlePoison {
    /// `commit` could not be reconciled into the published snapshot.
    Unpublished(CommitId),
    /// A header write for `commit` failed partway, so the durable header is unknown.
    HeaderOutcomeUnknown {
        commit: CommitId,
        source: Arc<PagedbError>,
    },
}

/// Reader-visible state, refreshed by the writer at commit time.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_field_names)]
pub(crate) struct ReaderSnapshot {
    pub commit_id: u64,
    pub root_page_id: u64,
    pub next_page_id: u64,
    pub catalog_root_page_id: u64,
    pub free_list_root_page_id: u64,
    /// Entries in the free-list chain this snapshot names. `None` means open
    /// failed to read the chain head and no commit has counted it since.
    pub free_list_entries: Option<u64>,
    /// Commit-history root accompanying this published snapshot. Historical
    /// reader admission resolves from this immutable root without taking the
    /// writer lock.
    pub commit_history_root_page_id: u64,
    /// The header pair behind this snapshot proves the rows went unmaintained.
    /// Historical reader admission serves none of them.
    pub history_rows_abandoned: bool,
}

use super::{CorruptionDetail, QuotaKind};
use crate::{CommitId, DbMode, RealmId};

/// Authoritative error type for every fallible operation in this crate.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum PagedbError {
    /// A page or footer's AEAD tag did not verify against its authenticated
    /// bytes, and the failure could not be attributed to a more specific
    /// corruption reason. Raised inside the raw cipher open call, and by the
    /// warm-cache guards that reject a page whose cached realm or kind
    /// disagrees with the request before any decryption happens.
    ///
    /// A tag failure discovered while actually reading a page from storage
    /// carries its page identity instead, as
    /// [`CorruptionDetail::PageUnverifiable`]; see the [`CorruptionDetail`]
    /// variants first when triaging.
    #[error("checksum / AEAD tag verification failed")]
    ChecksumFailure,

    /// The in-memory epoch keyring has no master key installed for the
    /// requested `(mk_epoch, cipher_id)` pair. Happens when a handle is
    /// asked to decrypt or derive under an epoch it was never given key
    /// material for — typically a rekey counterpart key that was not
    /// supplied on resume. The caller must install the missing epoch's key
    /// (e.g. via the rekey resume path, which takes both KEKs) before
    /// retrying.
    #[error("required persisted key is unavailable: mk_epoch={mk_epoch} cipher_id={cipher_id}")]
    MissingPersistedKey { mk_epoch: u64, cipher_id: u8 },

    // The directive is part of the message, not documentation elsewhere. An
    // application meeting this has to decide, usually under pressure, whether
    // to come back up by discarding the store — and a store discarded is the
    // only evidence of why it failed. `quarantine_store` renames instead of
    // deleting, so recovering is still possible without destroying the answer.
    #[error(
        "corruption: {0:?} — preserve this store: it is the only evidence of the fault. \
         Move it aside with `pagedb::quarantine_store` rather than deleting it, and \
         `Db::page_provenance` on a page that failed to authenticate reports whether the \
         store handed one page to two owners"
    )]
    Corruption(CorruptionDetail),

    /// A realm exceeded one of the caps recorded in its
    /// [`RealmQuotas`](crate::RealmQuotas) row — page count, dirty-page
    /// count, scratch-page count, or segment bytes, per `kind`. The
    /// transaction that would have crossed the limit is refused; the caller
    /// must free space in that realm (delete data, commit and let
    /// reclamation run) or raise the configured quota before retrying.
    #[error("quota exceeded: realm={realm:?} kind={kind:?} used={used} limit={limit}")]
    Quota {
        realm: RealmId,
        kind: QuotaKind,
        used: u64,
        limit: u64,
    },

    /// The underlying storage device or filesystem is full. Every
    /// `std::io::Error` that converts into a `PagedbError` is classified on
    /// the way in, so device-level exhaustion from any VFS backend — in-tree
    /// or third-party — arrives here rather than hiding inside a generic
    /// [`Self::Io`].
    ///
    /// Structurally distinct from [`Self::Quota`]: a quota refusal is a cap
    /// this store enforces and the caller can raise or free against, while
    /// this is the host running out of bytes. Freeing pagedb data may not
    /// help; the caller needs disk space or a different volume.
    #[error("no space (VFS-level exhaustion)")]
    NoSpace,

    /// A nonce generator's 48-bit per-file counter reached its maximum and
    /// cannot issue another nonce without risking reuse under the same key.
    /// The file (main.db or a segment) must be rekeyed to a fresh epoch
    /// before any further page can be encrypted into it.
    #[error("nonce counter exhausted (per-file 2^48 limit reached); rekey required")]
    NonceCounterExhausted,

    /// An internal size or offset computation — page offset, extent
    /// capacity, length conversion between integer widths — would have
    /// overflowed. `operation` names what was being computed. Not
    /// recoverable by retrying with the same input; the caller must reduce
    /// whatever value (payload size, page count) drove the computation out
    /// of range.
    #[error("arithmetic overflow while computing {operation}")]
    ArithmeticOverflow { operation: &'static str },

    /// A write was refused because the file or pager it targeted has no
    /// write access. Raised by VFS backends when a file was opened read-only
    /// and by the pager for a handle without write access. Handle-mode policy
    /// does not raise this — a `Db` operation the handle's mode forbids
    /// reports [`Self::WrongMode`], which also names the mode that would work.
    #[error("read-only handle")]
    ReadOnly,

    /// A frozen-reader (`ReadOnly`) handle tried to acquire the writer
    /// sentinel while a `Standalone` or `Follower` writer already holds it.
    /// Only one writer may be open on a store at a time; retry once the
    /// existing writer closes, or open in a mode that does not need the
    /// writer lock.
    #[error("writer already present")]
    WriterPresent,

    /// An operation was refused because readers still hold the state it would
    /// destroy. Two shapes, one meaning: a `Standalone`/`Follower` writer (or
    /// a `ReadOnly` promotion to `Follower`) tried to acquire the writer
    /// sentinel while a frozen (`ReadOnly`) reader holds the frozen-readers
    /// lock, or an in-process `ReadTxn` is pinned on a handle asked to replace
    /// the bytes that reader is reading (`apply_incremental`). Retry once the
    /// readers close.
    #[error("readers present")]
    ReadersPresent,

    /// A writer-mode handle (`Standalone` or `Follower`) tried to acquire
    /// the writer sentinel while another writer already holds it. Distinct
    /// from [`Self::WriterPresent`], which is the frozen-reader side of the
    /// same contention. Only one writer handle may be open on a store at a
    /// time; close the existing writer first.
    #[error("already open")]
    AlreadyOpen,

    /// A shared or exclusive VFS-level lock could not be acquired because
    /// another handle already holds a conflicting lock on the same path.
    /// Transient — retry after the contending handle releases the lock, or
    /// treat as a longer-lived open-mode conflict if it persists.
    #[error("path lock contention")]
    AlreadyLocked,

    /// `Db::open` found a directory left by an interrupted `restore_from`
    /// that was never promoted to a live store. Restored directories must be
    /// explicitly promoted before they can be opened normally; open with the
    /// restore-completion path (or discard the directory and restore again)
    /// instead of the standard open.
    ///
    /// A byte copy of a store that took an `apply_incremental` reports this too.
    /// It shares the source's key and nonce space, as a restored directory does.
    #[error("restored directory not promoted")]
    RestoredNotPromoted,

    /// The store is a pagedb store, but no supplied KEK authenticated either
    /// A/B header slot.
    ///
    /// **The store was not modified, and this is not evidence that it is
    /// damaged.** Overwhelmingly the cause is the wrong key: a rotated KEK, a
    /// key from a different store, or a key the caller assembled incorrectly.
    /// A MAC cannot tell "wrong key" from "tampered bytes" apart by design, so
    /// this variant reports what *is* known — both slots carried an intact
    /// pagedb magic and a well-formed frame, and the MAC did not verify under
    /// the key given.
    ///
    /// The distinction matters because the alternative reading is destructive:
    /// told their database is corrupt, an operator may delete or re-create it,
    /// which loses data that a correct key would have opened. Retry with the
    /// right KEK (and, for an interrupted KEK-changing rekey, with
    /// `Db::open_existing_with_counterpart_kek`) before treating the store as
    /// damaged. Bytes that are not a pagedb header at all report
    /// [`CorruptionDetail::HeaderUnverifiable`] instead.
    #[error(
        "no supplied key authenticated the main.db header; this is almost always the wrong KEK \
         rather than damage — the store was not modified and must not be discarded"
    )]
    KeyMismatch,

    /// The store's on-disk format version is not the one this build reads.
    ///
    /// pagedb reads exactly one format version. Supporting several would mean
    /// keeping every retired layout — and every retired key schedule — live in
    /// the library, which is both more code on the path that touches key
    /// material and more ways to misread a store. Refusing by version instead
    /// keeps that conversion in a separate, verifiable migration step.
    ///
    /// The version is cleartext in the header, so this is decided before any
    /// key is derived. **The store was not modified.** A store from an older
    /// release needs migrating, not discarding; a store from a *newer* release
    /// needs a newer build.
    #[error(
        "store uses an unsupported on-disk layout (format version {stored}; this build reads \
         version {supported}) — the store was not modified, see the release notes for the \
         migration path"
    )]
    FormatVersionUnsupported { stored: u16, supported: u16 },

    /// The authenticated main header advertises a capability this build does
    /// not implement.
    ///
    /// Distinct from corruption: the store is intact and was written by a
    /// newer build. Opening it while ignoring the bit would silently select an
    /// older behavior the writer explicitly moved away from. The store is not
    /// modified.
    #[error(
        "store header advertises capabilities this build does not implement \
         (unknown flag bits {unknown_flags:#010x}); the store was not modified"
    )]
    HeaderCapabilityUnsupported { unknown_flags: u32 },

    /// The caller opened the store with a different page size than it was
    /// created with.
    ///
    /// `page_size_log2` is cleartext in the header, so this is detected before
    /// any key is derived and before a single page is read. Reopen with
    /// `stored`.
    #[error("store was created with page size {stored}, opened with {supplied}")]
    PageSizeMismatch { stored: usize, supplied: usize },

    /// The caller opened the store with a different [`RealmId`] than it was
    /// created with.
    ///
    /// A realm is bound into the AAD of every page, so a mismatched realm
    /// yields pages that will not authenticate. The realm is recorded in the
    /// header and checked at open, which turns what would otherwise be a tag
    /// failure on the first read — indistinguishable from corruption — into a
    /// named mismatch before anything is read or written. Reopen with
    /// `stored`.
    #[error("store belongs to realm {stored:?}, opened with {supplied:?}")]
    RealmMismatch { stored: RealmId, supplied: RealmId },

    /// `operation` is not authorized for a handle in `actual` mode; it
    /// requires a handle in `required` mode. The single answer to "this
    /// handle cannot do that right now", raised by every mode gate
    /// (`begin_write`, `create_segment`, compaction, `rekey_db`,
    /// `promote_to_follower`, `apply_incremental`), so an embedder needs one
    /// match arm and gets told which mode would have worked.
    ///
    /// Distinct from [`Self::ReadOnly`], which is a write refused by the
    /// storage medium or file handle rather than by handle policy, and from
    /// [`Self::Unsupported`], which no change of mode can resolve. Reopen (or
    /// promote) the handle in `required` mode.
    #[error("{operation} requires a {required:?} handle; this handle is {actual:?}")]
    WrongMode {
        operation: &'static str,
        required: DbMode,
        actual: DbMode,
    },

    /// An incremental snapshot's manifest disagrees with this handle's
    /// current identity or reader-visible state in a way that makes the
    /// snapshot inapplicable — `field` names which check failed (e.g. a
    /// mismatched root or base commit). Distinct from
    /// [`CorruptionDetail::SnapshotArtifactInvalid`]: the manifest itself is
    /// well-formed, it just does not describe a target this handle can
    /// reach. Apply a snapshot whose base matches this handle's state.
    #[error("incremental snapshot is incompatible: {field}")]
    SnapshotIncompatible { field: &'static str },

    /// A delta record names a page the base commit's readers can still reach.
    ///
    /// A delta is defined as target-reachable minus base-reader-visible, so no
    /// well-formed export produces such a record: the pages both sides of the
    /// protocol can name are exactly the ones it must not carry. Raised before
    /// anything is staged.
    ///
    /// Recycling ids the *follower's own* free-list chain or commit-history tree
    /// occupies is not this condition and never raises it. The producer cannot
    /// see those pages, so it cannot avoid them; the apply relocates both
    /// structures out of the incoming page space instead of refusing an
    /// otherwise-healthy delta.
    ///
    /// A record that matches the base page byte for byte is not this condition.
    /// A catalog root moved under one commit id produces such a record.
    ///
    /// Not a corruption of this store: both states are internally sound, they
    /// simply cannot be related by this delta — which is why this is distinct
    /// from [`CorruptionDetail::SnapshotArtifactInvalid`]. The remedy is a full
    /// snapshot or a nearer base commit.
    #[error("incremental snapshot would overwrite base-live page {page_id}")]
    SnapshotBasePageReused { page_id: u64 },

    /// The durable A/B header names a commit whose apply-journal actions
    /// (a pending incremental-apply reconciliation) could not be replayed or
    /// reconciled on this open. The handle is poisoned at `commit`; the
    /// remedy is a fresh `Db::open`, which retries journal replay from
    /// scratch rather than continuing on a handle that may hold
    /// partially-applied in-memory state.
    #[error("commit {commit:?} is durable but unpublished; reopen required")]
    DurablyCommittedButUnpublished { commit: CommitId },

    /// A header write for `commit` failed partway, so this handle cannot tell
    /// which A/B header is durable. A failed sync can leave the new header on
    /// disk, and a failed write can leave none of it. The handle is poisoned, and
    /// every later state-dependent call on it returns this error. `source` is the
    /// failure, such as [`Self::NoSpace`] or [`Self::Io`].
    ///
    /// An encode or open failure writes no byte, so it returns its own error and
    /// does not poison. `source` is an `Arc` because the poison repeats it on later
    /// calls, and this error type is not `Clone`.
    ///
    /// Distinct from [`Self::DurablyCommittedButUnpublished`], which says the
    /// commit is durable. Reopen the store: the reopen reads the durable header,
    /// and [`Db::latest_commit`](crate::Db::latest_commit) then reports the
    /// outcome. A set of realm quotas names the latest commit and writes no new one.
    #[error(
        "the header write for commit {commit:?} failed and its outcome is unknown; \
         reopen required: {source}"
    )]
    CommitOutcomeUnknown {
        commit: CommitId,
        #[source]
        source: std::sync::Arc<PagedbError>,
    },

    /// A mutating [`WriteTxn`](crate::WriteTxn) call did not finish: its future was
    /// dropped, or it returned an error other than input validation. The
    /// transaction's trees can be partly updated. Every later read, mutation, and
    /// `commit` on that transaction returns this error, and nothing it wrote is
    /// published. The store and the handle are unaffected. Drop or `abort` the
    /// transaction, then start a new one.
    #[error("a mutation on this write transaction did not finish; abort it")]
    WriteTxnInterrupted,

    /// A rekey reached the rename of its rebuilt `main.db`, or passed it, and
    /// then failed before it finished. The handle is poisoned at `commit` and
    /// `source` carries the underlying failure. Reopen the store. The open reads
    /// which file the rename left and finishes the rekey from there.
    #[error("rekey activated a target epoch at commit {commit:?}; reopen required: {source}")]
    RekeyTargetEpochActivated {
        commit: CommitId,
        #[source]
        source: Box<PagedbError>,
    },

    /// The device filled while a rekey built its replacement `main.db`.
    /// `main.db` is intact and its scratch copy is gone. The rebuild needs free
    /// space up to the size of `main.db`. Free that space, then reopen the store
    /// or call `rekey_db` again.
    #[error(
        "rekey from epoch {source_epoch} to epoch {target_epoch} needs free space for a full copy of main.db. main.db is intact. To continue, free disk space, then reopen the store or call rekey_db again"
    )]
    RekeyNoSpace {
        source_epoch: u64,
        target_epoch: u64,
    },

    /// `link_segment` or `replace_segment` named a segment sealed under another
    /// master-key epoch. A rekey moved the store on while this segment was still
    /// being written, so no later open holds its key. The catalog stays as it was.
    /// Write the segment again on this handle, then link the new one.
    #[error(
        "segment sealed under epoch {segment_epoch} cannot link into a store at epoch {store_epoch}. Write it again, then link the new one"
    )]
    SegmentEpochStale {
        segment_epoch: u64,
        store_epoch: u64,
    },

    /// An export found a rekey intent that a dropped or failed `rekey_db` left
    /// durable. A restored copy has no writer that can settle that intent, and
    /// `rekey_into_writer` refuses it, so the export refuses it first. Call
    /// `rekey_db` again or reopen the store to settle it, then retry the export.
    #[error(
        "export refused: the rekey from epoch {source_epoch} to epoch {target_epoch} is pending. Call rekey_db again or reopen the store, then retry"
    )]
    RekeyPending {
        source_epoch: u64,
        target_epoch: u64,
    },

    /// `begin_read_at(commit)` named a commit that has been pruned from the
    /// commit-history index (by [`RetainPolicy`](crate::RetainPolicy)) and
    /// is no longer reachable. `oldest_available` names the oldest commit a
    /// point-in-time read can still target; request a commit at or after it,
    /// or widen the retention policy before the commit is needed again.
    #[error("commit {commit:?} gone; oldest_available={oldest_available:?}")]
    CommitGone {
        commit: CommitId,
        oldest_available: CommitId,
    },

    /// A read pinned at commit `pinned` reached a page that commit `birth`
    /// wrote, and `birth` is later than `pinned`. The page id held other bytes
    /// in the pinned snapshot, and a writer has since reused it. The read
    /// returns this error instead of the newer bytes.
    ///
    /// A pin in the store's reader table keeps a writer from reusing such a
    /// page. This error therefore means the pin was missing or lost: a
    /// historical read past retention, or a reader whose process lost its
    /// slot. Reopen the handle, or read a commit the store still retains.
    #[error(
        "page {page_id} was written by commit {birth:?}, after the pinned commit {pinned:?}; reopen the handle or read a retained commit"
    )]
    PageNewerThanSnapshot {
        page_id: u64,
        birth: CommitId,
        pinned: CommitId,
    },

    /// Every slot of the store's reader table is held, so an observer open
    /// cannot record its pin. The table holds `slots` slots. Close an
    /// observer handle on this store, then retry the open.
    #[error(
        "reader table full: all {slots} slots hold a live reader; close an observer handle, then retry"
    )]
    ReaderTableFull { slots: u32 },

    /// No row or resource matched the given key. Reused across several
    /// lookups: a catalog/segment row absent from its tree, a `main.db`
    /// missing under a mode that requires it to already exist, or a segment
    /// extent index with no entry at the requested `start_page_id`.
    /// Check the operation that raised it for which of these applies; the
    /// caller's next step is usually to treat the key as absent rather than
    /// retry.
    #[error("not found")]
    NotFound,

    /// `link_segment` was called with a `name` that already has a catalog
    /// row in this realm. Names are unique per realm; `unlink_segment` or
    /// `replace_segment` the existing entry first, or choose a different
    /// name.
    #[error("already linked")]
    AlreadyLinked,

    /// `unlink_segment` or `replace_segment` named a segment that has no
    /// catalog row in this realm — either it was never linked or a
    /// concurrent operation already removed it. Nothing to do; the caller
    /// should not retry the same unlink.
    #[error("not linked")]
    NotLinked,

    /// A segment or counter name exceeds `MAX_SEGMENT_NAME_LEN` bytes.
    /// Shorten the name before retrying; the catalog key encoding has no
    /// escape for longer names.
    #[error("name too long")]
    NameTooLong,

    /// A page read or cache access was asked for a page kind that does not
    /// belong to the file it targets (a segment kind requested through the
    /// main-db read path, or vice versa), or a decrypted page's kind byte
    /// did not match any kind the caller was willing to accept. Indicates a
    /// caller bug rather than on-disk corruption — the authenticated
    /// envelope kind mismatches are instead reported as
    /// [`CorruptionDetail::NodeKindMismatch`].
    #[error("illegal page kind for segment")]
    IllegalPageKind,

    /// A value, key, or extent count would not fit its on-disk encoding —
    /// a leaf record exceeding the page's capacity even as an overflow
    /// reference, a separator too long for an internal node, or an extent
    /// page count that overflows `u32`. Shrink the value/key or split the
    /// write into multiple extents before retrying.
    #[error("payload too large")]
    PayloadTooLarge,

    /// `SegmentWriter::append_extent` was called with an empty page list.
    /// An extent must span at least one page; pass a non-empty slice.
    #[error("extent must contain at least one page")]
    EmptyExtent,

    /// A segment footer manifest exceeds the format's maximum manifest
    /// length for the segment's page size. Shrink the manifest payload
    /// before calling `set_manifest` / sealing the segment.
    #[error("manifest too large")]
    ManifestTooLarge,

    /// `mmap_view` was asked to map `segment_bytes` of decrypted scratch but
    /// only `available_bytes` remain under
    /// [`OpenOptions::mmap_view_scratch_bytes`](crate::OpenOptions). Drop an
    /// existing `MmapView` to free budget, request a smaller extent, or
    /// raise the configured budget.
    #[error(
        "mmap-view quota exceeded: segment_bytes={segment_bytes} available_bytes={available_bytes}"
    )]
    MmapViewQuotaExceeded {
        segment_bytes: u64,
        available_bytes: u64,
    },

    /// Under [`ReaderStallPolicy::AbortOldest`](crate::ReaderStallPolicy),
    /// this is the oldest conflicting reader whose pin is blocking
    /// reclamation the writer needs — its next operation is aborted so the
    /// writer can proceed. Also returned by a `MainDbNonceGen` when a nonce
    /// is requested past the current anchor budget and the caller must
    /// persist `pending_anchor()` and call `commit_anchor` before issuing
    /// more. In the reader case, drop the reader and retry with a fresh
    /// snapshot; in the nonce case, commit the pending anchor first.
    #[error("aborted (reader stall policy)")]
    Aborted,

    /// `WriteTxn::put_append` was called with a key that is not strictly
    /// greater than the previously-appended key. The append-mode API
    /// requires monotonically increasing keys; mixing it with regular
    /// `put`/`delete` invalidates the cached rightmost path and the next
    /// `put_append` call must again start strictly above the maximum key
    /// observed so far in this txn.
    #[error("put_append called with non-monotonic key")]
    AppendNotMonotonic,

    /// `BTree::bulk_load` was handed input whose keys are not strictly
    /// increasing — descending, or repeating the same key.
    ///
    /// The sibling of [`Self::AppendNotMonotonic`]: same invariant, different
    /// entry point. Bulk load builds the tree bottom-up from the input order
    /// itself, so unsorted input does not merely misplace a record — it would
    /// produce a tree whose separators do not describe its leaves.
    #[error("bulk_load keys must be strictly increasing")]
    BulkLoadNotMonotonic,

    /// The deferred-free backlog exceeds the configured threshold and
    /// active reader pins prevent draining it.
    #[non_exhaustive]
    #[error(
        "deferred-free backlog of {pages_pending} pages blocked by oldest pinning commit {oldest_pinning_commit}"
    )]
    DeferredFreeBacklog {
        pages_pending: u64,
        oldest_pinning_commit: u64,
    },

    /// An apply-journal reconciliation deferred a segment tombstone because
    /// a reader still pins the range being truncated; the durable target is
    /// published for new readers, but this transaction returns the error to
    /// signal the tombstone did not complete synchronously. Retry
    /// `retry_pending_apply_journal` (implicitly driven by later opens/GC)
    /// once the pinning reader closes.
    #[error("readers pinning truncated range")]
    ReadersPinningTruncatedRange,

    /// An incremental apply was refused before it changed the store. Either its
    /// delta rewrites a page a registered reader can still reach, or that
    /// reader's pages cannot be walked to prove otherwise. This differs from
    /// [`Self::ReadersPinningTruncatedRange`], which reports a target already
    /// durable and published. Here the handle stays at its base commit. Finish
    /// the reader pinned at `reader_commit`, then retry the same delta.
    #[error(
        "apply refused: the reader pinned at {reader_commit:?} reaches a page this delta rewrites; finish that reader and retry the apply"
    )]
    ApplyBlockedByPinnedReader { reader_commit: CommitId },

    /// Resuming a rekey whose source and target epochs use different KEKs
    /// (`same_kek == false`) requires both the primary and counterpart KEK,
    /// but only the primary was supplied. Retry the resume with the
    /// counterpart KEK for `source_epoch`/`target_epoch` also provided.
    #[error(
        "rekey resume requires counterpart key for source epoch {source_epoch} and target epoch {target_epoch}"
    )]
    RekeyResumeKeyRequired {
        source_epoch: u64,
        target_epoch: u64,
    },

    /// The KEK(s) supplied to resume a rekey do not reproduce the durable
    /// intent's HK proof for `source_epoch` and/or `target_epoch` — either
    /// the wrong KEK was supplied, or (for a same-KEK rekey) the single
    /// supplied KEK cannot derive both epochs' header keys. Supply the KEK
    /// that was active when the rekey was started.
    #[error(
        "rekey counterpart key does not prove source epoch {source_epoch} for target epoch {target_epoch}"
    )]
    RekeyCounterpartKeyInvalid {
        source_epoch: u64,
        target_epoch: u64,
    },

    /// The durable rekey-intent or rekey-progress catalog row cannot be
    /// admitted — `field` names the check that failed (a missing intent row,
    /// an unexpected `target_mk_epoch`, source/target cipher mismatch, or a
    /// stage that still has segments pending when none were expected). This
    /// is a recorded-state precondition failure, not necessarily on-disk
    /// corruption of the row's bytes (that is
    /// [`CorruptionDetail::CatalogRowInvalid`]); it means the rekey cannot
    /// safely proceed from where it claims to be. Inspect the rekey state
    /// and resume from a consistent stage, or restart the rekey.
    #[error("recorded rekey state is invalid: {field}")]
    RekeyStateInvalid { field: &'static str },

    /// A rekey's replacement segment file (named by durable progress) could
    /// not be opened, is absent from both the live and staging locations, or
    /// fails its size/geometry sanity checks after opening. Because the
    /// replacement id is durable progress, this fails closed rather than
    /// regenerating the file — the caller must restore the missing
    /// replacement file (e.g. from backup) or restart the rekey for this
    /// segment.
    #[error("recorded rekey replacement segment {replacement_segment_id:?} is missing or invalid")]
    RekeyReplacementMissing { replacement_segment_id: [u8; 16] },

    /// A VFS backend reported positional-I/O progress that cannot be true —
    /// more bytes transferred than the caller's remaining buffer.
    ///
    /// Not corruption: nothing on disk is known to be wrong. The backend broke
    /// the [`VfsFile`](crate::vfs::VfsFile) contract, so the reported count
    /// cannot be reasoned about at all and the transfer stops instead of
    /// advancing by a length it cannot trust.
    #[error("vfs backend violated the {operation} contract: {detail}")]
    VfsContractViolated {
        operation: &'static str,
        detail: &'static str,
    },

    /// The in-memory page cache broke one of its own invariants. `operation` names
    /// what was running, `detail` what it found, `slot` the slab slot when one is
    /// known. The cache is memory only, so no fault is known in the store files and
    /// quarantine does not apply. Every later operation on this cache reports
    /// this error. Close the handle and reopen, which rebuilds the cache.
    #[error(
        "page cache state invalid during {operation}: {detail} (slot {slot:?}); no fault is \
         known in the store files, do not quarantine; close this handle and reopen to rebuild \
         the cache"
    )]
    PageCacheStateInvalid {
        operation: &'static str,
        detail: &'static str,
        slot: Option<usize>,
    },

    /// The requested operation is not implemented by the current backend or
    /// target — e.g. `mmap_view` on WASM (no native mmap) or an unknown
    /// on-wire cipher id. Nothing the caller does at runtime resolves it
    /// short of switching backend or target; an operation that a *different
    /// handle mode* would allow reports [`Self::WrongMode`] instead.
    #[error("unsupported by backend")]
    Unsupported,

    /// The platform's cryptographically secure RNG failed to produce
    /// randomness (nonces, salts, key material). Propagated verbatim from
    /// `getrandom`. Not caller-recoverable beyond retrying — it indicates
    /// the OS entropy source itself is unavailable or refused the request.
    #[error("cryptographically secure randomness unavailable: {0}")]
    Randomness(#[from] getrandom::Error),

    /// An underlying `std::io::Error` from the VFS layer (open, read, write,
    /// sync, rename, lock) that does not map to any of the more specific
    /// variants above. Inspect the wrapped error's `kind()` for the
    /// platform-reported cause.
    #[error("io: {0}")]
    Io(#[source] std::io::Error),
}

# Changelog

All notable changes to this project are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Performance

- **Faster small commits** — a flush of up to 48 KiB of dirty pages seals them on the calling thread instead of waking the thread pool.

## [0.2.0] - 2026-12-02

### Added

- **Owned read transactions** — `Db::begin_read_owned` returns an `'static` read transaction that can move across async tasks while holding its snapshot pin.
- **Bounded key-only scans** — `ReadTxn::scan_keys` iterates ascending keys within optional bounds and limits without reading overflow values.
- **Secure delete** — opt-in `OpenOptions::with_secure_delete(true)` wipes freed pages, replaced images, and removed segment/spill files once no reader can reach them.
- **Cross-process reader table & page birth** — observer handles register in a shared reader table so writers never reuse pages pinned by active observers; page-birth validation rejects stale reads with `PageNewerThanSnapshot`.
- **Quiescent compaction & observability** — `Db::compact_now_quiescent(timeout)` waits for active readers before compacting; `DbStats` and `CompactStats` now report reader pins and declined compaction passes.
- **Commit publication hooks** — `WriteTxn::commit_with` supports durable and post-publish callbacks.

### Performance

- **Faster durable commits** — added `VfsFile::sync_data` (`fdatasync` / `io_uring` `DATASYNC`) and reused the open `main.db` handle across flushes and commits.
- **Faster cache eviction** — buffer-pool and segment-cache budgets are strictly enforced with O(1) eviction skipping dirty pages.

### Changed

- **On-disk page header (breaking)** — page headers grew from 24 to 32 bytes to record page birth (AAD 50 -> 58 bytes). Stores written by `0.1.x` are not readable by `0.2.0`.
- **Safer rekey & replication** — `rekey_db` now rebuilds `main.db` in a scratch file before atomic rename, failed or interrupted rekeys leave the handle usable under the source key, and follower copies record a durable follower stamp before applying deltas.
- **Stricter handle & error semantics** — write operations on read-only/observer handles return `WrongMode`, damaged segments no longer block opening the store, and `MSRV` is now Rust `1.88`.

### Fixed

- Fixed leaf-sibling mismatches during `scan_keys` and `delete_range` after compaction.
- Fixed observer and historical reads observing recycled or overwritten pages.
- Fixed torn writes during rekey, interrupted OPFS renames, and dropped async write/commit/compact/apply futures.
- Fixed page leaks in `set_realm_quotas` and segment repacks, commit-history retention off-by-one after reopen, and `dirty_pages` reporting in `DbStats`.

## [0.1.0] - 2026-10-15

The first stable release. The entries describe `0.1.0` as a whole. The `0.1.0-beta.N` pre-releases have no entries of their own.

### Added

- **B+ tree surface** — sorted `bytes → bytes` with copy-on-write shadow paging, A/B headers, ACID transactions, range scans, monotonic append, and bulk load. Reads return `Bytes` borrowed from the page cache; scans are bounded (`scan_from`, `scan_prefix_from`) or materialising.
- **Segment File API** — engine-owned, append-mostly, atomically sealed encrypted files for formats that own their own layout (vectors, columnar blocks, FTS postings, R-trees).
- **Encrypted pager** — every persistent page is authenticated; AES-256-GCM and ChaCha20-Poly1305 with per-page `cipher_id` for cipher agility. SIEVE page cache with bounded memory budgets.
- **Key hierarchy** — KEK → MK → per-`(realm, file)` DEK/IK, stateful nonce generation with a durable anchor, `zeroize` on all key material.
- **Realm isolation** — `RealmId` bound into AEAD AAD on every persistent page and recorded in the `main.db` header. Per-realm quotas.
- **Cross-platform VFS** — Linux (`io_uring`), Windows (IOCP), macOS/iOS (Grand Central Dispatch), Android, WASM/OPFS and WASI backends, plus a tokio thread-pool fallback and an in-memory backend, with format-bit identity across targets. On Linux the backend is chosen at run time: a kernel that refuses an `io_uring` ring falls back to the thread pool with a warning instead of failing the open. All native backends share one advisory-lock implementation, so processes on different backends still exclude each other on one store.
- **Snapshots** — `snapshot_to`, `restore_from`, and incremental apply, each authenticated against the state its manifest describes. Destinations must be empty; malformed or incomplete artifacts fail closed.
- **Recovery** — open-flow GC, apply-journal replay, deep-walk `fsck`, and the `pagedb-fsck` binary.
- **Online rekey** — rekey under a new key with mixed-cipher and mixed-epoch page coexistence; no full-file migration. A rotation whose source epoch is still pinned by a reader defers retiring it and completes the retirement once the reader set drains — including when the last reader leaves during the deferral itself, so the superseded master key never stays leasable behind an `Ok(())`. A retirement that cannot be taken yet stays queued for the next attempt without holding up the others.
- **Handle modes** — `Standalone`, `Follower`, `ReadOnly`, and `Observer`, each holding its own sentinel. A snapshot or restored directory shares its source's identity, so it opens only as `ReadOnly` or as a `Follower` (`open_follower`, `promote_to_follower`), and a `Standalone` open reports `RestoredNotPromoted`. `rekey_into_writer` forks it into an independent `Standalone` writer under a fresh identity.
- **Open refusals name the parameter, not the store** — `KeyMismatch`, `PageSizeMismatch`, and `RealmMismatch`, each decided before anything is read or written, and none reported as corruption.
- **Failures report themselves** — an unreadable free-list chain, main file, or segment catalog fails `stats()` instead of reporting zero; compaction never skips a catalog entry whose file it cannot open; segment open distinguishes a missing file from a permission or backend error; and only genuine contention is reported as contention. Persisted named-counter rows are validated at open, and commit-history keys are rejected unless exactly eight bytes.

### Security

- Threat model documented in the README; disclosure policy in `SECURITY.md`.
- Data keys are scoped per file, so no two files share a nonce space.
- `io_uring`: an error mid-submission no longer frees a transfer buffer the kernel may still be writing into.
- `pagedb-fsck` requires an explicit KEK — no all-zero default.
- Diagnostic reports redact embedder-chosen segment names.

### Known limitations

- Pre-1.0: the API may break in a minor bump. The on-disk format is frozen for the `0.1.x` line and any later format change ships a migrator — see `VERSIONING.md`. Stores written by a `0.1.0-beta` pre-release are not readable by `0.1.0`.
- pagedb detects tampering, not reversion: an attacker who can write to the store files can substitute an older genuine ciphertext and it will authenticate. Freshness belongs above pagedb.
- `main.db` cannot be reconstructed from `seg/` — back the directory up as a unit.
- Single-writer per database; multi-writer cross-process is not supported.
- Writes carry per-page AEAD and copy-on-write overhead; for throughput-bound plaintext KV workloads a generic store may be faster.
- Applying an incremental snapshot stages a full copy of `main.db` alongside the original, so a follower needs room for two copies during an apply.

[Unreleased]: https://github.com/NodeDB-Lab/pagedb/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/NodeDB-Lab/pagedb/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/NodeDB-Lab/pagedb/releases/tag/v0.1.0

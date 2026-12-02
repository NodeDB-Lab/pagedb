//! Reader registration, snapshot publication, stall-policy evaluation, and
//! historical (`begin_read_at`) reads.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::btree::BTree;
use crate::errors::PagedbError;
use crate::vfs::Vfs;
use crate::{CommitId, Result};

use super::super::mode::DbMode;
use super::super::policy::ReaderStallPolicy;
use super::super::read::{DbRef, OwnedReadTxn, ReadTxn};
use super::super::write::WriteTxn;
use super::DbModeCapabilities;
use super::catalog::history_policy::history_rows_abandoned;
use super::core::{Db, ReaderSnapshot, TrackedReader, WriterState, decode_commit_meta};

impl<V: Vfs + Clone> Db<V> {
    /// Open a read transaction pinned to the current published root. Reader
    /// tracking is local to this `Db` handle and never mutates durable state.
    pub async fn begin_read(&self) -> Result<ReadTxn<'_, V>> {
        let (read, ()) = self
            .admit_current(DbRef::Borrowed(self), false, |_| ())
            .await?;
        Ok(read)
    }

    /// Like [`Self::begin_read`] but marks the reader as non-abortable. The
    /// `AbortOldest` stall policy skips non-abortable readers; if all blocking
    /// readers are non-abortable, the policy falls through to `Reject`
    /// semantics for the writer.
    ///
    /// Use this for long-running operations (e.g. snapshot export) that must
    /// not be interrupted mid-stream.
    pub async fn begin_read_non_abortable(&self) -> Result<ReadTxn<'_, V>> {
        let (read, ()) = self
            .admit_current(DbRef::Borrowed(self), true, |_| ())
            .await?;
        Ok(read)
    }

    /// Open a read transaction that holds a share of this `Db`.
    ///
    /// The handle borrows nothing, so it can move into a spawned task.
    /// `non_abortable` has the meaning of [`Self::begin_read_non_abortable`].
    pub async fn begin_read_owned(self: &Arc<Self>, non_abortable: bool) -> Result<OwnedReadTxn<V>>
    where
        V: 'static,
    {
        let (read, ()) = self.begin_read_owned_with(non_abortable, |_| ()).await?;
        Ok(read)
    }

    /// Like [`Self::begin_read_owned`], and runs `under_gate` inside reader admission.
    ///
    /// `under_gate` receives the pinned commit. It runs after the reader registers.
    /// Admission stays closed to commit publication until it returns.
    /// State that publication changes is therefore at the pinned commit inside it.
    ///
    /// Every commit waits at publication while `under_gate` runs, so keep it short.
    /// It must not wait on this `Db`'s writer or admission gate, or it deadlocks.
    /// A panic in it drops the reader, which unregisters.
    pub async fn begin_read_owned_with<T>(
        self: &Arc<Self>,
        non_abortable: bool,
        under_gate: impl FnOnce(CommitId) -> T,
    ) -> Result<(OwnedReadTxn<V>, T)>
    where
        V: 'static,
    {
        self.admit_current(DbRef::Owned(Arc::clone(self)), non_abortable, under_gate)
            .await
    }

    /// Admit one reader at the current published snapshot.
    ///
    /// `db` must refer to `self`. The snapshot read, the registration, and
    /// `under_gate` all run under the admission guard. A destructive writer
    /// cannot decide reader-pin eligibility between them. No commit publishes
    /// between them.
    async fn admit_current<'r, T>(
        &self,
        db: DbRef<'r, V>,
        non_abortable: bool,
        under_gate: impl FnOnce(CommitId) -> T,
    ) -> Result<(ReadTxn<'r, V>, T)> {
        self.ensure_usable()?;
        let admission = self.visibility_gate.read().await;
        // A holder of the write side can poison the handle while this call waits.
        self.ensure_usable()?;
        let snap = *self.snapshot.read();
        #[cfg(test)]
        self.pause_after_snapshot_selection().await;
        let commit = CommitId(snap.commit_id);
        let entry_id = self.register_entry(
            commit,
            snap.root_page_id,
            snap.next_page_id,
            snap.catalog_root_page_id,
            non_abortable,
        );
        // Built before `under_gate` runs, so a panic there unregisters the entry.
        let read = ReadTxn::new(
            db,
            commit,
            snap.root_page_id,
            snap.next_page_id,
            snap.catalog_root_page_id,
            entry_id,
        );
        let value = under_gate(commit);
        drop(admission);
        Ok((read, value))
    }

    /// Publish a new reader-visible snapshot. Called by writer commit paths
    /// after `state` has been mutated to reflect a freshly durable commit.
    /// Cheap (a single `parking_lot::RwLock` write, no async).
    pub(crate) fn publish_snapshot(&self, state: &WriterState) {
        // A write outside a birth scope records the latest published commit.
        self.pager.note_published_commit(state.latest_commit_id);
        *self.snapshot.write() = ReaderSnapshot {
            commit_id: state.latest_commit_id,
            root_page_id: state.root_page_id,
            next_page_id: state.next_page_id,
            catalog_root_page_id: state.catalog_root_page_id,
            free_list_root_page_id: state.free_list_root_page_id,
            free_list_entries: state.free_list_entries,
            commit_history_root_page_id: state.commit_history_root_page_id,
            history_rows_abandoned: history_rows_abandoned(
                state.commit_retain_policy_tag,
                state.commit_history_root_page_id,
            ),
        };
    }

    /// Keep the published snapshot intact for a short metadata walk, without
    /// registering a reader.
    ///
    /// Every operation that publishes, relocates, or truncates takes the write
    /// side of the gate. None of them runs while the returned guard lives. A page
    /// the snapshot reaches is reused only after a newer snapshot is published.
    /// Its bytes therefore stay in place for the walk.
    ///
    /// A registered reader gives the same guarantee at a cost a metrics poll
    /// cannot justify. It makes a concurrent compaction decline. It shows in
    /// `DbStats`. The stall policy can abort it.
    ///
    /// The cost here is that a commit waits at publication for the walk to end.
    /// The walk also waits for any compaction, apply, or publication that holds
    /// the write side.
    ///
    /// The caller must not hold the write side of the gate.
    ///
    /// A holder of the write side can poison the handle during the wait. The
    /// published snapshot then names roots over a file it does not describe, so
    /// this returns the poison error instead.
    pub(crate) async fn hold_published_snapshot(
        &self,
    ) -> Result<(tokio::sync::RwLockReadGuard<'_, ()>, ReaderSnapshot)> {
        let hold = self.visibility_gate.read().await;
        self.ensure_usable()?;
        let snapshot = *self.snapshot.read();
        Ok((hold, snapshot))
    }

    /// Register a reader with a snapshot pin and return a borrowed `ReadTxn`
    /// carrying the unique `entry_id` used to unregister on drop.
    pub(crate) fn register_read(
        &self,
        commit_id: CommitId,
        root_page_id: u64,
        next_page_id: u64,
        catalog_root_page_id: u64,
        non_abortable: bool,
    ) -> ReadTxn<'_, V> {
        let entry_id = self.register_entry(
            commit_id,
            root_page_id,
            next_page_id,
            catalog_root_page_id,
            non_abortable,
        );
        ReadTxn::new(
            DbRef::Borrowed(self),
            commit_id,
            root_page_id,
            next_page_id,
            catalog_root_page_id,
            entry_id,
        )
    }

    /// Store one reader in the tracked-readers table and return its unique
    /// `entry_id`. The caller wraps the id in a `ReadTxn` at once.
    fn register_entry(
        &self,
        commit_id: CommitId,
        root_page_id: u64,
        next_page_id: u64,
        catalog_root_page_id: u64,
        non_abortable: bool,
    ) -> u64 {
        let entry_id = self.reader_seq.fetch_add(1, Ordering::Relaxed);
        // Read the clock before taking the lock: on wasm32 it is a JS call.
        let began_at = crate::clock::Instant::now();
        let mut readers = self.tracked_readers.lock();
        readers.push(TrackedReader {
            entry_id,
            commit_id,
            root_page_id,
            next_page_id,
            catalog_root_page_id,
            non_abortable,
            began_at,
        });
        drop(readers);
        #[cfg(test)]
        self.notify_reader_registered();
        entry_id
    }

    /// Commit id below which free-list entries are recyclable: the oldest of
    /// the reader pins and the oldest retained commit-history root. The pins
    /// cover this handle's readers and the reader table's live slots. Same
    /// derivation the write path uses at `begin`.
    pub(crate) async fn reclamation_floor(&self, state: &WriterState) -> Result<u64> {
        let min_reader = self.oldest_store_pin().await?;
        let history_bound = self.history_reclamation_bound(state).await?;
        Ok(min_reader
            .unwrap_or(u64::MAX)
            .min(history_bound.unwrap_or(u64::MAX)))
    }

    /// Unregister a reader by its unique `entry_id`. Called from `ReadTxn::drop`.
    /// Uses `swap_remove` for O(1) amortised removal; order in the Vec is
    /// not semantically significant.
    pub(crate) fn unregister_read(&self, entry_id: u64) {
        let readers_drained = {
            let mut readers = self.tracked_readers.lock();
            if let Some(pos) = readers.iter().position(|r| r.entry_id == entry_id) {
                readers.swap_remove(pos);
            }
            readers.is_empty()
        };
        if readers_drained {
            // Wakes a quiescent compaction waiting for the last reader.
            self.readers_drained.notify_waiters();
            if let Err(error) = self.drain_pending_key_retirements() {
                tracing::error!(error = %error, "deferred rekey source retirement failed");
            }
        }
    }

    /// Open a write transaction. Acquires the exclusive writer slot.
    /// Returns `PagedbError::WrongMode` if the handle is not in Standalone mode.
    pub async fn begin_write(&self) -> Result<WriteTxn<'_, V>> {
        self.ensure_usable()?;
        self.require_mode(
            "begin_write",
            DbMode::Standalone,
            DbModeCapabilities::allows_user_writes,
        )?;
        tracing::debug!(name = "txn.begin_write", "opening write transaction");
        WriteTxn::begin(self).await
    }

    /// Return the most recently published `CommitId`.
    pub fn latest_commit(&self) -> CommitId {
        CommitId(self.snapshot.read().commit_id)
    }

    /// Replace the reader stall policy. Takes effect on the next stall
    /// evaluation (enforcement lands when the persistent free-list arrives).
    pub fn set_reader_stall_policy(&self, policy: ReaderStallPolicy) {
        *self.stall_policy.lock() = policy;
    }

    /// Read the current reader stall policy.
    pub fn reader_stall_policy(&self) -> ReaderStallPolicy {
        *self.stall_policy.lock()
    }

    /// Check whether reader `entry_id` has been aborted by the stall policy.
    /// Removes the entry from the abort set (one-shot: the reader observes the
    /// abort exactly once).
    pub(crate) fn take_reader_abort(&self, entry_id: u64) -> bool {
        // Fast path: nothing has been aborted, so there is nothing to take and
        // no reason to touch the mutex. See `Db::any_reader_aborted`.
        if !self.any_reader_aborted.load(Ordering::Relaxed) {
            return false;
        }
        let mut aborted = self.aborted_readers.lock();
        let taken = aborted.remove(&entry_id);
        self.any_reader_aborted
            .store(!aborted.is_empty(), Ordering::Relaxed);
        taken
    }

    /// Evaluate the reader stall policy against the current deferred-free queue
    /// length. Called by `WriteTxn::commit` after building the new deferred-free
    /// list. Returns `Ok(())` to proceed with commit, or an error to abort.
    ///
    /// Side effect for `AbortOldest`: marks the oldest abortable tracked reader
    /// in `aborted_readers` so its next operation returns `Aborted`.
    pub(crate) fn evaluate_stall_policy(&self, deferred_free_count: u64) -> crate::Result<()> {
        let threshold = self.options.reader_stall_threshold_pages;
        if deferred_free_count <= threshold {
            return Ok(());
        }
        let policy = *self.stall_policy.lock();
        if matches!(policy, ReaderStallPolicy::Unbounded) {
            return Ok(());
        }
        // Check whether any tracked reader is actually pinning (blocking drain).
        let oldest_blocking = {
            let readers = self.tracked_readers.lock();
            readers.iter().map(|r| r.commit_id.0).min()
        };
        let Some(oldest_commit) = oldest_blocking else {
            // No readers at all — no stall.
            return Ok(());
        };
        match policy {
            ReaderStallPolicy::Reject => Err(PagedbError::deferred_free_backlog(
                deferred_free_count,
                oldest_commit,
            )),
            ReaderStallPolicy::AbortOldest => {
                // Find the oldest abortable reader and mark it aborted.
                let readers = self.tracked_readers.lock();
                let victim = readers
                    .iter()
                    .filter(|r| !r.non_abortable)
                    .min_by_key(|r| r.commit_id.0);
                if let Some(v) = victim {
                    let eid = v.entry_id;
                    drop(readers);
                    let mut aborted = self.aborted_readers.lock();
                    aborted.insert(eid);
                    // Published while the set is still held, so no reader can
                    // see the flag set against a set that has not been updated.
                    self.any_reader_aborted.store(true, Ordering::Relaxed);
                    drop(aborted);
                    Ok(())
                } else {
                    // All blocking readers are non-abortable → fall through to Reject.
                    drop(readers);
                    Err(PagedbError::deferred_free_backlog(
                        deferred_free_count,
                        oldest_commit,
                    ))
                }
            }
            ReaderStallPolicy::Unbounded => Ok(()),
        }
    }

    /// Look up `commit` in the commit-history B+ tree and, if found, return a
    /// `ReadTxn` pinned to that historical snapshot.
    ///
    /// Under [`RetainPolicy::Disabled`](crate::options::RetainPolicy::Disabled)
    /// this serves the latest commit only. Rows a store's header proves went
    /// unmaintained are gone under every policy. Each other commit then returns
    /// [`PagedbError::CommitGone`] with the latest commit as `oldest_available`.
    ///
    /// Every page the reader reaches checks its birth against `commit`. A page
    /// a later commit wrote returns [`PagedbError::PageNewerThanSnapshot`].
    pub async fn begin_read_at(&self, commit: CommitId) -> Result<ReadTxn<'_, V>> {
        match self.admit_at(commit).await {
            // A commit in flight recycles pages of the published history index
            // before it publishes the index that replaces them. Wait for that
            // commit, then look again. Only a writer handle runs such commits.
            Err(PagedbError::PageNewerThanSnapshot { .. })
                if self.mode.open_capabilities().scans_reader_table() =>
            {
                drop(self.writer.lock().await);
                self.admit_at(commit).await
            }
            outcome => outcome,
        }
    }

    /// One admission attempt for [`Self::begin_read_at`].
    async fn admit_at(&self, commit: CommitId) -> Result<ReadTxn<'_, V>> {
        self.ensure_usable()?;
        let _admission = self.visibility_gate.read().await;
        // A holder of the write side can poison the handle while this call waits.
        self.ensure_usable()?;
        let snap = *self.snapshot.read();
        if commit.0 == snap.commit_id {
            #[cfg(test)]
            self.pause_after_snapshot_selection().await;
            return Ok(self.register_read(
                CommitId(snap.commit_id),
                snap.root_page_id,
                snap.next_page_id,
                snap.catalog_root_page_id,
                false,
            ));
        }
        // These rows stay on disk for a handle that cannot remove them, so the
        // root alone does not say whether they can be served.
        let history_root = if self.history_disabled() || snap.history_rows_abandoned {
            0
        } else {
            snap.commit_history_root_page_id
        };
        let history_next = snap.next_page_id;
        let latest_commit_id = snap.commit_id;

        if history_root == 0 {
            // History tree not yet written; all historical commits are gone.
            return Err(PagedbError::CommitGone {
                commit,
                oldest_available: CommitId(latest_commit_id),
            });
        }

        // The index is read as of the published snapshot. The rows' own trees
        // are read under each row's commit, through the `ReadTxn`.
        let tree = BTree::open_snapshot(
            self.pager.clone(),
            self.realm_id,
            history_root,
            history_next,
            self.page_size,
            CommitId(latest_commit_id),
        );

        let key = commit.0.to_be_bytes().to_vec();
        if let Some(value) = tree.get(&key).await? {
            let meta = decode_commit_meta(&value)?;
            #[cfg(test)]
            self.pause_after_snapshot_selection().await;
            Ok(self.register_read(
                commit,
                meta.active_root_page_id,
                meta.next_page_id,
                meta.catalog_root_page_id,
                false,
            ))
        } else {
            // Only the leftmost key is needed. This avoids scanning retained
            // history while still validating its fixed-width key encoding.
            let oldest = if let Some(key) = tree.first_key().await? {
                if key.len() != 8 {
                    return Err(PagedbError::catalog_row_invalid("commit_history.key"));
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&key[..8]);
                CommitId(u64::from_be_bytes(bytes))
            } else {
                CommitId(latest_commit_id)
            };
            Err(PagedbError::CommitGone {
                commit,
                oldest_available: oldest,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::btree::BTree;
    use crate::catalog::codec::SegmentKind;
    use crate::errors::PagedbError;
    use crate::segment::types::SegmentPageKind;
    use crate::vfs::memory::MemVfs;
    use crate::{CommitId, Db, RealmId};

    use super::super::core::VisibilityTestHook;

    const PAGE: usize = 4096;
    const KEK: [u8; 32] = [0xD1; 32];
    const REALM: RealmId = RealmId::new([0xD2; 16]);

    #[tokio::test(flavor = "current_thread")]
    async fn begin_read_at_surfaces_malformed_oldest_history_key() {
        for malformed_key in [b"x".as_slice(), b"123456789".as_slice()] {
            let db = Db::open_internal(MemVfs::new(), [9u8; 32], PAGE, REALM)
                .await
                .unwrap();
            let next_page_id = db.writer.lock().await.next_page_id;
            let mut history =
                BTree::open(db.pager.clone(), db.realm_id, 0, next_page_id, db.page_size);
            history
                .put(malformed_key, b"malformed history")
                .await
                .unwrap();
            history.flush().await.unwrap();
            {
                let mut state = db.writer.lock().await;
                state.commit_history_root_page_id = history.root_page_id();
                state.next_page_id = state.next_page_id.max(history.next_page_id());
                db.publish_snapshot(&state);
            }

            let err = match db.begin_read_at(CommitId::new(42)).await {
                Ok(read) => {
                    drop(read);
                    panic!("malformed oldest history key must not produce a reader");
                }
                Err(err) => err,
            };
            assert!(matches!(err, PagedbError::Corruption(_)));
        }
    }

    async fn linked_segment(db: &Db<MemVfs>, name: &str, bytes: &[u8]) {
        let mut writer = db
            .create_segment(REALM, SegmentKind::Unspecified)
            .await
            .unwrap();
        writer
            .append_page(SegmentPageKind::Data, bytes)
            .await
            .unwrap();
        let meta = writer.seal().await.unwrap();
        let mut txn = db.begin_write().await.unwrap();
        txn.link_segment(name, &meta).await.unwrap();
        txn.commit().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn admission_before_tombstone_registration_preserves_old_segment() {
        let db = Arc::new(
            Db::open_internal(MemVfs::new(), KEK, PAGE, REALM)
                .await
                .unwrap(),
        );
        linked_segment(&db, "old", b"old-page").await;

        let hook = Arc::new(VisibilityTestHook::default());
        db.install_visibility_test_hook(hook.clone());

        let reader_db = db.clone();
        let reader_hook = hook.clone();
        let reader_task = tokio::spawn(async move {
            let reader = reader_db.begin_read().await.unwrap();
            reader_hook.reader_may_read.notified().await;
            reader
                .open_segment("old")
                .await
                .unwrap()
                .read_page(1)
                .await
                .unwrap()
        });
        hook.reader_selected.notified().await;

        let writer_db = db.clone();
        let writer_task = tokio::spawn(async move {
            let mut txn = writer_db.begin_write().await.unwrap();
            txn.unlink_segment("old").await.unwrap();
            txn.commit().await.unwrap()
        });
        hook.writer_waiting.notified().await;

        hook.allow_reader_registration.notify_one();
        hook.reader_registered.notified().await;
        writer_task.await.unwrap();

        hook.reader_may_read.notify_one();
        let page = reader_task.await.unwrap();
        assert!(page.starts_with(b"old-page"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn admission_before_compaction_check_blocks_reclamation() {
        let db = Arc::new(
            Db::open_internal(MemVfs::new(), KEK, PAGE, REALM)
                .await
                .unwrap(),
        );
        {
            let mut txn = db.begin_write().await.unwrap();
            for index in 0..80_u32 {
                txn.put(
                    format!("key-{index:03}").as_bytes(),
                    &[u8::try_from(index).unwrap(); 64],
                )
                .await
                .unwrap();
            }
            txn.commit().await.unwrap();
        }
        {
            let mut txn = db.begin_write().await.unwrap();
            for index in 0..70_u32 {
                txn.delete(format!("key-{index:03}").as_bytes())
                    .await
                    .unwrap();
            }
            txn.commit().await.unwrap();
        }

        let hook = Arc::new(VisibilityTestHook::default());
        db.install_visibility_test_hook(hook.clone());

        let reader_db = db.clone();
        let reader_hook = hook.clone();
        let reader_task = tokio::spawn(async move {
            let reader = reader_db.begin_read().await.unwrap();
            reader_hook.reader_may_read.notified().await;
            reader.get(b"key-079").await.unwrap()
        });
        hook.reader_selected.notified().await;

        let compact_db = db.clone();
        let compact_task =
            tokio::spawn(async move { crate::compaction::compact_now(&compact_db).await });
        hook.writer_waiting.notified().await;

        hook.allow_reader_registration.notify_one();
        hook.reader_registered.notified().await;
        let stats = compact_task.await.unwrap().unwrap();
        assert_eq!(stats.bytes_truncated, 0);

        hook.reader_may_read.notify_one();
        let expected = [79_u8; 64];
        assert_eq!(
            reader_task.await.unwrap().as_deref(),
            Some(expected.as_slice())
        );
    }
}

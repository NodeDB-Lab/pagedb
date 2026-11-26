//! `WriteTxn::commit` — flush dirty pages, rewrite the durable free-list,
//! write the A/B header, apply pending segment side effects, and publish the
//! new root to readers.
//!
//! ## Free-page reclamation
//!
//! A B+ tree commit copies-on-write every modified leaf and its spine, freeing
//! the old pages. The set of free pages lives in a durable chain rooted at the
//! header's `free_list_root` (see [`crate::pager::freelist`]) — outside the
//! catalog tree, so maintaining it adds no catalog churn and survives an
//! unclean shutdown.
//!
//! Each commit, after materializing all three trees, rewrites the bounded
//! *window* of the chain that `begin` scanned: `(window entries) − (pages
//! reused this commit) + (pages freed this commit) + (the window's own pages)`.
//! The fresh pages are spliced onto the retained tail — the part of the chain
//! the window did not reach, which is left byte-for-byte alone because every
//! chain page carries its own `next` and count and the header publishes only
//! the head. Both the memory the rewrite holds and the pages it writes are
//! therefore capped by the scan budget rather than by how many pages are free.
//!
//! Every entry is tagged with the commit that freed it; `begin` recycles only
//! those below the reclamation floor (observable by no reader and no
//! retained-history root). The chain is committed atomically with the header
//! swap, so no freed page is ever lost as an orphan, and a page is recycled
//! only after the commit that overwrote it is durable.
//!
//! The window rewrite trades a global view for a bounded one, so the
//! duplicate-safety that came free from rebuilding the whole chain has to be
//! stated as a rule instead: a page may enter the allocator cache only from the
//! scanned window, and this commit deletes it from that window. An id fed to
//! the allocator from anywhere else would still be named by the untouched tail.
//!
//! Crash-safety of the rewrite: new chain pages are drawn only from pages that
//! were *already free* before this commit (or freshly bump-allocated) — never
//! from pages this commit freed (still live under the old root until the swap),
//! nor from the window's own pages (must stay readable until the swap), nor
//! from the retained tail (never superseded at all). On a crash before the
//! header swap, the old `free_list_root` and everything it references are
//! intact.

use crate::errors::PagedbError;
use crate::pager::anchor::HeaderCursor;
use crate::pager::header::commit_header;
use crate::vfs::Vfs;
use crate::{CommitId, Result};
use rustc_hash::FxHashSet;
use std::collections::HashSet;

use super::super::db::{PendingWriterState, RETAIN_POLICY_TAG_DISABLED};
use super::publication::CommitPublication;
use super::txn::WriteTxn;

mod steps;
use steps::HeaderInputs;

impl<V: Vfs + Clone> WriteTxn<'_, V> {
    /// The commit protocol proper. Split from [`Self::commit_with`] so that every
    /// early return — and every fallible step added between materialization and
    /// the durable header write — passes through one shared cleanup.
    pub(super) async fn commit_body(
        &mut self,
        publication: &mut dyn CommitPublication,
    ) -> Result<CommitId> {
        debug_assert!(
            self.db.write_lock_satisfied(),
            "page write without held writer lock"
        );
        self.ensure_mutations_finished()?;
        let _span = tracing::debug_span!("txn.commit");
        // Note: span is not entered via `.entered()` to keep this async fn's
        // future `Send`. Use `tracing::instrument` or enter in sync sections only.
        let new_commit_id = self.guard.latest_commit_id + 1;
        // Presence of the variable enables the opt-in structural invariant,
        // including a non-Unicode value.
        let invariant_checks = std::env::var_os("PAGEDB_INVARIANT_CHECKS").is_some();
        // A candidate commit that does not become durable must leave no trace
        // in shared state. Everything this function advances before the header
        // write lands here rather than in the shared `WriterState`, and is
        // published only once that header is durable — so every fallible step
        // below (and any added later) can return with nothing to unwind.
        let mut pending = PendingWriterState::capture(&self.guard);

        let (new_root, new_catalog_root) = self.materialize_trees(&mut pending).await?;
        let hist_freed = self
            .write_history(&mut pending, new_commit_id, new_root, new_catalog_root)
            .await?;
        let plan = self.plan_free_list(hist_freed, new_commit_id);
        let freed_count = plan.all_freed.len();

        self.check_stall_policy(&plan.entries).await?;
        if invariant_checks {
            self.check_freed_invariant(
                &plan.entries,
                &pending,
                new_root,
                new_catalog_root,
                new_commit_id,
            )
            .await;
        }
        let (new_free_list_root, new_free_list_entries) =
            self.rewrite_free_list(&mut pending, plan).await?;

        // ── Flush + header swap ──────────────────────────────────────────────
        self.db.pager.flush_main(self.db.realm_id).await?;

        // Read the A/B cursor after the flush above: sealing those pages may
        // have refreshed the anchor, which moves the slot this commit supersedes.
        let header_cursor = self.db.pager.header_cursor()?;
        let new_seq = header_cursor.next_seq()?;
        let (policy_tag, policy_value) =
            encode_retain_policy(&self.db.options.commit_history_retain);
        let inputs = HeaderInputs {
            new_commit_id,
            new_root,
            new_catalog_root,
            new_free_list_root,
            new_seq,
            counter_anchor: self.db.pager.pending_anchor(),
            new_next: pending.next_page_id,
            policy_tag,
            policy_value,
        };
        let fields = self.main_header_fields(&pending, &inputs)?;

        let hk_clone = { self.db.hk.read().clone() };
        // A drop or a header error from here to publication poisons the handle.
        // Bytes can land while the header future is pending, or before a sync
        // fails. The next commit then overwrites pages a durable header names.
        // Every earlier drop stays a plain abort.
        let db = self.db;
        let publish = db.arm_durable_publish(CommitId(new_commit_id));
        let new_slot = match commit_header(
            &*self.db.vfs,
            &self.db.main_db_path,
            &hk_clone,
            &fields,
            header_cursor.slot,
            self.db.page_size,
        )
        .await
        {
            Ok(slot) => slot,
            Err(error) => return Err(publish.header_write_failed(error)),
        };
        self.db.pager.note_header_written(HeaderCursor {
            slot: new_slot,
            seq: new_seq,
        });
        // From this point the header is durable. Advance writer state before
        // any fallible post-header work so a failed reconciliation can never
        // regress the next durable write. Keep the prior reader snapshot until
        // segment effects have completed and their directories are synced.
        //
        // This is also the single point at which the candidate's advances
        // become shared: everything up to here could still have refused the
        // commit, and a refusal must leave nothing behind.
        pending.publish(&mut self.guard);
        self.record_commit(&inputs, new_free_list_entries);
        self.committed_or_aborted = true;

        // Black box: record the commit + how many pages it freed into the
        // flight recorder. Freeing commits are the operations most implicated
        // in page recycling, so this trail is what a corruption report needs.
        crate::diag::committed(new_commit_id, freed_count);

        // The armed `publish` guard poisons the handle if this hook unwinds.
        publication.after_durable(CommitId(new_commit_id));

        // Reader admission is closed here, for publication only. It stays open
        // for the body of the transaction: every commit a reader can newly pin
        // sits at or above the reclamation floor this txn scanned at begin, so
        // admitting one cannot invalidate that scan. See `WriteTxn::begin`.
        if self
            .db
            .finish_durable_commit(
                &self.guard,
                CommitId(new_commit_id),
                inputs.counter_anchor,
                &self.pending_segments,
                Some(publication),
            )
            .await
            .is_err()
        {
            return Err(PagedbError::durably_committed_but_unpublished(CommitId(
                new_commit_id,
            )));
        }
        publish.disarm();

        // The allocator cache is rebuilt from the durable free-list at the next
        // `begin_write`, so nothing is handed off here. The spill tmp file is
        // removed by the caller, on this and every other exit.

        tracing::debug!(
            name = "txn.commit",
            commit_id = new_commit_id,
            "write transaction committed"
        );
        Ok(CommitId(new_commit_id))
    }
}

/// Pages this commit can overwrite with a blank `Free` page.
///
/// Two sets qualify, and no reader, retained root, or durable header names
/// either:
/// - `host_candidates`: free pages below the reclamation floor that this
///   commit did not reuse. The chain rewrite hosts itself on the same pages.
/// - Pages this commit frees that were never named by the durable header. Each
///   one was bump-allocated at or past `reuse_threshold` or drawn from the
///   allocator cache. The trees recycle them in-session on the same proof.
///
/// A page this commit frees below `reuse_threshold` and not drawn from the
/// cache is still live under the durable header. It waits for a later commit,
/// which finds it below the floor in its scanned window.
fn scrub_safe_pages(
    host_candidates: &[u64],
    all_freed: &[u64],
    reuse_threshold: u64,
    consumed: &FxHashSet<u64>,
) -> HashSet<u64> {
    let in_session = all_freed
        .iter()
        .copied()
        .filter(|page_id| *page_id >= reuse_threshold || consumed.contains(page_id));
    host_candidates.iter().copied().chain(in_session).collect()
}

fn page_size_log2(page_size: usize) -> Result<u8> {
    match page_size {
        4096 => Ok(12),
        8192 => Ok(13),
        16384 => Ok(14),
        32768 => Ok(15),
        65536 => Ok(16),
        _ => Err(PagedbError::Unsupported),
    }
}

/// Encode a `RetainPolicy` into the two header fields `(tag, value)`.
/// tag 0 = Count, tag 1 = Age (seconds), tag 2 = Unbounded, tag 3 = Disabled.
fn encode_retain_policy(policy: &crate::options::RetainPolicy) -> (u8, u64) {
    match policy {
        crate::options::RetainPolicy::Count(n) => (0, u64::from(*n)),
        crate::options::RetainPolicy::Age(d) => (1, d.as_secs()),
        crate::options::RetainPolicy::Unbounded => (2, 0),
        crate::options::RetainPolicy::Disabled => (RETAIN_POLICY_TAG_DISABLED, 0),
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::Arc;

    use super::super::freed_invariant::{
        FreedPageInvariantViolation, assert_freed_pages_unreachable,
    };
    use super::*;
    use crate::OpenOptions;
    use crate::pager::PageKind;
    use crate::vfs::memory::MemVfs;

    const REALM: crate::RealmId = crate::RealmId::new([3u8; 16]);

    async fn populated_db() -> crate::Db<MemVfs> {
        let db = crate::Db::open_internal_with_options(
            MemVfs::new(),
            [7u8; 32],
            4096,
            REALM,
            OpenOptions::default(),
        )
        .await
        .unwrap();
        let mut write = db.begin_write().await.unwrap();
        write.put(b"live", b"value").await.unwrap();
        write.commit().await.unwrap();
        db
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invariant_rejects_a_reachable_commit_history_page() {
        let db = populated_db().await;
        let (history_root, next_page_id) = {
            let state = db.writer.lock().await;
            (state.commit_history_root_page_id, state.next_page_id)
        };
        assert_ne!(history_root, 0, "the fixture must create commit history");

        let violation = assert_freed_pages_unreachable(
            &db,
            [
                ("data", 0),
                ("catalog", 0),
                ("commit-history", history_root),
            ],
            next_page_id,
            &HashSet::from([history_root]),
            2,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            violation,
            FreedPageInvariantViolation::ReachableFreed { page_id, .. }
                if page_id == history_root
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invariant_rejects_an_unreadable_root() {
        let db = populated_db().await;
        let next_page_id = db.writer.lock().await.next_page_id;
        let unreadable_root = next_page_id + 100;

        let violation = assert_freed_pages_unreachable(
            &db,
            [
                ("data", unreadable_root),
                ("catalog", 0),
                ("commit-history", 0),
            ],
            unreadable_root + 1,
            &HashSet::new(),
            2,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            violation,
            FreedPageInvariantViolation::Dangling {
                tree_name: "data",
                root,
                ..
            } if root == unreadable_root
        ));
    }

    /// The two walks are complementary, not redundant, and the invariant has to
    /// fail closed when only the second one objects.
    ///
    /// `find_dangling` picks a node's decoder from the body's own header byte;
    /// `collect_all_page_ids` picks it from the authenticated envelope kind. A
    /// page whose envelope says internal while its body is a valid leaf
    /// therefore satisfies the first walk and fails the second. Dropping that
    /// error would leave a short reachable set that the freed-page check would
    /// then clear vacuously.
    #[tokio::test(flavor = "current_thread")]
    async fn invariant_rejects_a_root_whose_authenticated_kind_contradicts_its_body() {
        let db = populated_db().await;
        let (data_root, next_page_id) = {
            let state = db.writer.lock().await;
            (state.root_page_id, state.next_page_id)
        };

        // Re-persist the real leaf root's bytes under the internal-node
        // envelope kind. Copying a live page keeps the body structurally valid,
        // so the disagreement is purely the authenticated kind.
        let (guard, kind) = db.pager.read_main_node(data_root, REALM).await.unwrap();
        assert_eq!(kind, PageKind::BTreeLeaf, "the fixture root must be a leaf");
        let body = guard.body_ref().to_vec();
        drop(guard);
        let forged = next_page_id;
        db.pager
            .write_main_page(forged, REALM, PageKind::BTreeInternal, &body)
            .await
            .unwrap();
        db.pager.flush_main(REALM).await.unwrap();
        db.pager.reset_main_pages().unwrap();

        let tree =
            crate::btree::BTree::open(db.pager.clone(), REALM, forged, forged + 1, db.page_size);
        assert!(
            tree.find_dangling().await.is_none(),
            "the strict pointer walk is expected to miss a kind disagreement; \
             if it now catches it, this test no longer covers the traversal path"
        );

        let violation = assert_freed_pages_unreachable(
            &db,
            [("data", forged), ("catalog", 0), ("commit-history", 0)],
            forged + 1,
            &HashSet::new(),
            2,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                violation,
                FreedPageInvariantViolation::Traversal {
                    tree_name: "data",
                    root,
                    ..
                } if root == forged
            ),
            "expected a traversal violation, got {violation:?}"
        );
    }

    #[test]
    fn invariant_failure_precedes_durable_publication() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "txn::write::commit::tests::invariant_failure_precedes_durable_publication_child",
                "--nocapture",
            ])
            .env("PAGEDB_INVARIANT_CHECKS", "1")
            .output()
            .unwrap();
        let report = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        // libtest exits 0 when a filter matches nothing, so a successful status
        // on its own would keep reporting green if this path ever drifted —
        // renaming the child, the module, or the file would silently delete the
        // regression. Require evidence that the child actually ran.
        assert!(
            report.contains("1 passed"),
            "the child helper did not run; the filter no longer names it:\n{report}"
        );
        assert!(
            output.status.success(),
            "invariant subprocess failed:\n{report}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "subprocess helper; the parent supplies PAGEDB_INVARIANT_CHECKS"]
    async fn invariant_failure_precedes_durable_publication_child() {
        assert!(std::env::var_os("PAGEDB_INVARIANT_CHECKS").is_some());
        let vfs = MemVfs::new();
        let db = Arc::new(
            crate::Db::open_internal_with_options(
                vfs.clone(),
                [7u8; 32],
                4096,
                crate::RealmId::new([3u8; 16]),
                OpenOptions::default(),
            )
            .await
            .unwrap(),
        );
        {
            let mut write = db.begin_write().await.unwrap();
            write.put(b"live", b"value").await.unwrap();
            write.commit().await.unwrap();
        }
        let (commit_before, data_root, history_state_before) = {
            let state = db.writer.lock().await;
            (
                state.latest_commit_id,
                state.root_page_id,
                (
                    state.next_page_id,
                    state.commit_history_root_page_id,
                    state.commit_history_root_version,
                    state.commit_history_count,
                ),
            )
        };

        let task_db = Arc::clone(&db);
        let failure = tokio::spawn(async move {
            let mut write = task_db.begin_write().await.unwrap();
            write.free_set_loaded.push((0, data_root));
            write.commit().await
        })
        .await;
        assert!(
            failure.is_err(),
            "the injected invariant violation must panic"
        );
        drop(failure);

        let state = db.writer.lock().await;
        assert_eq!(state.latest_commit_id, commit_before);
        assert_eq!(
            (
                state.next_page_id,
                state.commit_history_root_page_id,
                state.commit_history_root_version,
                state.commit_history_count,
            ),
            history_state_before
        );
        drop(state);
        drop(db);

        let reopened = crate::Db::open(
            vfs,
            [7u8; 32],
            4096,
            crate::RealmId::new([3u8; 16]),
            OpenOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(reopened.latest_commit().0, commit_before);
        let read = reopened.begin_read().await.unwrap();
        assert_eq!(
            read.get(b"live").await.unwrap().as_deref(),
            Some(b"value".as_slice())
        );
    }
}

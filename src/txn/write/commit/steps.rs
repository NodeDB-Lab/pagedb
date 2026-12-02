//! Steps of `WriteTxn::commit_body`: tree materialization, free-list planning,
//! the checks that run before the header write, and header assembly.

use crate::pager::freelist::{self, CHAIN_METADATA_CID};
use crate::pager::structural_header::MainDbHeaderFields;
use crate::vfs::Vfs;
use crate::{CommitId, Result};

use super::super::super::db::{CommitHistoryMeta, PendingWriterState, encode_free_list_root};
use super::super::freed_invariant::assert_freed_pages_unreachable;
use super::super::txn::WriteTxn;
use super::{page_size_log2, scrub_safe_pages};

/// Free-list state a commit rewrites.
pub(super) struct FreeListPlan {
    /// Data-page and history-page frees of this commit.
    pub(super) all_freed: Vec<u64>,
    /// New chain contents as `(freeing commit, page id)`.
    pub(super) entries: Vec<(u64, u64)>,
    /// Floor-safe pages that can host the rewritten chain.
    pub(super) host_candidates: Vec<u64>,
    /// Pages a secure delete blanks.
    pub(super) scrub_planned: Vec<u64>,
}

/// Values the main header of one commit carries.
pub(super) struct HeaderInputs {
    pub(super) new_commit_id: u64,
    pub(super) new_root: u64,
    pub(super) new_catalog_root: u64,
    pub(super) new_free_list_root: u64,
    pub(super) new_seq: u64,
    pub(super) counter_anchor: u64,
    pub(super) new_next: u64,
    pub(super) policy_tag: u8,
    pub(super) policy_value: u64,
}

impl<V: Vfs + Clone> WriteTxn<'_, V> {
    /// Materialize both trees. Returns `(new_root, new_catalog_root)`.
    ///
    /// Runs before freed pages are accounted so every copy-on-write spine free,
    /// which is realized during the flush, is captured.
    pub(super) async fn materialize_trees(
        &mut self,
        pending: &mut PendingWriterState,
    ) -> Result<(u64, u64)> {
        self.btree.materialize_dirty().await?;
        self.sync_allocator_to_catalog();
        self.catalog_tree.materialize_dirty().await?;
        self.sync_allocator_from_catalog();
        let new_root = self.btree.root_page_id();
        let new_catalog_root = self.catalog_tree.root_page_id();
        pending.next_page_id = self
            .btree
            .next_page_id()
            .max(self.catalog_tree.next_page_id());
        Ok((new_root, new_catalog_root))
    }

    /// Write the commit-history entry. Returns the pages it freed, which are
    /// never reader-pinned and fold into the free-list like any other.
    pub(super) async fn write_history(
        &mut self,
        pending: &mut PendingWriterState,
        new_commit_id: u64,
        new_root: u64,
        new_catalog_root: u64,
    ) -> Result<Vec<u64>> {
        let history_meta = CommitHistoryMeta {
            active_root_page_id: new_root,
            catalog_root_page_id: new_catalog_root,
            free_list_root_page_id: self.guard.free_list_root_page_id,
            next_page_id: pending.next_page_id,
            unix_seconds: crate::clock::unix_seconds(),
        };
        // Rows this handle must not keep leave first. A policy that keeps history
        // then starts a fresh tree holding this commit alone.
        let mut hist_freed: Vec<u64> = Vec::new();
        if self.db.history_rows_gone(&self.guard) {
            hist_freed = self.db.drop_commit_history(pending).await?;
        }
        if !self.db.history_disabled() {
            hist_freed.extend(
                self.db
                    .write_commit_history_rows(
                        pending,
                        &self.guard,
                        new_commit_id,
                        history_meta,
                        self.history_reuse_threshold,
                    )
                    .await?,
            );
        }
        Ok(hist_freed)
    }

    /// Account freed and reused pages and assemble the new free-list window.
    pub(super) fn plan_free_list(
        &mut self,
        hist_freed: Vec<u64>,
        new_commit_id: u64,
    ) -> FreeListPlan {
        // Pages freed by this commit (now live under the *old* root until the
        // header swaps). Reserved pages 0..=3 are header/spare slots.
        let all_freed: Vec<u64> = self
            .btree
            .drain_freed()
            .into_iter()
            .chain(self.catalog_tree.drain_freed())
            .chain(hist_freed)
            .filter(|&pid| pid >= 4)
            .collect();
        // Pages the allocator reused from the cache this txn. They were free
        // before, now hold live committed data, so they leave the free-list.
        // Emptied here because the trees have all drained.
        let consumed = self.db.free_page_consumed.take();

        // The scanned window after this commit: its entries minus the ones
        // reused, kept with their original freeing-commit tag. Every id in
        // `consumed` came from this window, so filtering here discharges the
        // rule that a recycled page leaves the chain in the commit that hands
        // it out.
        let prior_free: Vec<(u64, u64)> = std::mem::take(&mut self.free_set_loaded)
            .into_iter()
            .filter(|(_, pid)| !consumed.contains(pid))
            .collect();
        let old_chain: Vec<u64> = std::mem::take(&mut self.old_chain_pages);

        // Pages safe to host the rewritten chain: the remaining contents of the
        // allocator cache, loaded at begin with exactly the floor-safe pages.
        // An entry with `cid >= floor` is still seen by a pinned reader. It is
        // carried forward as an entry and never overwritten.
        let host_candidates: Vec<u64> = std::mem::take(&mut *self.db.free_page_cache.lock())
            .into_iter()
            .filter(|pid| !consumed.contains(pid))
            .collect();

        // Prior-free pages keep their original tag. This commit's frees carry
        // this commit, so the reclamation floor gates them behind any reader
        // that still sees them.
        let mut entries: Vec<(u64, u64)> = prior_free;
        entries.extend(all_freed.iter().map(|&pid| (new_commit_id, pid)));

        // The superseded window pages are writer-only metadata. No reader
        // snapshot traverses the free-list, so a pinned reader must not gate
        // them. The sentinel commit `0` is below every real reclamation floor,
        // so the next commit recycles them regardless of any long-lived reader.
        // The in-session reuse threshold already prevents reuse before the
        // superseding header is durable. Without the sentinel the chain grows by
        // its own size every commit, which exceeds the per-commit nonce budget.
        entries.extend(old_chain.iter().map(|&pid| (CHAIN_METADATA_CID, pid)));

        // Secure delete blanks every page this rewrite can overwrite, and
        // retags it so a later rewrite skips it.
        let scrub_planned = if self.db.pager.secure_delete() {
            let safe = scrub_safe_pages(
                &host_candidates,
                &all_freed,
                self.guard.next_page_id,
                &consumed,
            );
            freelist::retag_for_scrub(&mut entries, &safe)
        } else {
            Vec::new()
        };
        FreeListPlan {
            all_freed,
            entries,
            host_candidates,
            scrub_planned,
        }
    }

    /// Apply the reader-stall policy to the entries a live reader holds.
    ///
    /// The count covers entries at or above the oldest reader pin, not the
    /// reclamation floor. The floor also folds in commit-history retention, and
    /// no reader abort releases pages that retention holds. The window covers
    /// only part of the chain, so the retained tail supplies the rest from the
    /// summary its pages carry. A reject returns without unwinding because the
    /// candidate's advances are held in `pending`.
    pub(super) async fn check_stall_policy(&self, entries: &[(u64, u64)]) -> Result<()> {
        let tail_stuck = freelist::count_at_or_above_floor(
            &self.db.pager,
            self.db.realm_id,
            self.retained_tail.head,
            self.reader_floor,
        )
        .await?;
        let window_stuck = entries
            .iter()
            .filter(|(cid, _)| *cid >= self.reader_floor)
            .count() as u64;
        self.db
            .evaluate_stall_policy(tail_stuck.saturating_add(window_stuck))
    }

    /// Run the opt-in structural invariant before the free-list rewrite and the
    /// durable header swap, so a violation cannot publish a commit.
    ///
    /// The freed set is the rewritten window. Entries in the retained tail were
    /// checked by the commit that put them there and are not re-walked.
    pub(super) async fn check_freed_invariant(
        &self,
        entries: &[(u64, u64)],
        pending: &PendingWriterState,
        new_root: u64,
        new_catalog_root: u64,
        new_commit_id: u64,
    ) {
        let freed = entries.iter().map(|&(_, page_id)| page_id).collect();
        let roots = [
            ("data", new_root),
            ("catalog", new_catalog_root),
            ("commit-history", pending.commit_history_root_page_id),
        ];
        if let Err(violation) = assert_freed_pages_unreachable(
            self.db,
            roots,
            pending.next_page_id,
            &freed,
            new_commit_id,
        )
        .await
        {
            panic!("{violation}");
        }
    }

    /// Rewrite the scanned window onto the retained tail and write the blank
    /// pages a secure delete plans. Returns `(new_free_list_root, entry_count)`.
    ///
    /// The chain is hosted on the floor-safe pages and bump-allocates only when
    /// those run out.
    pub(super) async fn rewrite_free_list(
        &self,
        pending: &mut PendingWriterState,
        plan: FreeListPlan,
    ) -> Result<(u64, u64)> {
        let rewritten = freelist::rewrite_chain(
            &self.db.pager,
            self.db.realm_id,
            self.db.page_size,
            plan.entries,
            plan.host_candidates,
            pending.next_page_id,
            self.retained_tail,
        )
        .await?;
        let new_free_list_root = rewritten.head;
        pending.next_page_id = rewritten.next_page;
        // The head's suffix summary covers the whole chain.
        let entry_count =
            freelist::count_chain(&self.db.pager, self.db.realm_id, new_free_list_root).await?;
        // The blank pages reach disk in the flush that precedes the header
        // publishing their retagged entries.
        let scrub = freelist::uncarved(plan.scrub_planned, &rewritten.carved);
        self.db
            .pager
            .write_blank_free_pages(&scrub, self.db.realm_id, None)
            .await?;
        Ok((new_free_list_root, entry_count))
    }

    /// Assemble the main header fields for this commit.
    pub(super) fn main_header_fields(
        &self,
        pending: &PendingWriterState,
        inputs: &HeaderInputs,
    ) -> Result<MainDbHeaderFields> {
        let mut catalog_root_bytes = [0u8; 16];
        catalog_root_bytes[..8].copy_from_slice(&inputs.new_catalog_root.to_le_bytes());
        catalog_root_bytes[8..].copy_from_slice(&inputs.new_commit_id.to_le_bytes());
        Ok(MainDbHeaderFields {
            format_version: crate::pager::structural_header::MAIN_FORMAT_VERSION,
            cipher_id: self.db.cipher_id.as_byte(),
            page_size_log2: page_size_log2(self.db.page_size)?,
            flags: self.db.header_flags,
            file_id: self.db.file_id,
            kek_salt: self.db.kek_salt,
            mk_epoch: self.db.mk_epoch.load(std::sync::atomic::Ordering::SeqCst),
            seq: inputs.new_seq,
            active_root_page_id: inputs.new_root,
            active_root_txn_id: inputs.new_commit_id,
            counter_anchor: inputs.counter_anchor,
            commit_id: CommitId(inputs.new_commit_id),
            free_list_root: encode_free_list_root(inputs.new_free_list_root),
            catalog_root: catalog_root_bytes,
            apply_journal_root_page_id: 0,
            apply_journal_root_version: 0,
            commit_history_root_page_id: pending.commit_history_root_page_id,
            commit_history_root_version: pending.commit_history_root_version,
            restore_mode: self.guard.restore_mode,
            next_page_id: inputs.new_next,
            commit_retain_policy_tag: inputs.policy_tag,
            commit_retain_policy_value: inputs.policy_value,
            realm_id: self.db.realm_id,
        })
    }

    /// Record the durable commit in the shared writer state.
    pub(super) fn record_commit(&mut self, inputs: &HeaderInputs, free_list_entries: u64) {
        self.guard.root_page_id = inputs.new_root;
        self.guard.latest_commit_id = inputs.new_commit_id;
        self.guard.catalog_root_page_id = inputs.new_catalog_root;
        self.guard.catalog_root_txn_id = inputs.new_commit_id;
        self.guard.free_list_root_page_id = inputs.new_free_list_root;
        self.guard.free_list_entries = Some(free_list_entries);
        // A later header that is not a commit repeats these. A stale tag there
        // either marks maintained rows as abandoned or hides abandoned ones.
        self.guard.commit_retain_policy_tag = inputs.policy_tag;
        self.guard.commit_retain_policy_value = inputs.policy_value;
    }
}

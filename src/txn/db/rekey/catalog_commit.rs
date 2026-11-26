//! The intent row and the catalog-only header commits a rekey makes.

use crate::Result;
use crate::btree::BTree;
use crate::catalog::codec::{Catalog, RekeyIntent};
use crate::crypto::DerivedKey;
use crate::errors::PagedbError;
use crate::pager::anchor::HeaderCursor;
use crate::pager::header::commit_header;
use crate::pager::structural_header::MainDbHeaderFields;
use crate::vfs::Vfs;

use super::super::core::{Db, WriterState, encode_free_list_root, encode_root_ref};
use super::intent::validate_intent_for_current_cipher;

/// One catalog rewrite a rekey stage is about to make durable.
///
/// The new root and allocation cursor, the pages the rewrite superseded, and
/// the segment side effects it publishes all describe the same transition, so
/// they travel together rather than as loose positional arguments.
pub(super) struct RekeyCatalogCommit<'a> {
    pub catalog_root_page_id: u64,
    pub next_page_id: u64,
    pub freed_pages: &'a [u64],
    pub effects: &'a [crate::txn::write::SegmentSideEffect],
    /// The commit-history tree this header publishes, when it moves.
    pub history: Option<RekeyHistoryRoot>,
}

/// A rewritten commit-history tree. `WriterState` takes it with its header.
pub(super) struct RekeyHistoryRoot {
    pub root_page_id: u64,
    pub root_version: u64,
    pub entry_count: Option<u64>,
}

impl<V: Vfs + Clone> Db<V> {
    pub(super) async fn load_rekey_intent(
        &self,
        state: &WriterState,
    ) -> Result<Option<RekeyIntent>> {
        if state.catalog_root_page_id == 0 {
            return Ok(None);
        }
        let tree = BTree::open(
            self.pager.clone(),
            self.realm_id,
            state.catalog_root_page_id,
            state.next_page_id,
            self.page_size,
        );
        let Some(bytes) = tree.get(&Catalog::rekey_state_key()).await? else {
            return Ok(None);
        };
        let intent = Catalog::decode_rekey_state(&bytes)?;
        validate_intent_for_current_cipher(&intent, self.cipher_id.as_byte())?;
        Ok(Some(intent))
    }

    pub(super) async fn write_rekey_intent_locked(
        &self,
        state: &mut WriterState,
        intent: &RekeyIntent,
        header_epoch: u64,
        header_hk: &DerivedKey,
    ) -> Result<()> {
        let mut tree = BTree::open_rewrite(
            self.pager.clone(),
            self.realm_id,
            state.catalog_root_page_id,
            state.next_page_id,
            self.page_size,
        );
        tree.put(
            &Catalog::rekey_state_key(),
            &Catalog::encode_rekey_intent(intent),
        )
        .await?;
        tree.flush().await?;
        let freed_pages = tree.drain_freed();
        self.commit_rekey_catalog_root(
            state,
            RekeyCatalogCommit {
                catalog_root_page_id: tree.root_page_id(),
                next_page_id: tree.next_page_id(),
                freed_pages: &freed_pages,
                effects: &[],
                history: None,
            },
            header_epoch,
            header_hk,
        )
        .await
        .map(|_| ())
    }

    pub(super) async fn clear_rekey_intent_locked(
        &self,
        state: &mut WriterState,
        header_epoch: u64,
        header_hk: &DerivedKey,
    ) -> Result<()> {
        if state.catalog_root_page_id == 0 {
            return Ok(());
        }
        let mut tree = BTree::open_rewrite(
            self.pager.clone(),
            self.realm_id,
            state.catalog_root_page_id,
            state.next_page_id,
            self.page_size,
        );
        let _ = tree.delete(&Catalog::rekey_state_key()).await?;
        tree.flush().await?;
        let freed_pages = tree.drain_freed();
        self.commit_rekey_catalog_root(
            state,
            RekeyCatalogCommit {
                catalog_root_page_id: tree.root_page_id(),
                next_page_id: tree.next_page_id(),
                freed_pages: &freed_pages,
                effects: &[],
                history: None,
            },
            header_epoch,
            header_hk,
        )
        .await
        .map(|_| ())
    }

    /// Make one catalog rewrite durable under one header.
    ///
    /// Pages the rewrite superseded join the free list here, as every ordinary
    /// commit's copy-on-write leftovers do. Without it a rekey abandons pages at
    /// each intent transition. No root reaches them and the free list lacks them.
    /// Once the source epoch is retired, a key that no longer exists seals them.
    /// Entries carry the commit id after the latest one. The reclamation floor
    /// therefore still withholds any page a live reader or retained history root
    /// can name.
    ///
    /// `state` takes the new values only after the header lands. An error or a drop
    /// before that point leaves memory describing the durable header. The caller
    /// drops the staged pages, and the handle stays usable. From the header write
    /// through publication the guard poisons, because the header outcome can be
    /// unknown.
    pub(super) async fn commit_rekey_catalog_root(
        &self,
        state: &mut WriterState,
        catalog: RekeyCatalogCommit<'_>,
        header_epoch: u64,
        hk: &DerivedKey,
    ) -> Result<super::super::segment::SegmentReconciliation> {
        let RekeyCatalogCommit {
            catalog_root_page_id,
            next_page_id,
            freed_pages,
            effects,
            history,
        } = catalog;
        let folded = self
            .fold_freed_catalog_pages(state, freed_pages, next_page_id)
            .await?;
        if !freed_pages.is_empty() {
            self.pager.flush_main(self.realm_id).await?;
        }
        let next_page_id = folded.next_page_id.max(state.next_page_id);
        // An anchor refresh can run whenever the window runs out, so the live
        // cursor — not this writer's memory of it — names the slot this header
        // supersedes.
        let header_cursor = self.pager.header_cursor()?;
        let new_seq = header_cursor.next_seq()?;
        let mut fields = self.rekey_header_fields(
            state,
            header_epoch,
            new_seq,
            catalog_root_page_id,
            next_page_id,
        )?;
        fields.free_list_root = encode_free_list_root(folded.root_page_id);
        if let Some(history) = &history {
            fields.commit_history_root_page_id = history.root_page_id;
            fields.commit_history_root_version = history.root_version;
        }
        let counter_anchor = fields.counter_anchor;
        let commit = crate::CommitId(state.latest_commit_id);
        let publish = self.arm_durable_publish(commit);
        let slot = match commit_header(
            &*self.vfs,
            &self.main_db_path,
            hk,
            &fields,
            header_cursor.slot,
            self.page_size,
        )
        .await
        {
            Ok(slot) => slot,
            Err(error) => return Err(publish.header_write_failed(error)),
        };
        self.pager
            .note_header_written(HeaderCursor { slot, seq: new_seq });
        state.catalog_root_page_id = catalog_root_page_id;
        state.next_page_id = next_page_id;
        state.free_list_root_page_id = folded.root_page_id;
        state.free_list_entries = folded.entries;
        if let Some(history) = history {
            state.commit_history_root_page_id = history.root_page_id;
            state.commit_history_root_version = history.root_version;
            state.commit_history_count = history.entry_count;
        }
        let outcome = self
            .finish_durable_commit(state, commit, counter_anchor, effects, None)
            .await;
        // An error above poisoned the handle itself, with the first cause.
        publish.disarm();
        outcome
    }

    pub(super) fn rekey_header_fields(
        &self,
        state: &WriterState,
        mk_epoch: u64,
        seq: u64,
        catalog_root_page_id: u64,
        next_page_id: u64,
    ) -> Result<MainDbHeaderFields> {
        let journal = state.pending_apply_journal_id;
        let journal_page_id = u64::from_le_bytes(
            journal[..8]
                .try_into()
                .map_err(|_| PagedbError::arithmetic_overflow("apply journal page id"))?,
        );
        let journal_version = u64::from_le_bytes(
            journal[8..]
                .try_into()
                .map_err(|_| PagedbError::arithmetic_overflow("apply journal version"))?,
        );
        Ok(MainDbHeaderFields {
            format_version: self.format_version,
            cipher_id: self.cipher_id.as_byte(),
            page_size_log2: super::super::util::page_size_log2(self.page_size)?,
            flags: self.header_flags,
            file_id: self.file_id,
            kek_salt: self.kek_salt,
            mk_epoch,
            seq,
            active_root_page_id: state.root_page_id,
            active_root_txn_id: state.latest_commit_id,
            counter_anchor: self.pager.pending_anchor(),
            commit_id: crate::CommitId(state.latest_commit_id),
            free_list_root: encode_free_list_root(state.free_list_root_page_id),
            catalog_root: encode_root_ref(catalog_root_page_id, state.catalog_root_txn_id),
            apply_journal_root_page_id: journal_page_id,
            apply_journal_root_version: journal_version,
            commit_history_root_page_id: state.commit_history_root_page_id,
            commit_history_root_version: state.commit_history_root_version,
            restore_mode: state.restore_mode,
            next_page_id,
            commit_retain_policy_tag: state.commit_retain_policy_tag,
            commit_retain_policy_value: state.commit_retain_policy_value,
            realm_id: self.realm_id,
        })
    }
}

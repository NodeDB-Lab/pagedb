//! Secure delete for the live `main.db` before a whole-file replacement.
//!
//! Compaction and rekey build a replacement `main.db` and rename it over the
//! live file. The filesystem then releases the old file without overwriting
//! it. Every free page that nothing can read is blanked in place first, so the
//! released file holds no freed bytes that a commit had not yet blanked.

use crate::Result;
use crate::pager::freelist::{CHAIN_METADATA_CID, ChainWalk};
use crate::vfs::Vfs;

use super::core::{Db, WriterState};

impl<V: Vfs + Clone> Db<V> {
    /// Blank, in the live `main.db`, every free page below the reclamation
    /// floor that can still hold old bytes. Returns the number of pages blanked.
    ///
    /// Does nothing unless `secure_delete` is on. The caller holds the writer
    /// lock, so no commit runs meanwhile. A blanked page is free under the
    /// durable header and below the floor, so no reader or retained history
    /// root reaches it. A commit hosts its rewritten chain on such pages on the
    /// same proof. A crash part-way leaves a valid store whose free pages are
    /// partly blank.
    ///
    /// The chain is not rewritten, so its entries keep their tags. Every page is
    /// flushed before this returns, so the caller's own writes start from a
    /// clean dirty set.
    pub(crate) async fn blank_free_pages_in_place(&self, state: &WriterState) -> Result<u64> {
        if !self.pager.secure_delete() || state.free_list_root_page_id == 0 {
            return Ok(0);
        }
        let floor = self.reclamation_floor(state).await?;
        let mut walk = ChainWalk::new(state.free_list_root_page_id);
        let mut batch: Vec<u64> = Vec::new();
        let mut blanked: u64 = 0;
        while walk.advance(&self.pager, self.realm_id).await?.is_some() {
            batch.clear();
            batch.extend(
                walk.entries()
                    .iter()
                    .filter(|(freed_at, _)| *freed_at != CHAIN_METADATA_CID && *freed_at < floor)
                    .map(|(_, page_id)| *page_id),
            );
            self.pager
                .write_blank_free_pages(&batch, self.realm_id, None)
                .await?;
            blanked = blanked.saturating_add(batch.len() as u64);
        }
        self.pager.flush_main(self.realm_id).await?;
        Ok(blanked)
    }
}

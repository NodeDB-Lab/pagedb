//! A reader's slot in the reader table.
//!
//! An observer claims a slot before it reads the header, marks it pending,
//! and records its commit once the open has chosen it. A writer that sees the
//! pending mark reuses no free page. A writer that read the table before the
//! mark landed had already chosen its reusable pages. Those carry a freeing
//! commit at or below the latest commit at its begin, and the observer reads a
//! header at least that recent. Its snapshot therefore names none of them.

use tokio::sync::Mutex as AsyncMutex;

use crate::errors::PagedbError;
use crate::vfs::types::OpenMode;
use crate::vfs::{Vfs, write_all_at};
use crate::{CommitId, Result};

use super::layout::{
    READER_TABLE_DIR, READER_TABLE_PATH, SLOT_COUNT, SlotRecord, slot_lock_path, slot_offset,
};

/// One held slot. Dropping it releases the slot lock, which frees the slot.
///
/// The record keeps its last value after the drop. A writer ignores the
/// record of a slot whose lock nobody holds, and clears it.
pub(crate) struct ReaderPin<V: Vfs> {
    _lock: V::LockHandle,
    table: AsyncMutex<V::File>,
    index: u32,
}

impl<V: Vfs> ReaderPin<V> {
    /// Claim the lowest free slot and mark it pending.
    ///
    /// Returns [`PagedbError::ReaderTableFull`] when every slot lock is held.
    /// Creates the table and the slot lock file when they are missing.
    pub(crate) async fn claim(vfs: &V) -> Result<Self> {
        vfs.mkdir_all(READER_TABLE_DIR).await?;
        let table = vfs.open(READER_TABLE_PATH, OpenMode::CreateOrOpen).await?;
        for index in 0..SLOT_COUNT {
            match vfs.lock_exclusive(&slot_lock_path(index)).await {
                Ok(lock) => {
                    let pin = Self {
                        _lock: lock,
                        table: AsyncMutex::new(table),
                        index,
                    };
                    pin.write(SlotRecord::Pending).await?;
                    return Ok(pin);
                }
                Err(PagedbError::AlreadyLocked) => {}
                Err(error) => return Err(error),
            }
        }
        Err(PagedbError::reader_table_full(SLOT_COUNT))
    }

    /// Record the commit this reader reads. From here on a writer reuses no
    /// page that commit can reach.
    pub(crate) async fn publish(&self, commit: CommitId) -> Result<()> {
        self.write(SlotRecord::Pinned(commit.0)).await
    }

    /// The slot this pin holds.
    #[cfg(test)]
    pub(crate) fn index(&self) -> u32 {
        self.index
    }

    async fn write(&self, record: SlotRecord) -> Result<()> {
        let mut table = self.table.lock().await;
        write_all_at(&mut *table, slot_offset(self.index), &record.encode()).await
    }
}

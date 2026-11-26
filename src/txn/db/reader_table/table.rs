//! The writer's view of the reader table.

use tokio::sync::Mutex as AsyncMutex;

use crate::Result;
use crate::errors::PagedbError;
use crate::vfs::types::OpenMode;
use crate::vfs::{Vfs, VfsFile, read_exact_at, write_all_at};

use super::layout::{
    READER_TABLE_DIR, READER_TABLE_PATH, SLOT_COUNT, SlotRecord, TABLE_LEN, slot_lock_path,
    slot_offset, slot_start,
};

/// The table a writer scans for pins that readers outside its `Db` hold.
pub(crate) struct ReaderTable<V: Vfs> {
    table: AsyncMutex<V::File>,
}

impl<V: Vfs> ReaderTable<V> {
    /// Open the table, and create it with every slot lock file when it is
    /// missing or short. An observer open then finds every file in place.
    pub(crate) async fn prepare(vfs: &V) -> Result<Self> {
        vfs.mkdir_all(READER_TABLE_DIR).await?;
        let mut table = vfs.open(READER_TABLE_PATH, OpenMode::CreateOrOpen).await?;
        let table_len = TABLE_LEN as u64;
        if table.len().await? < table_len {
            // Extending writes zeros, and a zeroed record reads as free.
            table.set_len(table_len).await?;
            for index in 0..SLOT_COUNT {
                // Taking a slot lock creates its file. A held lock already has one.
                match vfs.lock_exclusive(&slot_lock_path(index)).await {
                    Ok(lock) => drop(lock),
                    Err(PagedbError::AlreadyLocked) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(Self {
            table: AsyncMutex::new(table),
        })
    }

    /// The oldest commit a live slot pins, or `None` when no slot is live.
    ///
    /// A pending or torn slot pins commit 0, which holds back every free page.
    /// A slot whose lock nobody holds belongs to a reader that dropped or
    /// died. Its record is cleared while the scan holds that lock, so no
    /// reader can claim the slot in between.
    pub(crate) async fn oldest_pin(&self, vfs: &V) -> Result<Option<u64>> {
        let mut table = self.table.lock().await;
        let mut records = [0u8; TABLE_LEN];
        let present = usize::try_from(table.len().await?)
            .unwrap_or(usize::MAX)
            .min(TABLE_LEN);
        read_exact_at(&mut *table, 0, &mut records[..present]).await?;
        let mut oldest: Option<u64> = None;
        for index in 0..SLOT_COUNT {
            let record = SlotRecord::decode(&records[slot_start(index)..]);
            let Some(floor) = record.floor() else {
                continue;
            };
            match vfs.lock_exclusive(&slot_lock_path(index)).await {
                Ok(lock) => {
                    write_all_at(&mut *table, slot_offset(index), &SlotRecord::Free.encode())
                        .await?;
                    drop(lock);
                }
                Err(PagedbError::AlreadyLocked) => {
                    oldest = Some(oldest.map_or(floor, |pin| pin.min(floor)));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(oldest)
    }
}

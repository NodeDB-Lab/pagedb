//! Pins from every reader of the store: this handle's tracked readers and the
//! reader table's live slots.

use crate::Result;
use crate::vfs::Vfs;

use super::core::Db;
use super::reader_table::{ReaderTable, ReaderTableRole};

impl<V: Vfs + Clone> Db<V> {
    /// Make this handle the writer that scans the store's reader table.
    ///
    /// Every open that takes the writer sentinel calls this. It creates the
    /// table and its slot lock files when they are missing.
    pub(crate) async fn join_reader_table_as_writer(&mut self) -> Result<()> {
        self.reader_table = ReaderTableRole::Writer(ReaderTable::prepare(&*self.vfs).await?);
        Ok(())
    }

    /// The oldest commit this handle's tracked readers pin.
    pub(crate) fn oldest_tracked_pin(&self) -> Option<u64> {
        self.tracked_readers
            .lock()
            .iter()
            .map(|reader| reader.commit_id.0)
            .min()
    }

    /// The oldest commit a reader outside this handle pins: an observer in
    /// this process or another. `None` when no slot is live.
    pub(crate) async fn oldest_external_pin(&self) -> Result<Option<u64>> {
        self.reader_table.oldest_external_pin(&*self.vfs).await
    }

    /// The oldest commit any reader of the store pins.
    pub(crate) async fn oldest_store_pin(&self) -> Result<Option<u64>> {
        let tracked = self.oldest_tracked_pin();
        let external = self.oldest_external_pin().await?;
        Ok(match (tracked, external) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (pin, None) | (None, pin) => pin,
        })
    }
}

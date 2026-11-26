//! The part a `Db` handle plays in the reader table.

use crate::Result;
use crate::vfs::Vfs;

use super::pin::ReaderPin;
use super::table::ReaderTable;

/// How a handle takes part in the reader table.
pub(crate) enum ReaderTableRole<V: Vfs> {
    /// The handle neither pins nor scans. A `ReadOnly` handle shares its store
    /// with no writer. A test handle opened without a sentinel has no table.
    Detached,
    /// A writer: it scans the table before it reuses or wipes storage.
    Writer(ReaderTable<V>),
    /// An observer: it holds one slot, pinned at its commit, for its life.
    Observer(ReaderPin<V>),
}

impl<V: Vfs> ReaderTableRole<V> {
    /// The oldest commit that a reader outside this handle pins. `None` when
    /// no slot is live or the handle does not scan.
    pub(crate) async fn oldest_external_pin(&self, vfs: &V) -> Result<Option<u64>> {
        match self {
            Self::Writer(table) => table.oldest_pin(vfs).await,
            Self::Detached | Self::Observer(_) => Ok(None),
        }
    }
}

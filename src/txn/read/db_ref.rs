//! The handle a read transaction keeps to its database.

use std::ops::Deref;
use std::sync::Arc;

use crate::txn::db::Db;
use crate::vfs::Vfs;

/// A borrowed or shared reference to an open [`Db`].
///
/// A borrowed reader lives inside the borrow of its `Db`. An owned reader
/// holds an `Arc` and can move into a spawned task.
pub(crate) enum DbRef<'db, V: Vfs + Clone> {
    Borrowed(&'db Db<V>),
    Owned(Arc<Db<V>>),
}

impl<V: Vfs + Clone> Deref for DbRef<'_, V> {
    type Target = Db<V>;

    fn deref(&self) -> &Db<V> {
        match self {
            Self::Borrowed(db) => db,
            Self::Owned(db) => db,
        }
    }
}

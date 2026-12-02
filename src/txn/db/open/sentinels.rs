//! Sentinel-lock acquisition for each open mode.

use crate::Result;
use crate::errors::PagedbError;
use crate::vfs::Vfs;
use crate::vfs::types::OpenMode;

use super::super::super::mode::{FROZEN_READERS_LOCK_PATH, OBSERVERS_LOCK_PATH, WRITER_LOCK_PATH};
use super::modes::{DbModeCapabilities, LongLivedLock};

pub(in crate::txn::db) async fn main_db_exists<V: Vfs>(vfs: &V) -> Result<bool> {
    file_exists(vfs, "/main.db").await
}

async fn file_exists<V: Vfs>(vfs: &V, path: &str) -> Result<bool> {
    match vfs.open(path, OpenMode::Read).await {
        Ok(file) => {
            drop(file);
            Ok(true)
        }
        Err(PagedbError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether locking `path` leaves the store unchanged. Only a filesystem VFS
/// backs a lock with a file. On such a VFS the sentinel file must exist.
pub(super) async fn sentinel_present<V: Vfs>(vfs: &V, path: &str) -> Result<bool> {
    if vfs.root_path().is_none() {
        return Ok(true);
    }
    file_exists(vfs, path).await
}

pub(super) async fn acquire_interlocking_mode_lock<V: Vfs>(
    vfs: &V,
    capabilities: DbModeCapabilities,
    locks: &mut Vec<V::LockHandle>,
) -> Result<()> {
    match capabilities.long_lived_lock() {
        LongLivedLock::Writer => {
            let frozen_probe =
                vfs.lock_exclusive(FROZEN_READERS_LOCK_PATH)
                    .await
                    .map_err(|error| {
                        map_lock_contention(error, || {
                            crate::diag::lock_rejected(
                                "writer",
                                FROZEN_READERS_LOCK_PATH,
                                "readers_present",
                            );
                            PagedbError::ReadersPresent
                        })
                    })?;
            drop(frozen_probe);
            acquire_long_lived_lock(vfs, LongLivedLock::Writer, locks).await
        }
        LongLivedLock::FrozenReader => {
            let writer_probe = vfs
                .lock_exclusive(WRITER_LOCK_PATH)
                .await
                .map_err(|error| {
                    map_lock_contention(error, || {
                        crate::diag::lock_rejected(
                            "frozen_reader",
                            WRITER_LOCK_PATH,
                            "writer_present",
                        );
                        PagedbError::WriterPresent
                    })
                })?;
            drop(writer_probe);
            acquire_long_lived_lock(vfs, LongLivedLock::FrozenReader, locks).await
        }
        LongLivedLock::Observer => {
            if sentinel_present(vfs, OBSERVERS_LOCK_PATH).await? {
                acquire_long_lived_lock(vfs, LongLivedLock::Observer, locks).await
            } else {
                Ok(())
            }
        }
    }
}

async fn acquire_long_lived_lock<V: Vfs>(
    vfs: &V,
    lock: LongLivedLock,
    locks: &mut Vec<V::LockHandle>,
) -> Result<()> {
    let handle = match lock {
        LongLivedLock::Writer => vfs
            .lock_exclusive(WRITER_LOCK_PATH)
            .await
            .map_err(|error| {
                map_lock_contention(error, || {
                    crate::diag::lock_rejected("writer", WRITER_LOCK_PATH, "already_open");
                    PagedbError::AlreadyOpen
                })
            })?,
        LongLivedLock::FrozenReader => {
            vfs.lock_shared(FROZEN_READERS_LOCK_PATH)
                .await
                .map_err(|error| {
                    map_lock_contention(error, || {
                        crate::diag::lock_rejected(
                            "frozen_reader",
                            FROZEN_READERS_LOCK_PATH,
                            "already_locked",
                        );
                        PagedbError::AlreadyLocked
                    })
                })?
        }
        LongLivedLock::Observer => vfs
            .lock_shared(OBSERVERS_LOCK_PATH)
            .await
            .map_err(|error| {
                map_lock_contention(error, || {
                    crate::diag::lock_rejected("observer", OBSERVERS_LOCK_PATH, "already_locked");
                    PagedbError::AlreadyLocked
                })
            })?,
    };
    locks.push(handle);
    Ok(())
}

pub(super) fn map_lock_contention(
    error: PagedbError,
    on_contention: impl FnOnce() -> PagedbError,
) -> PagedbError {
    if matches!(error, PagedbError::AlreadyLocked) {
        on_contention()
    } else {
        error
    }
}

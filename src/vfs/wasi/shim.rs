//! Placeholder compiled on every target except `target_os = "wasi"`.

use crate::Result;
use crate::errors::PagedbError;
use crate::vfs::traits::{Vfs, VfsFile};
use crate::vfs::types::{OpenMode, ReadReq, WriteReq};

/// Placeholder compiled on non-WASI targets. Every method returns
/// [`PagedbError::Unsupported`]; the constructor does too.
pub struct WasiVfs {
    _private: (),
}

impl WasiVfs {
    /// Always returns `Err(PagedbError::Unsupported)` on non-WASI targets.
    pub fn new() -> Result<Self> {
        Err(PagedbError::Unsupported)
    }
}

pub struct WasiFileShim;

// The non-WASI shim preserves the async VFS surface while refusing every
// operation immediately.
#[allow(clippy::unused_async_trait_impl)]
impl VfsFile for WasiFileShim {
    async fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize> {
        Err(PagedbError::Unsupported)
    }
    async fn read_at_vectored(&self, _reqs: &mut [ReadReq<'_>]) -> Result<()> {
        Err(PagedbError::Unsupported)
    }
    async fn write_at(&mut self, _offset: u64, _buf: &[u8]) -> Result<usize> {
        Err(PagedbError::Unsupported)
    }
    async fn write_at_vectored(&mut self, _reqs: &[WriteReq<'_>]) -> Result<()> {
        Err(PagedbError::Unsupported)
    }
    async fn sync(&mut self) -> Result<()> {
        Err(PagedbError::Unsupported)
    }
    async fn truncate(&mut self, _len: u64) -> Result<()> {
        Err(PagedbError::Unsupported)
    }
    async fn len(&self) -> Result<u64> {
        Err(PagedbError::Unsupported)
    }
    async fn is_empty(&self) -> Result<bool> {
        Err(PagedbError::Unsupported)
    }
    fn supports_direct_io(&self) -> bool {
        false
    }
}

/// Unreachable lock handle for the non-WASI shim.
pub struct WasiLockHandleShim(());

#[allow(clippy::unused_async_trait_impl)]
impl Vfs for WasiVfs {
    type File = WasiFileShim;
    type LockHandle = WasiLockHandleShim;

    async fn open(&self, _path: &str, _mode: OpenMode) -> Result<Self::File> {
        Err(PagedbError::Unsupported)
    }
    async fn remove(&self, _path: &str) -> Result<()> {
        Err(PagedbError::Unsupported)
    }
    async fn rename(&self, _from: &str, _to: &str) -> Result<()> {
        Err(PagedbError::Unsupported)
    }
    async fn list_dir(&self, _path: &str) -> Result<Vec<String>> {
        Err(PagedbError::Unsupported)
    }
    async fn mkdir_all(&self, _path: &str) -> Result<()> {
        Err(PagedbError::Unsupported)
    }
    async fn sync_dir(&self, _path: &str) -> Result<()> {
        Err(PagedbError::Unsupported)
    }
    async fn lock_exclusive(&self, _path: &str) -> Result<Self::LockHandle> {
        Err(PagedbError::Unsupported)
    }
    async fn lock_shared(&self, _path: &str) -> Result<Self::LockHandle> {
        Err(PagedbError::Unsupported)
    }
}

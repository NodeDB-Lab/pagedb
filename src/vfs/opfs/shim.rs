//! Placeholder compiled unless the target is `wasm32` with the `opfs` feature.

use std::future::{Future, ready};

use crate::Result;
use crate::errors::PagedbError;
use crate::vfs::traits::{Vfs, VfsFile};
use crate::vfs::types::{OpenMode, ReadReq, WriteReq};

/// Placeholder that returns [`PagedbError::Unsupported`] for every call.
/// Compiled on non-`wasm32` targets or when the `opfs` feature is absent.
pub struct OpfsVfs {
    _private: (),
}

impl OpfsVfs {
    /// Always returns `Err(PagedbError::Unsupported)`.
    pub fn new(_worker_url: &str) -> Result<Self> {
        Err(PagedbError::Unsupported)
    }

    /// Always returns `Err(PagedbError::Unsupported)`.
    pub fn with_root(_worker_url: &str, _root: &str) -> Result<Self> {
        Err(PagedbError::Unsupported)
    }
}

pub struct OpfsFileShim;

// The native shim preserves the async VFS surface while refusing every
// operation immediately.
impl VfsFile for OpfsFileShim {
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> impl Future<Output = Result<usize>> + Send {
        unsupported()
    }
    fn read_at_vectored(
        &self,
        _reqs: &mut [ReadReq<'_>],
    ) -> impl Future<Output = Result<()>> + Send {
        unsupported()
    }
    fn write_at(
        &mut self,
        _offset: u64,
        _buf: &[u8],
    ) -> impl Future<Output = Result<usize>> + Send {
        unsupported()
    }
    fn write_at_vectored(
        &mut self,
        _reqs: &[WriteReq<'_>],
    ) -> impl Future<Output = Result<()>> + Send {
        unsupported()
    }
    fn sync(&mut self) -> impl Future<Output = Result<()>> + Send {
        unsupported()
    }
    fn truncate(&mut self, _len: u64) -> impl Future<Output = Result<()>> + Send {
        unsupported()
    }
    fn len(&self) -> impl Future<Output = Result<u64>> + Send {
        unsupported()
    }
    fn is_empty(&self) -> impl Future<Output = Result<bool>> + Send {
        unsupported()
    }
    fn supports_direct_io(&self) -> bool {
        false
    }
}

/// A ready future that refuses the operation.
fn unsupported<T: Send>() -> std::future::Ready<Result<T>> {
    ready(Err(PagedbError::Unsupported))
}

/// Unreachable lock handle for the native shim.
pub struct OpfsLockHandleShim(());

impl Vfs for OpfsVfs {
    type File = OpfsFileShim;
    type LockHandle = OpfsLockHandleShim;

    fn open(
        &self,
        _path: &str,
        _mode: OpenMode,
    ) -> impl Future<Output = Result<Self::File>> + Send {
        unsupported()
    }
    fn remove(&self, _path: &str) -> impl Future<Output = Result<()>> + Send {
        unsupported()
    }
    fn rename(&self, _from: &str, _to: &str) -> impl Future<Output = Result<()>> + Send {
        unsupported()
    }
    fn list_dir(&self, _path: &str) -> impl Future<Output = Result<Vec<String>>> + Send {
        unsupported()
    }
    fn mkdir_all(&self, _path: &str) -> impl Future<Output = Result<()>> + Send {
        unsupported()
    }
    fn sync_dir(&self, _path: &str) -> impl Future<Output = Result<()>> + Send {
        unsupported()
    }
    fn lock_exclusive(&self, _path: &str) -> impl Future<Output = Result<Self::LockHandle>> + Send {
        unsupported()
    }
    fn lock_shared(&self, _path: &str) -> impl Future<Output = Result<Self::LockHandle>> + Send {
        unsupported()
    }
}

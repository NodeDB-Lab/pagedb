//! Removing a file, with an optional overwrite of its bytes first.

use crate::Result;
use crate::errors::PagedbError;

use super::traits::{Vfs, VfsFile, write_all_at};
use super::types::OpenMode;

/// Bytes written per zero-fill call.
const ZERO_FILL_CHUNK: usize = 64 * 1024;

/// How a removed file's bytes are treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileRemoval {
    /// Unlink the file and leave its blocks to the filesystem.
    Unlink,
    /// Overwrite every byte with zeros, sync, then unlink.
    ZeroFillThenUnlink,
}

impl FileRemoval {
    /// The removal the `secure_delete` open option selects.
    #[must_use]
    pub(crate) const fn for_secure_delete(secure_delete: bool) -> Self {
        if secure_delete {
            Self::ZeroFillThenUnlink
        } else {
            Self::Unlink
        }
    }
}

/// Remove `path` as `removal` selects.
///
/// The zero fill is synced before the unlink. A crash between the two leaves
/// a zeroed file at `path`, which the caller's own crash cleanup removes.
pub(crate) async fn remove_file<V: Vfs>(vfs: &V, path: &str, removal: FileRemoval) -> Result<()> {
    if removal == FileRemoval::ZeroFillThenUnlink {
        zero_fill(vfs, path).await?;
    }
    vfs.remove(path).await
}

/// Remove `path` as `removal` selects, treating a file that is already gone
/// as removed. Used for scratch files, where absence counts as success.
pub(crate) async fn remove_file_if_present<V: Vfs>(
    vfs: &V,
    path: &str,
    removal: FileRemoval,
) -> Result<()> {
    match remove_file(vfs, path, removal).await {
        Ok(()) => Ok(()),
        Err(PagedbError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Overwrite every byte of `path` with zeros and sync it. The handle closes
/// before this returns, so a later unlink does not race an open handle.
async fn zero_fill<V: Vfs>(vfs: &V, path: &str) -> Result<()> {
    let mut file = vfs.open(path, OpenMode::ReadWrite).await?;
    let len = file.len().await?;
    let zeros = vec![0u8; ZERO_FILL_CHUNK];
    let chunk = u64::try_from(ZERO_FILL_CHUNK)
        .map_err(|_| PagedbError::arithmetic_overflow("zero-fill chunk length"))?;
    let mut offset = 0u64;
    while offset < len {
        let step = (len - offset).min(chunk);
        let step_len = usize::try_from(step)
            .map_err(|_| PagedbError::arithmetic_overflow("zero-fill step length"))?;
        write_all_at(&mut file, offset, &zeros[..step_len]).await?;
        offset += step;
    }
    file.sync().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::memory::MemVfs;

    async fn write_file(vfs: &MemVfs, path: &str, bytes: &[u8]) {
        let mut file = vfs.open(path, OpenMode::CreateNew).await.unwrap();
        write_all_at(&mut file, 0, bytes).await.unwrap();
        file.sync().await.unwrap();
    }

    async fn read_all(file: &<MemVfs as Vfs>::File) -> Vec<u8> {
        let len = usize::try_from(file.len().await.unwrap()).unwrap();
        let mut buf = vec![0u8; len];
        let read = file.read_at(0, &mut buf).await.unwrap();
        assert_eq!(read, len);
        buf
    }

    #[tokio::test(flavor = "current_thread")]
    async fn zero_fill_overwrites_every_byte_before_unlink() {
        let vfs = MemVfs::new();
        let bytes: Vec<u8> = (0..ZERO_FILL_CHUNK * 2 + 17)
            .map(|i| u8::try_from(i % 251).unwrap() | 1)
            .collect();
        write_file(&vfs, "victim", &bytes).await;
        // A held handle keeps the inode, so it shows what the unlink released.
        let held = vfs.open("victim", OpenMode::Read).await.unwrap();

        remove_file(&vfs, "victim", FileRemoval::ZeroFillThenUnlink)
            .await
            .unwrap();

        assert!(vfs.open("victim", OpenMode::Read).await.is_err());
        let released = read_all(&held).await;
        assert_eq!(released.len(), bytes.len());
        assert!(released.iter().all(|&b| b == 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn plain_unlink_leaves_the_bytes_to_the_filesystem() {
        let vfs = MemVfs::new();
        write_file(&vfs, "victim", b"marker-bytes").await;
        let held = vfs.open("victim", OpenMode::Read).await.unwrap();

        remove_file(&vfs, "victim", FileRemoval::Unlink)
            .await
            .unwrap();

        assert!(vfs.open("victim", OpenMode::Read).await.is_err());
        assert_eq!(read_all(&held).await, b"marker-bytes");
    }
}

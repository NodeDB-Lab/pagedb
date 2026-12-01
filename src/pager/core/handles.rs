//! File handle cache and its generation counter.

use std::sync::Arc;
use std::sync::atomic::Ordering as AtomOrd;

use tokio::sync::Mutex as AsyncMutex;

use super::pager::Pager;
use crate::Result;
use crate::pager::cache::FileKey;
use crate::vfs::Vfs;
use crate::vfs::types::OpenMode;

/// Cached open file handle paired with its last durably synced byte length.
pub(super) struct CachedFile<F> {
    pub(super) file: F,
    /// Largest file size known to have been durably synced (or observed before
    /// any unsynced write through this handle). `None` until the first flush
    /// through this handle queries `file.len()`.
    pub(super) synced_len: Option<u64>,
}

impl<F> CachedFile<F> {
    pub(super) fn new(file: F) -> Self {
        Self {
            file,
            synced_len: None,
        }
    }
}

impl<V: Vfs> Pager<V> {
    /// Enable persistent writes after a frozen read-only handle transitions
    /// to Follower mode. Cached read-only file handles are discarded so later
    /// pager operations reopen them with read/write access.
    pub(crate) async fn enable_write_access(&self) {
        self.read_only.store(false, AtomOrd::SeqCst);
        let mut files = self.files.lock().await;
        self.handle_generation.fetch_add(1, AtomOrd::SeqCst);
        files.clear();
    }

    /// Close the cached main.db file handle. The next access reopens the file.
    /// An atomic rename over main.db requires this close. Closing first lets the
    /// rename replace the file on platforms that reject replacing an open file
    /// (Windows). Reopening afterwards picks up the new inode (Unix).
    ///
    /// Each close bumps the handle generation. A swap closes twice. The close
    /// before the rename releases the file. The close after it drops any handle
    /// a read reopened in between. The generation then stops a read that fetched
    /// from the old inode from caching its handle or its page.
    ///
    /// The closed handle is kept as a weak reference. An in-flight read that
    /// took it before the close keeps it alive until that read returns.
    pub async fn close_main_handle(&self) {
        let mut files = self.files.lock().await;
        self.handle_generation.fetch_add(1, AtomOrd::SeqCst);
        if let Some(handle) = files.remove(&FileKey::Main) {
            let mut retired = self.retired_main_handles.lock();
            retired.retain(|weak| weak.strong_count() > 0);
            retired.push(Arc::downgrade(&handle));
        }
    }

    /// Whether every main handle closed so far is released, so no read in
    /// flight can still read a file those handles opened.
    pub(crate) fn closed_main_handles_released(&self) -> bool {
        let mut retired = self.retired_main_handles.lock();
        retired.retain(|weak| weak.strong_count() > 0);
        retired.is_empty()
    }

    /// Make `file` the cached `main.db` handle, so every read binds that file.
    ///
    /// An observer passes the handle it read the header through. A later
    /// rename over `main.db` then leaves its reads on the image its header
    /// describes.
    pub(crate) async fn adopt_main_handle(&self, file: V::File) {
        let mut files = self.files.lock().await;
        files.insert(
            FileKey::Main,
            Arc::new(AsyncMutex::new(CachedFile::new(file))),
        );
    }

    /// The cached handle for `file`, opening and caching one on a miss.
    ///
    /// An open that overlaps a handle invalidation can bind the replaced file.
    /// That handle is discarded and the open runs again.
    pub(super) async fn open_file_handle(
        &self,
        file: FileKey,
    ) -> Result<Arc<AsyncMutex<CachedFile<V::File>>>> {
        let path = match file {
            FileKey::Main => self.cfg.main_db_path.clone(),
            FileKey::ApplyJournal(id) => {
                format!("applyjournal/{}", crate::hex::to_hex_lower(&id))
            }
        };
        loop {
            let generation = {
                let files = self.files.lock().await;
                if let Some(handle) = files.get(&file) {
                    return Ok(handle.clone());
                }
                self.handle_generation.load(AtomOrd::SeqCst)
            };
            let mode = if self.read_only.load(AtomOrd::SeqCst) {
                OpenMode::Read
            } else {
                OpenMode::CreateOrOpen
            };
            let opened = Arc::new(AsyncMutex::new(CachedFile::new(
                self.vfs.open(&path, mode).await?,
            )));
            let mut files = self.files.lock().await;
            if self.handle_generation.load(AtomOrd::SeqCst) != generation {
                continue;
            }
            if let Some(handle) = files.get(&file) {
                return Ok(handle.clone());
            }
            files.insert(file, opened.clone());
            return Ok(opened);
        }
    }
}

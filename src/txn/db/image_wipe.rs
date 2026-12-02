//! Wiping the `main.db` image that a rename replaces, when secure delete is on.
//!
//! Compaction, rekey, incremental apply, and `rekey_into_writer` publish a new
//! image by renaming it over `main.db`. The filesystem then releases the old
//! file without writing it. The wipe runs in three steps:
//! 1. Before the rename, the live `main.db` gets a second name,
//!    `main.db.wipe.<slot>`, and the directory is synced. That name is the
//!    durable record of the pending wipe.
//! 2. The rename replaces `main.db`. The old image keeps its bytes under the
//!    second name.
//! 3. Once no read in flight holds a handle to the old image, the second name
//!    is zero-filled, synced, and unlinked.
//!
//! Every read of `main.db` goes through the pager by path. A pinned `ReadTxn`
//! holds no file handle between page reads, so after the swap only a read
//! already in flight can reach the old image. The pager tracks those handles.
//!
//! An observer is the exception. It keeps the handle its header came from, so
//! it reads the old image for its whole life. A live slot in the reader table
//! therefore holds every pending wipe back.
//!
//! A crash leaves the second name behind. Open resolves it. If its header pages
//! equal those of `main.db`, the rename never happened, so it is the live file
//! and only the name goes. Otherwise it is a replaced image and is wiped. Every
//! swap writes a header with a new sequence number, so a replaced image never
//! matches the live header pages.

use crate::Result;
use crate::errors::PagedbError;
use crate::vfs::types::OpenMode;
use crate::vfs::{FileRemoval, Vfs, VfsFile, remove_file};

use super::core::Db;

/// Second names one store can hold at once. More than one is pending only
/// while reads in flight still hold an older replaced image.
const WIPE_SLOTS: u64 = 8;

/// Executor yields a wipe waits for reads in flight to release the old image.
const RELEASE_YIELDS: u32 = 256;

/// Header pages compared to tell the live file from a replaced image.
const HEADER_PAGES: usize = 2;

/// A second name for the live `main.db`, made before a rename replaces it.
///
/// Dropping it without a finish or a discard leaves the name on disk. The next
/// resolve then tells from the header pages whether the rename happened.
#[must_use]
pub(crate) struct StagedImageWipe {
    path: String,
}

impl<V: Vfs + Clone> Db<V> {
    fn image_wipe_path(&self, slot: u64) -> String {
        format!("{}.wipe.{slot}", self.main_db_path)
    }

    /// Give the live `main.db` a second name before a rename replaces it.
    ///
    /// Returns `None` when secure delete is off. Returns `None` with a warning
    /// when the backend or filesystem has no hard links, such as OPFS. The rename then
    /// releases the old image unwiped. Returns `ReadersPresent` when every slot
    /// still holds an image that reads in flight can reach. Retry once they
    /// finish.
    ///
    /// The caller holds the writer lock from this call through the rename.
    pub(crate) async fn stage_replaced_image_wipe(&self) -> Result<Option<StagedImageWipe>> {
        if !self.pager.secure_delete() {
            return Ok(None);
        }
        self.resolve_pending_image_wipes().await?;
        for slot in 0..WIPE_SLOTS {
            let path = self.image_wipe_path(slot);
            match self.vfs.hard_link(&self.main_db_path, &path).await {
                Ok(()) => {
                    self.vfs.sync_dir(self.main_db_parent_dir()).await?;
                    return Ok(Some(StagedImageWipe { path }));
                }
                Err(PagedbError::Io(error))
                    if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) if links_unsupported(&error) => {
                    tracing::warn!(
                        main_db = %self.main_db_path,
                        "secure delete: this backend has no hard links, so the replaced \
                         main.db image is released without a wipe"
                    );
                    return Ok(None);
                }
                Err(error) => return Err(error),
            }
        }
        Err(PagedbError::ReadersPresent)
    }

    /// Drop a second name made for a rename that did not happen.
    ///
    /// The name reaches the live file, so only the name goes. An error is
    /// logged, and the next resolve removes the name the same way.
    pub(crate) async fn discard_staged_image_wipe(&self, staged: Option<StagedImageWipe>) {
        let Some(staged) = staged else {
            return;
        };
        if let Err(error) = self.vfs.remove(&staged.path).await {
            tracing::warn!(
                path = %staged.path,
                %error,
                "secure delete: a second name of main.db stayed; the next resolve removes it"
            );
        }
    }

    /// Wipe the image a rename just replaced.
    ///
    /// The caller has renamed over `main.db` and closed the pager's main
    /// handle. The swap is durable here, so an error does not fail it. A wipe
    /// that cannot run yet stays pending under its second name: a read in
    /// flight or a live observer holds the old image. The next `gc_now`, swap,
    /// or open finishes it.
    pub(crate) async fn finish_replaced_image_wipe(&self, staged: Option<StagedImageWipe>) {
        let Some(staged) = staged else {
            return;
        };
        match self.oldest_external_pin().await {
            Ok(None) => {}
            Ok(Some(_)) => {
                tracing::info!(
                    path = %staged.path,
                    "secure delete: an observer reads the replaced main.db image; \
                     the wipe stays pending"
                );
                return;
            }
            Err(error) => {
                tracing::error!(
                    path = %staged.path,
                    %error,
                    "secure delete: the reader table did not read; the wipe stays pending"
                );
                return;
            }
        }
        if !self.wait_for_closed_main_handles().await {
            tracing::info!(
                path = %staged.path,
                "secure delete: a read in flight holds the replaced main.db image; \
                 the wipe stays pending"
            );
            return;
        }
        if let Err(error) = self.wipe_replaced_image(&staged.path).await {
            tracing::error!(
                path = %staged.path,
                %error,
                "secure delete: the replaced main.db image was not wiped; \
                 the next gc_now or open retries it"
            );
        }
    }

    /// Resolve every pending second name of `main.db`.
    ///
    /// Runs at open, in `gc_now`, and before each swap. The caller holds the
    /// writer lock or is opening, so no rename over `main.db` runs meanwhile.
    /// Runs whatever the `secure_delete` option is: a pending wipe is a debt a
    /// secure-delete session left.
    pub(crate) async fn resolve_pending_image_wipes(&self) -> Result<()> {
        let mut pending = Vec::new();
        for slot in 0..WIPE_SLOTS {
            let path = self.image_wipe_path(slot);
            if self.open_if_present(&path).await?.is_some() {
                pending.push(path);
            }
        }
        if pending.is_empty()
            || self.oldest_external_pin().await?.is_some()
            || !self.wait_for_closed_main_handles().await
        {
            return Ok(());
        }
        let live = self.header_pages(&self.main_db_path).await?;
        for path in pending {
            if self.header_pages(&path).await? == live {
                // The rename never happened: this name reaches the live file.
                self.vfs.remove(&path).await?;
                self.vfs.sync_dir(self.main_db_parent_dir()).await?;
            } else {
                self.wipe_replaced_image(&path).await?;
            }
        }
        Ok(())
    }

    async fn wait_for_closed_main_handles(&self) -> bool {
        for _ in 0..RELEASE_YIELDS {
            if self.pager.closed_main_handles_released() {
                return true;
            }
            tokio::task::yield_now().await;
        }
        self.pager.closed_main_handles_released()
    }

    async fn wipe_replaced_image(&self, path: &str) -> Result<()> {
        remove_file(&*self.vfs, path, FileRemoval::ZeroFillThenUnlink).await?;
        self.vfs.sync_dir(self.main_db_parent_dir()).await
    }

    async fn open_if_present(&self, path: &str) -> Result<Option<V::File>> {
        match self.vfs.open(path, OpenMode::Read).await {
            Ok(file) => Ok(Some(file)),
            Err(PagedbError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The first `HEADER_PAGES` pages of the file at `path`, or fewer bytes
    /// when the file is shorter.
    async fn header_pages(&self, path: &str) -> Result<Vec<u8>> {
        let file = self.vfs.open(path, OpenMode::Read).await?;
        let want = self
            .page_size
            .checked_mul(HEADER_PAGES)
            .ok_or_else(|| PagedbError::arithmetic_overflow("header page span"))?;
        let mut bytes = vec![0u8; want];
        let mut filled = 0usize;
        while filled < want {
            let offset = u64::try_from(filled)
                .map_err(|_| PagedbError::arithmetic_overflow("header page offset"))?;
            let read = file.read_at(offset, &mut bytes[filled..]).await?;
            if read == 0 {
                break;
            }
            filled = filled
                .checked_add(read)
                .ok_or_else(|| PagedbError::arithmetic_overflow("header page read"))?;
        }
        bytes.truncate(filled.min(want));
        Ok(bytes)
    }
}

/// Whether `error` says the backend or the filesystem has no hard links.
fn links_unsupported(error: &PagedbError) -> bool {
    match error {
        PagedbError::Unsupported => true,
        PagedbError::Io(io_error) => io_error.kind() == std::io::ErrorKind::Unsupported,
        _ => false,
    }
}

//! Mode policy and public mode constructors.

use crate::crypto::SecretKey;
use crate::errors::PagedbError;
use crate::options::OpenOptions;
use crate::vfs::Vfs;
use crate::vfs::types::OpenMode;
use crate::{RealmId, Result};

use super::super::super::mode::{
    ACQUISITION_LOCK_PATH, DbMode, FROZEN_READERS_LOCK_PATH, OBSERVERS_LOCK_PATH, WRITER_LOCK_PATH,
};
use super::super::core::Db;
use super::super::reader_table::ReaderTableRole;
use super::sentinels::{acquire_interlocking_mode_lock, main_db_exists, sentinel_present};

#[derive(Clone, Copy)]
pub(super) enum PersistentAccess {
    ReadOnly,
    ReadWrite,
}

#[derive(Clone, Copy)]
pub(super) enum RecoveryAuthority {
    VerifyOnly,
    ApplyOnly,
    Standalone,
}

#[derive(Clone, Copy)]
pub(super) enum LongLivedLock {
    Writer,
    FrozenReader,
    Observer,
}

/// The complete authority matrix for a handle mode.
///
/// Both the open flow and every runtime mode gate resolve against this one
/// table, so "which modes may do X" is stated once rather than re-derived by
/// each public method from its own `matches!` on `DbMode`.
#[derive(Clone, Copy)]
pub(crate) struct DbModeCapabilities {
    persistent_access: PersistentAccess,
    recovery_authority: RecoveryAuthority,
    long_lived_lock: LongLivedLock,
    /// Observer retries are a read-path tolerance, not an access authority.
    allows_observer_retry: bool,
}

impl DbModeCapabilities {
    #[must_use]
    pub(in crate::txn::db) const fn bootstraps(self) -> bool {
        matches!(self.recovery_authority, RecoveryAuthority::Standalone)
    }

    #[must_use]
    pub(in crate::txn::db) const fn main_db_open_mode(self) -> OpenMode {
        match self.persistent_access {
            PersistentAccess::ReadOnly => OpenMode::Read,
            PersistentAccess::ReadWrite => OpenMode::ReadWrite,
        }
    }

    #[must_use]
    pub(in crate::txn::db) const fn read_only_file_access(self) -> bool {
        matches!(self.persistent_access, PersistentAccess::ReadOnly)
    }

    /// Write transactions and segment creation: only a full writer may add
    /// user data to the store.
    #[must_use]
    pub(crate) const fn allows_user_writes(self) -> bool {
        matches!(self.recovery_authority, RecoveryAuthority::Standalone)
    }

    /// Whole-store rewrites that publish no new user data but relocate or
    /// re-seal every byte — compaction's dense repack, an online rekey. Same
    /// authority as a user write, stated separately because it is a different
    /// claim: these paths own the allocator and the key epoch, not the data.
    #[must_use]
    pub(crate) const fn allows_store_maintenance(self) -> bool {
        self.runs_standalone_recovery()
    }

    /// Deleting retired segment files and replaying a pending apply journal. A
    /// handle without write access holds no authority over those files.
    #[must_use]
    pub(crate) const fn collects_garbage(self) -> bool {
        matches!(self.persistent_access, PersistentAccess::ReadWrite)
    }

    /// Applying an incremental snapshot. Only an apply-authority handle
    /// carries the base-commit identity a delta reconciles against, and only
    /// it is licensed to install a producer's page space over its own.
    #[must_use]
    pub(crate) const fn applies_incremental_snapshots(self) -> bool {
        matches!(self.recovery_authority, RecoveryAuthority::ApplyOnly)
    }

    /// A handle that takes a producer's pages holds the producer's key and
    /// `file_id`. Its own seals therefore need a nonce prefix of their own.
    #[must_use]
    pub(in crate::txn::db) const fn seals_under_a_local_nonce_prefix(self) -> bool {
        matches!(self.recovery_authority, RecoveryAuthority::ApplyOnly)
    }

    /// Promotion to `Follower`. The promotion trades the frozen-reader
    /// sentinel for the writer sentinel, so only the mode that actually holds
    /// the frozen-reader lock has anything to trade — which is what separates
    /// `ReadOnly` from `Observer` here, since their access and recovery
    /// authority are otherwise identical.
    #[must_use]
    pub(crate) const fn promotes_to_follower(self) -> bool {
        matches!(self.long_lived_lock, LongLivedLock::FrozenReader)
    }

    /// This capability lets the handle fork into an independent Standalone
    /// writer under a fresh identity. The fork replaces `main.db`, so it
    /// takes the writer sentinel with no other frozen reader present. Only a
    /// handle holding the frozen-reader or writer sentinel on a
    /// non-Standalone store can make that trade.
    #[must_use]
    pub(crate) const fn forks_into_writer(self) -> bool {
        matches!(
            self.long_lived_lock,
            LongLivedLock::FrozenReader | LongLivedLock::Writer
        ) && !matches!(self.recovery_authority, RecoveryAuthority::Standalone)
    }

    #[must_use]
    pub(in crate::txn::db) const fn applies_interrupted_apply(self) -> bool {
        matches!(
            self.recovery_authority,
            RecoveryAuthority::ApplyOnly | RecoveryAuthority::Standalone
        )
    }

    #[must_use]
    pub(in crate::txn::db) const fn runs_standalone_recovery(self) -> bool {
        matches!(self.recovery_authority, RecoveryAuthority::Standalone)
    }

    #[must_use]
    pub(in crate::txn::db) const fn rejects_unpromoted_restore(self) -> bool {
        self.runs_standalone_recovery()
    }

    #[must_use]
    pub(super) const fn long_lived_lock(self) -> LongLivedLock {
        self.long_lived_lock
    }

    #[must_use]
    pub(in crate::txn::db) const fn allows_observer_retry(self) -> bool {
        self.allows_observer_retry
    }

    /// Whether the handle reuses storage, and so scans the reader table for
    /// pins that observers hold. Only a writer-sentinel holder does.
    #[must_use]
    pub(in crate::txn::db) const fn scans_reader_table(self) -> bool {
        matches!(self.long_lived_lock, LongLivedLock::Writer)
    }

    /// Whether the handle pins its view in the reader table. An observer
    /// shares the store with a writer, so it does.
    #[must_use]
    pub(in crate::txn::db) const fn pins_in_reader_table(self) -> bool {
        matches!(self.long_lived_lock, LongLivedLock::Observer)
    }

    /// Whether an open may create a missing sentinel file. A filesystem lock
    /// creates its file. An observer writes nothing, and its locks exclude no
    /// other mode, so it locks only the sentinels that already exist.
    #[must_use]
    const fn creates_sentinel_files(self) -> bool {
        !matches!(self.long_lived_lock, LongLivedLock::Observer)
    }
}

impl DbMode {
    #[must_use]
    pub(crate) const fn open_capabilities(self) -> DbModeCapabilities {
        match self {
            Self::Standalone => DbModeCapabilities {
                persistent_access: PersistentAccess::ReadWrite,
                recovery_authority: RecoveryAuthority::Standalone,
                long_lived_lock: LongLivedLock::Writer,
                allows_observer_retry: false,
            },
            Self::Follower => DbModeCapabilities {
                persistent_access: PersistentAccess::ReadWrite,
                recovery_authority: RecoveryAuthority::ApplyOnly,
                long_lived_lock: LongLivedLock::Writer,
                allows_observer_retry: false,
            },
            Self::ReadOnly => DbModeCapabilities {
                persistent_access: PersistentAccess::ReadOnly,
                recovery_authority: RecoveryAuthority::VerifyOnly,
                long_lived_lock: LongLivedLock::FrozenReader,
                allows_observer_retry: false,
            },
            Self::Observer => DbModeCapabilities {
                persistent_access: PersistentAccess::ReadOnly,
                recovery_authority: RecoveryAuthority::VerifyOnly,
                long_lived_lock: LongLivedLock::Observer,
                allows_observer_retry: true,
            },
        }
    }
}

impl<V: Vfs + Clone> Db<V> {
    /// Turn away an operation this handle's mode does not authorize.
    ///
    /// `authorized` is read off the one capability matrix rather than from a
    /// `matches!` at the call site, and `required` is the mode the embedder is
    /// told to reopen or promote into. Every mode gate in the crate goes
    /// through here, so "wrong mode" is a single variant an embedder can match
    /// once instead of six method-specific spellings.
    pub(crate) fn require_mode(
        &self,
        operation: &'static str,
        required: DbMode,
        authorized: impl FnOnce(DbModeCapabilities) -> bool,
    ) -> Result<()> {
        if authorized(self.mode.open_capabilities()) {
            Ok(())
        } else {
            Err(PagedbError::wrong_mode(operation, required, self.mode))
        }
    }

    /// Open a database in Standalone mode, creating it if `vfs` holds none.
    ///
    /// The bootstrap-versus-reopen decision is made here, under the writer
    /// sentinel, from what is actually on disk — so two processes racing a
    /// first open cannot both bootstrap. `options.cipher` selects the cipher
    /// for a store this call creates and is ignored for one it finds.
    ///
    /// With `options.create_if_missing` off, a missing store returns
    /// `PagedbError::NotFound` before any lock, file, or directory exists.
    pub async fn open(
        vfs: V,
        kek: impl Into<SecretKey>,
        page_size: usize,
        realm: RealmId,
        options: OpenOptions,
    ) -> Result<Self> {
        let kek = kek.into();
        let db = Self::open_with_mode(
            vfs,
            kek,
            None,
            page_size,
            realm,
            options,
            DbMode::Standalone,
        )
        .await?;
        // Black box: mark the epoch boundary — freed-page use-after-free
        // surfaces on reopen, so the trail needs to know when one happened.
        crate::diag::reopened(db.latest_commit().0);
        Ok(db)
    }

    /// Open a frozen-snapshot database without write access.
    pub async fn open_read_only(
        vfs: V,
        kek: impl Into<SecretKey>,
        page_size: usize,
        realm: RealmId,
        options: OpenOptions,
    ) -> Result<Self> {
        let kek = kek.into();
        Self::open_with_mode(vfs, kek, None, page_size, realm, options, DbMode::ReadOnly).await
    }

    /// Open a read-only view of a database that a writer can hold open too.
    ///
    /// The view is fixed at open: it reads the commit that was latest then.
    /// A later commit by a writer stays invisible until the store is reopened.
    ///
    /// The handle holds one slot of the store's reader table for its life,
    /// pinned at that commit. Every writer, in this process or another,
    /// reuses no page that commit can reach and wipes no image it reads. A
    /// slot frees when the handle drops or its process exits.
    ///
    /// A read never returns bytes a later commit wrote. A page whose birth
    /// is above the pinned commit returns
    /// [`PagedbError::PageNewerThanSnapshot`]. With the pin in place, only a
    /// historical read can meet it: `begin_read_at` on a commit older than
    /// the view, whose pages the writer's retention no longer keeps.
    ///
    /// The open writes only its slot record in `.readers/table`. It creates
    /// the table and its slot lock file when no writer has created them. It
    /// refuses a missing store with `PagedbError::NotFound` and creates no
    /// sentinel file: on a filesystem VFS it locks only the sentinels already
    /// present. It blocks no writer. With every slot held, it returns
    /// [`PagedbError::ReaderTableFull`].
    pub async fn open_observer(
        vfs: V,
        kek: impl Into<SecretKey>,
        page_size: usize,
        realm: RealmId,
        options: OpenOptions,
    ) -> Result<Self> {
        let kek = kek.into();
        Self::open_with_mode(vfs, kek, None, page_size, realm, options, DbMode::Observer).await
    }

    /// The one path every public open takes. It applies the mode's sentinel,
    /// the missing-store rule, and bootstrap under the acquisition lock. It
    /// then hands off to the shared existing-store opener, which applies the
    /// rest.
    ///
    /// `counterpart_kek` resumes an interrupted KEK-changing rekey. Such an
    /// open never bootstraps: with no store there is no rekey to resume.
    pub(super) async fn open_with_mode(
        vfs: V,
        kek: SecretKey,
        counterpart_kek: Option<SecretKey>,
        page_size: usize,
        realm: RealmId,
        options: OpenOptions,
        mode: DbMode,
    ) -> Result<Self> {
        let capabilities = mode.open_capabilities();
        let bootstraps =
            capabilities.bootstraps() && counterpart_kek.is_none() && options.create_if_missing;
        let mut locks = Vec::new();

        // A missing database is a terminal error unless the open bootstraps.
        // Probe before acquiring a lock: native lock backends materialize
        // sentinel files when locking an empty directory.
        if !bootstraps && !main_db_exists(&vfs).await? {
            return Err(PagedbError::NotFound);
        }

        let acquisition = if capabilities.creates_sentinel_files()
            || sentinel_present(&vfs, ACQUISITION_LOCK_PATH).await?
        {
            Some(vfs.lock_exclusive(ACQUISITION_LOCK_PATH).await?)
        } else {
            None
        };
        let main_db_exists = {
            let exists = main_db_exists(&vfs).await?;
            if !exists && !bootstraps {
                return Err(PagedbError::NotFound);
            }
            acquire_interlocking_mode_lock(&vfs, capabilities, &mut locks).await?;
            let lock_path = match capabilities.long_lived_lock() {
                LongLivedLock::Writer => WRITER_LOCK_PATH,
                LongLivedLock::FrozenReader => FROZEN_READERS_LOCK_PATH,
                LongLivedLock::Observer => OBSERVERS_LOCK_PATH,
            };
            crate::diag::lock_acquired(&format!("{mode:?}"), lock_path);
            drop(acquisition);
            exists
        };

        let mut db = if main_db_exists {
            Self::open_existing_inner_with_counterpart(
                vfs,
                kek,
                counterpart_kek,
                page_size,
                realm,
                options,
                mode,
            )
            .await?
        } else {
            // The caller already holds the writer sentinel acquired above, so
            // bootstrap through the lock-free inner path rather than
            // `open_internal_with_options`, which would try to reacquire it.
            let cipher = options.cipher;
            Self::open_internal_with_options_and_cipher_unlocked(
                vfs, kek, page_size, realm, options, cipher,
            )
            .await?
        };
        db.mode = mode;
        db.sentinel_locks = locks;
        // Only writer modes (Standalone/Follower) are ever expected to reach
        // the commit path this flag guards; ReadOnly/Observer hold a
        // different sentinel kind and never write.
        db.lock_required = capabilities.allows_user_writes();
        // An existing store joined the reader table before its recovery ran.
        // A store this call created joins here.
        if capabilities.scans_reader_table() && matches!(db.reader_table, ReaderTableRole::Detached)
        {
            db.join_reader_table_as_writer().await?;
        }
        Ok(db)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use crate::vfs::memory::MemVfs;
    use crate::vfs::open_default;
    use crate::{Db, DbMode, OpenOptions, PagedbError, RealmId};

    use super::{OBSERVERS_LOCK_PATH, OpenMode, Vfs};

    const PAGE: usize = 4096;
    const KEK: [u8; 32] = [0x51; 32];
    const REALM: RealmId = RealmId::new([0x51; 16]);

    /// Every path under `root`, sorted, without reading file bytes (safe on
    /// Windows while a writer or observer holds mandatory byte-range locks).
    fn file_paths(root: &Path) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path.clone());
                }
                paths.push(path);
            }
        }
        paths.sort();
        paths
    }

    /// Every file under `root`, keyed by its path, with its bytes.
    fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files.insert(path.clone(), Vec::new());
                    pending.push(path);
                } else {
                    files.insert(path.clone(), std::fs::read(&path).unwrap());
                }
            }
        }
        files
    }

    async fn seeded_store(root: &Path) {
        let db = Db::open(
            open_default(root).unwrap(),
            KEK,
            PAGE,
            REALM,
            OpenOptions::default(),
        )
        .await
        .unwrap();
        let mut write = db.begin_write().await.unwrap();
        write.put(b"key", b"value").await.unwrap();
        write.commit().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn writer_open_without_create_refuses_a_missing_memory_store() {
        let vfs = MemVfs::new();
        let options = OpenOptions::default().with_create_if_missing(false);
        let error = Db::open(vfs.clone(), KEK, PAGE, REALM, options)
            .await
            .err()
            .unwrap();
        assert!(matches!(error, PagedbError::NotFound), "{error:?}");
        assert!(vfs.open("/main.db", OpenMode::Read).await.is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn writer_open_without_create_leaves_no_directory_or_file() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("store");
        let options = OpenOptions::default().with_create_if_missing(false);
        let error = Db::open(open_default(&root).unwrap(), KEK, PAGE, REALM, options)
            .await
            .err()
            .unwrap();
        assert!(matches!(error, PagedbError::NotFound), "{error:?}");
        assert!(
            !root.exists(),
            "a refused open must not create the store directory"
        );
        assert!(!Db::exists(&open_default(&root).unwrap()).await.unwrap());
        assert!(
            !root.exists(),
            "the existence probe must not create the directory"
        );
        assert!(snapshot(parent.path()).is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn writer_open_without_create_reopens_an_existing_store() {
        let dir = tempfile::tempdir().unwrap();
        seeded_store(dir.path()).await;
        assert!(
            Db::exists(&open_default(dir.path()).unwrap())
                .await
                .unwrap()
        );
        let options = OpenOptions::default().with_create_if_missing(false);
        let db = Db::open(open_default(dir.path()).unwrap(), KEK, PAGE, REALM, options)
            .await
            .unwrap();
        assert_eq!(db.mode(), DbMode::Standalone);
        let read = db.begin_read().await.unwrap();
        assert_eq!(
            read.get(b"key").await.unwrap().as_deref(),
            Some(b"value".as_slice())
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn observer_open_writes_nothing_to_a_closed_store() {
        let dir = tempfile::tempdir().unwrap();
        seeded_store(dir.path()).await;
        let before = snapshot(dir.path());
        assert!(!before.contains_key(&dir.path().join(OBSERVERS_LOCK_PATH)));
        {
            let observer = Db::open_observer(
                open_default(dir.path()).unwrap(),
                KEK,
                PAGE,
                REALM,
                OpenOptions::default(),
            )
            .await
            .unwrap();
            assert_eq!(observer.mode(), DbMode::Observer);
            let read = observer.begin_read().await.unwrap();
            assert_eq!(
                read.get(b"key").await.unwrap().as_deref(),
                Some(b"value".as_slice())
            );
        }
        // The slot record is the one write an observer makes.
        let table = dir.path().join(".readers").join("table");
        let mut after = snapshot(dir.path());
        let mut before = before;
        assert_eq!(
            after.remove(&table).map(|bytes| bytes.len()),
            before.remove(&table).map(|bytes| bytes.len())
        );
        assert_eq!(after, before);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn observer_open_beside_a_live_writer_leaves_its_writes_open() {
        let dir = tempfile::tempdir().unwrap();
        let writer = Db::open(
            open_default(dir.path()).unwrap(),
            KEK,
            PAGE,
            REALM,
            OpenOptions::default(),
        )
        .await
        .unwrap();
        let mut write = writer.begin_write().await.unwrap();
        write.put(b"key", b"value").await.unwrap();
        write.commit().await.unwrap();
        let files = file_paths(dir.path());

        let observer = Db::open_observer(
            open_default(dir.path()).unwrap(),
            KEK,
            PAGE,
            REALM,
            OpenOptions::default(),
        )
        .await
        .unwrap();
        let read = observer.begin_read().await.unwrap();
        assert_eq!(
            read.get(b"key").await.unwrap().as_deref(),
            Some(b"value".as_slice())
        );
        drop(read);
        assert_eq!(file_paths(dir.path()), files);

        let mut write = writer.begin_write().await.unwrap();
        write.put(b"later", b"commit").await.unwrap();
        write.commit().await.unwrap();
        assert!(matches!(
            observer.begin_write().await.err(),
            Some(PagedbError::WrongMode { .. })
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn observer_open_refuses_a_missing_store_without_creating_it() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("store");
        let error = Db::open_observer(
            open_default(&root).unwrap(),
            KEK,
            PAGE,
            REALM,
            OpenOptions::default(),
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(error, PagedbError::NotFound), "{error:?}");
        assert!(!root.exists());
    }
}

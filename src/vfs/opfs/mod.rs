//! OPFS (Origin Private File System) VFS backend for `wasm32` targets.
//!
//! # Browser-side bootstrap
//!
//! The embedder must serve `opfs_worker.js` at a URL the browser can load as
//! a dedicated Web Worker. The JS source is embedded in this crate and
//! accessible via the `OPFS_WORKER_JS` constant, which — like the rest of the
//! backend — exists only under the compile gating described below, so it does
//! not appear in documentation built for a native target. A minimal bootstrap:
//!
//! ```js
//! // Write OPFS_WORKER_JS to a blob URL or serve it statically, then:
//! const vfs = await openPersistent("/myapp", workerUrl);
//! ```
//!
//! The worker is pure JS — it does **not** load any wasm module.
//!
//! # Compile gating
//!
//! The full implementation is compiled only for
//! `cfg(all(target_arch = "wasm32", feature = "opfs"))`. On every other
//! target (or when the `opfs` feature is absent) a thin shim is compiled
//! instead; every method returns [`crate::errors::PagedbError::Unsupported`].

#[cfg(any(test, all(target_arch = "wasm32", feature = "opfs")))]
mod path;

#[cfg(all(target_arch = "wasm32", feature = "opfs"))]
mod handle;
#[cfg(all(target_arch = "wasm32", feature = "opfs"))]
mod lock;
#[cfg(all(target_arch = "wasm32", feature = "opfs"))]
mod protocol;
#[cfg(all(target_arch = "wasm32", feature = "opfs"))]
mod vfs_impl;

#[cfg(all(target_arch = "wasm32", feature = "opfs"))]
pub use handle::OpfsFile;
#[cfg(all(target_arch = "wasm32", feature = "opfs"))]
pub use lock::OpfsLockHandle;
#[cfg(all(target_arch = "wasm32", feature = "opfs"))]
pub use vfs_impl::OpfsVfs;

#[cfg(all(target_arch = "wasm32", feature = "opfs"))]
pub use vfs_impl::OPFS_WORKER_JS;

#[cfg(not(all(target_arch = "wasm32", feature = "opfs")))]
pub use shim::OpfsVfs;

#[cfg(not(all(target_arch = "wasm32", feature = "opfs")))]
mod shim;

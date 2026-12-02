//! WASI preview1 VFS backend for pagedb.
//!
//! # Compile gating
//!
//! The full implementation is compiled only for `cfg(target_os = "wasi")`.
//! On every other target a thin shim is compiled instead; the constructor
//! returns [`crate::PagedbError::Unsupported`] and every method is
//! unreachable.
//!
//! # Locking
//!
//! WASI preview1 has no `flock` equivalent. Advisory locking falls back to an
//! in-process `BTreeMap` state machine — the same pattern used by `MemVfs` and
//! the non-Unix path of `TokioVfs`. In practice each WASI component runs in its
//! own sandbox (one instance per runtime invocation), so in-process exclusion is
//! sufficient. The limitation is documented here: if two WASI components happen
//! to share the same host directory via separate mounts, cross-component locking
//! is not enforced.
//!
//! # Directory sync
//!
//! WASI preview1 does not have a dedicated directory-sync syscall. `sync_dir`
//! opens the directory as a file descriptor and calls `sync_all` on it. Some
//! sandboxed runtimes do not support syncing a directory fd and return an
//! error; that is treated as a no-op (best-effort durability, with a
//! `tracing::debug!` trace emitted so the caller has observability).
//!
//! # Positioned I/O
//!
//! Blocking is unavoidable here, and deliberately not offloaded. WASI preview1
//! has no async file syscall and no thread pool to hand work to: `fd_read` and
//! `fd_write` are the only primitives the runtime offers, and the component is
//! single-threaded, so there is no other task for a wait to stall. Every method
//! below is `async` purely to satisfy the trait.
//!
//! Positioned reads and writes use the stable `Seek` + `Read` / `Write` traits
//! under the file's `Mutex`: each operation seeks to the target offset and then
//! transfers. The mutex serialises the seek/transfer pair, so the shared file
//! cursor is never observed in a torn state. This keeps the backend on stable
//! Rust (no `wasi_ext` / preview1 raw-syscall dependency).

#[cfg(target_os = "wasi")]
mod real;
#[cfg(not(target_os = "wasi"))]
mod shim;

#[cfg(target_os = "wasi")]
pub use real::WasiVfs;
#[cfg(not(target_os = "wasi"))]
pub use shim::WasiVfs;

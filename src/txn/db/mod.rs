//! Top-level `Db<V>` façade. Owns the Pager, header state, writer slot, and
//! reader registration table, split by concern across sibling submodules.

mod apply_journal;
mod catalog;
mod commit_meta;
mod core;
mod free_fold;
mod gc;
mod guards;
mod handle_state;
mod header_fields;
mod history_carry;
mod image_wipe;
mod key_retirement;
// Serves the native-only incremental-snapshot apply path: its sole caller is
// `snapshot` (wasm-gated below) and it imports `SnapshotManifest` from the
// wasm-gated `crate::snapshot::export`. Gate it the same way so the wasm build
// does not pull an import that is configured out.
#[cfg(not(target_arch = "wasm32"))]
mod manifest_validation;
mod misc;
mod open;
mod pending;
mod reader;
mod reader_pins;
pub(crate) mod reader_table;
// Serves the native-only incremental-snapshot apply path, like
// `manifest_validation` above; gate it the same way.
#[cfg(not(target_arch = "wasm32"))]
mod reclaim;
pub(crate) mod rekey;
mod restore_mode;
mod secure_delete;
mod segment;
#[cfg(not(target_arch = "wasm32"))]
mod snapshot;
#[cfg(test)]
mod test_hooks;
#[cfg(test)]
mod tests;
mod util;

pub(crate) use catalog::history_policy::RETAIN_POLICY_TAG_DISABLED;
pub use core::Db;
#[cfg(test)]
pub(crate) use core::VisibilityTestHook;
pub(crate) use core::{CommitHistoryMeta, WriterState, encode_free_list_root};
pub(crate) use open::DbModeCapabilities;
pub(crate) use pending::PendingWriterState;

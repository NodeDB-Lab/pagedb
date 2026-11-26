//! `Db`-level durability tests that inject VFS faults and also drive the
//! crate-internal apply-journal executor, so they cannot live in `tests/`.
#![allow(clippy::pedantic)]

mod anchor_commit_interruption;
mod cancellation;
mod compaction_stats_races;
#[cfg(not(target_arch = "wasm32"))]
mod export_free_chain;
mod free_list_recovery;
mod history_retention;
mod metadata_errors;
mod owned_reader;
mod owned_support;
mod page_birth;
mod page_nonces;
mod publication;
#[cfg(not(target_arch = "wasm32"))]
mod reader_gate;
mod reader_table;
#[cfg(not(target_arch = "wasm32"))]
mod reader_table_process;

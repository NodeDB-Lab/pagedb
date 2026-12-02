//! Opening a write transaction: the writer lock, the reclamation floor, and
//! the session's page source.

use std::sync::atomic::Ordering;

use crate::Result;
use crate::btree::BTree;
use crate::txn::db::Db;
use crate::vfs::Vfs;

use super::WriteTxn;

impl<'db, V: Vfs + Clone> WriteTxn<'db, V> {
    pub(crate) async fn begin(db: &'db Db<V>) -> Result<WriteTxn<'db, V>> {
        db.ensure_usable()?;
        let guard = db.writer.lock().await;
        db.ensure_usable()?;
        #[cfg(test)]
        db.notify_writer_waiting();
        // The visibility gate is NOT held for the body of the transaction, only
        // around publication in `commit`. Two things make that safe. Every
        // destructive operation (gc, journal apply, snapshot restore) takes the
        // writer mutex before the gate, and this txn holds that mutex
        // throughout, so they are already excluded. And a reader admitted
        // mid-transaction can only pin a commit at or above the floor scanned
        // below — `begin_read` pins the published commit, and `begin_read_at`
        // cannot reach past the retained history the floor already accounts
        // for — so it cannot make a recycled page observable.
        //
        // Holding it for the whole transaction instead blocked every new reader
        // for the duration of the write, which on a single-threaded runtime is
        // a deadlock rather than a wait.

        // Pages freed *within this txn* must never be recycled within the same
        // txn if they existed before it began: a copy-on-write free means the
        // page is still referenced by the last durable header, and its bytes
        // must stay intact on disk until the header that unreferences it is
        // itself durable. Overwriting such a page and then crashing (or failing
        // the commit after some pages flushed) leaves the durable header
        // pointing at foreign content — detected only later as an AEAD/MAC
        // failure on read, with the store unrecoverable.
        //
        // The threshold is therefore always `next_page_id` as of begin: only
        // pages bump-allocated *by this txn* (id >= threshold, referenced by no
        // header and no snapshot) are recyclable in-session. Pre-existing pages
        // freed here become reusable on a later txn's begin, via the shared
        // cache below, once the free-list naming them is durable and the
        // reclamation floor clears them.
        //
        // (Previously this was 0 when no reader was tracked, which recycled
        // durable-header-referenced pages in-session and silently corrupted the
        // store under crash or commit-failure timing.)
        let min_reader = db.oldest_tracked_pin();
        // Readers outside this handle: observers, in this process or another.
        let external_pin = db.oldest_external_pin().await?;
        let reuse_threshold = guard.next_page_id;

        // The reclamation floor: the oldest of this handle's reader pins, the
        // reader table's pins, and the oldest retained commit-history root.
        // Free-list entries tagged below it are observable by no snapshot and
        // safe to recycle.
        //
        // This handle's reader pin is kept separately. Recycling has to respect
        // every bound, but the reader-stall policy is about the readers this
        // handle can abort — see [`WriteTxn::reader_floor`].
        let history_bound = db.history_reclamation_bound(&guard).await?;
        let floor = min_reader
            .unwrap_or(u64::MAX)
            .min(external_pin.unwrap_or(u64::MAX))
            .min(history_bound.unwrap_or(u64::MAX));

        // Rebuild the shared allocator cache from the durable free list.
        //
        // Only a bounded *window* of the chain is materialised. Loading the
        // whole chain made both this scan and the commit that rewrites it cost
        // O(free pages) on the hottest path in the system, which is precisely
        // the residency the `OpenOptions` budgets exist to cap; a store with a
        // large free list would blow past them on every single write.
        //
        // The window is also the safety boundary. A page may enter the
        // allocator cache ONLY from here, and the commit deletes it from the
        // rewritten window in the same breath. Feeding the cache an id this
        // walk did not locate would re-add a page the untouched tail still
        // names — one id in the chain twice, later handed to two different live
        // structures. A leaked page is recoverable; a double-free is not.
        let window = crate::pager::freelist::read_chain_prefix(
            &db.pager,
            db.realm_id,
            guard.free_list_root_page_id,
            crate::pager::freelist::WINDOW_PAGES,
        )
        .await?;
        {
            // Scan order matters: the cache is popped from the back, so the
            // allocator consumes the deepest entries in the window first. That
            // empties the window at the end nearest the retained tail, which is
            // what lets the next rewrite's splice point move forward instead of
            // parking at a fixed depth.
            let mut cache = db.free_page_cache.lock();
            cache.clear();
            for (cid, pid) in &window.entries {
                if *cid < floor {
                    cache.push(*pid);
                }
            }
        }
        // Emptied here, at the boundary, and not again until commit: the trees
        // decide reuse eligibility against this sink as they free, so it must
        // only grow for as long as the session runs.
        db.free_page_consumed.take();

        // One source for every tree in the session, so all three draw from the
        // same cache and record into the same sink.
        let source = crate::btree::PageSource::new(
            reuse_threshold,
            db.free_page_cache.clone(),
            &db.free_page_consumed,
        );
        let btree = BTree::open_session(
            db.pager.clone(),
            db.realm_id,
            guard.root_page_id,
            guard.next_page_id,
            db.page_size,
            source.clone(),
        );
        let catalog_tree = BTree::open_session(
            db.pager.clone(),
            db.realm_id,
            guard.catalog_root_page_id,
            guard.next_page_id,
            db.page_size,
            source,
        );
        // Assign a txn_seq starting from 1: fetch_add returns the old value (0
        // for the first call), so we add 1 to produce 1-based ids.
        let txn_seq = db.txn_seq.fetch_add(1, Ordering::Relaxed) + 1;

        // `Drop` cannot await VFS removal, so it leaves the exact paths of the
        // scratch files it could not remove. This is the first point after
        // those drops that both holds the writer lock and can await, so it is
        // where they are collected. Removal is best effort for the same reason
        // it is in abort and commit: a scratch file nothing references cannot
        // make the durable store unopenable, and the next open sweeps whatever
        // survives. Paths that fail to remove are not requeued — a path that
        // cannot be removed now will not become removable by being retried on
        // every subsequent transaction.
        let orphaned = std::mem::take(&mut *db.orphaned_spill_paths.lock());
        let removal = db.pager.file_removal();
        for path in orphaned {
            let _ = crate::vfs::remove_file(&*db.vfs, &path, removal).await;
        }

        // Every page this session writes records the commit it publishes.
        let birth_scope = db
            .pager
            .birth_scope(guard.latest_commit_id.saturating_add(1));
        // An observer reads the history index its own header names. While one
        // is live, this commit keeps that index's pages for the free list, which
        // holds them behind the observer's pin. With none, the index recycles
        // its own pages within the session.
        let history_reuse_threshold = if external_pin.is_some() {
            guard.next_page_id
        } else {
            0
        };

        Ok(Self {
            db,
            guard,
            _birth_scope: birth_scope,
            history_reuse_threshold,
            btree,
            catalog_tree,
            pending_segments: Vec::new(),
            committed_or_aborted: false,
            mutation_pending: false,
            txn_seq,
            spill_cipher: None,
            spill_path: None,
            spill_bytes_used: 0,
            spill_segments: Vec::new(),
            free_set_loaded: window.entries,
            old_chain_pages: window.chain_pages,
            retained_tail: window.tail,
            reader_floor: min_reader.unwrap_or(u64::MAX),
        })
    }
}

//! Writing chain pages, and rewriting a prefix of the chain onto a retained
//! tail.

use std::collections::HashSet;

use crate::pager::Pager;
use crate::pager::format::data_page::body_capacity;
use crate::pager::format::page_kind::PageKind;
use crate::vfs::Vfs;
use crate::{RealmId, Result};

use super::layout::{
    ChainPageHeader, ENTRY_LEN, PAGE_HEADER_LEN, chain_capacity, encode_chain_header,
};
use super::read::ChainTail;

/// What [`rewrite_chain`] wrote.
#[derive(Debug)]
pub struct RewrittenChain {
    /// The chain head, or the retained tail's head when no entries remain.
    pub head: u64,
    /// The allocation cursor after any bump-allocated chain pages.
    pub next_page: u64,
    /// Host candidates that hold chain pages. Their entries left the chain.
    pub carved: HashSet<u64>,
}

/// Persist `entries` as a fresh chain prefix spliced onto `tail`, returning the
/// head page id, the updated `next_page` cursor, and the carved hosts.
///
/// `tail` is the part of the old chain that is *not* being rewritten
/// ([`ChainTail::EMPTY`] when the whole chain is), named together with what it
/// holds. Those pages keep their bytes and their links; the last fresh page
/// simply points at the first of them. No page encodes another page's offset —
/// only its id — and the header publishes only the head, which is what lets a
/// prefix be replaced without touching anything below it.
///
/// Chain pages are drawn first from `host_candidates` — pages that are already
/// free and observable by no snapshot, hence safe to overwrite — and only then
/// bump-allocated from `next_page`. A carved host is removed from the persisted
/// entries (it now holds the chain itself). The caller MUST ensure
/// `host_candidates` are a subset of `entries`' pages and disjoint from any
/// live page, from the retained tail's own pages, and from the rewritten
/// prefix's pages (which must stay readable until the header swap).
pub async fn rewrite_chain<V: Vfs + Clone>(
    pager: &Pager<V>,
    realm_id: RealmId,
    page_size: usize,
    mut entries: Vec<(u64, u64)>,
    host_candidates: Vec<u64>,
    next_page: u64,
    tail: ChainTail,
) -> Result<RewrittenChain> {
    let cap = chain_capacity(page_size);
    let total = entries.len();
    let mut next = next_page;
    let mut carved: HashSet<u64> = HashSet::new();
    let mut chain_pages: Vec<u64> = Vec::new();
    let mut hosts = host_candidates.into_iter();
    loop {
        let remaining = total - carved.len();
        let need = if remaining == 0 {
            0
        } else {
            remaining.div_ceil(cap)
        };
        if chain_pages.len() >= need {
            break;
        }
        // Carve a host only while at least one entry would remain afterwards:
        // carving the final entry would leave the chain page with nothing to
        // store and orphan the host (no longer an entry, never a chain page).
        let host = if remaining > 1 { hosts.next() } else { None };
        if let Some(h) = host {
            carved.insert(h);
            chain_pages.push(h);
        } else {
            chain_pages.push(next);
            next += 1;
        }
    }
    entries.retain(|(_, pid)| !carved.contains(pid));
    let head = write_chain(pager, realm_id, page_size, &chain_pages, &entries, tail).await?;
    Ok(RewrittenChain {
        head,
        next_page: next,
        carved,
    })
}

/// Write `entries` across the supplied `chain_pages` (which must provide enough
/// capacity: `chain_pages.len() * chain_capacity(page_size) >= entries.len()`),
/// linking them into a chain whose last page points at `tail`. Returns the new
/// head page id. The pages are inserted into the pager's dirty set; the caller
/// flushes and commits the header (carrying the returned head).
///
/// With no entries to write the head *is* `tail`: the retained remainder is
/// published directly. Returning `0` there instead would unpublish a tail that
/// still names free pages, losing every one of them.
///
/// Every supplied page is written: when the entries run out before the pages
/// do (a host carve in [`rewrite_chain`] can shrink the entry set across a
/// page boundary), the trailing pages carry zero entries but stay properly
/// linked. Skipping them instead would leave the last data page's `next`
/// pointing at a page whose on-disk bytes were never rewritten — a durable
/// chain pointer into stale content, which either fails authentication at the
/// next chain read (wedging every subsequent commit) or, worse, still
/// authenticates as an older chain generation and silently resurrects free
/// entries for pages that are live again.
pub async fn write_chain<V: Vfs + Clone>(
    pager: &Pager<V>,
    realm_id: RealmId,
    page_size: usize,
    chain_pages: &[u64],
    entries: &[(u64, u64)],
    tail: ChainTail,
) -> Result<u64> {
    if entries.is_empty() {
        return Ok(tail.head);
    }
    let cap = chain_capacity(page_size);
    let body_len = body_capacity(page_size);
    debug_assert!(chain_pages.len() * cap >= entries.len());

    // Where each page's chunk starts, so the pages can be written last-first:
    // a page's summary covers everything after it, so it cannot be encoded
    // until the page it links to has one. The retained tail's summary seeds the
    // fold, so the tail is never read here and never walked.
    let mut chunk_starts: Vec<usize> = Vec::with_capacity(chain_pages.len());
    let mut cursor = 0usize;
    for _ in chain_pages {
        chunk_starts.push(cursor);
        cursor = (cursor + cap).min(entries.len());
    }

    let mut suffix_entries = tail.summary.entries;
    let mut suffix_max_cid = tail.summary.max_cid;
    let mut suffix_min_cid = tail.summary.min_cid;

    for (i, &page_id) in chain_pages.iter().enumerate().rev() {
        let start = chunk_starts[i];
        let chunk = &entries[start..(start + cap).min(entries.len())];
        let next = chain_pages.get(i + 1).copied().unwrap_or(tail.head);

        suffix_entries = suffix_entries.saturating_add(chunk.len() as u64);
        suffix_max_cid = chunk
            .iter()
            .map(|(cid, _)| *cid)
            .max()
            .map_or(suffix_max_cid, |page_max| page_max.max(suffix_max_cid));
        suffix_min_cid = chunk
            .iter()
            .map(|(cid, _)| *cid)
            .min()
            .map_or(suffix_min_cid, |page_min| page_min.min(suffix_min_cid));

        let mut body = vec![0u8; body_len];
        encode_chain_header(
            &mut body,
            ChainPageHeader {
                next,
                count: chunk.len(),
                suffix_entries,
                suffix_max_cid,
                suffix_min_cid,
            },
        )?;
        for (j, (cid, pid)) in chunk.iter().enumerate() {
            let off = PAGE_HEADER_LEN + j * ENTRY_LEN;
            body[off..off + 8].copy_from_slice(&cid.to_le_bytes());
            body[off + 8..off + 16].copy_from_slice(&pid.to_le_bytes());
        }
        pager
            .write_main_page(page_id, realm_id, PageKind::Free, &body)
            .await?;
    }
    let head = chain_pages.first().copied().unwrap_or(tail.head);
    Ok(head)
}

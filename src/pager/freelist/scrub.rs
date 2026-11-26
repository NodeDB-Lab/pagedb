//! Secure-delete planning over the entries of a free-list rewrite.
//!
//! A rewrite already overwrites some free pages: the hosts it carves for the
//! chain itself. Every host candidate is free, below the reclamation floor, and
//! named by no durable root. The same proof covers a blank `Free` page written
//! over a candidate the rewrite does not carve. Secure delete writes that blank
//! page and retags the entry, so later rewrites do not blank it again.

use std::collections::HashSet;

use super::layout::CHAIN_METADATA_CID;

/// Retag each entry whose page is in `safe` and can still hold old bytes.
///
/// A retagged entry carries [`CHAIN_METADATA_CID`]. An entry that already
/// carries it holds no user bytes and stays as it is. Returns the retagged
/// pages, which the caller must overwrite with blank `Free` pages in the same
/// durable image that publishes the retagged chain.
pub(crate) fn retag_for_scrub(entries: &mut [(u64, u64)], safe: &HashSet<u64>) -> Vec<u64> {
    let mut planned = Vec::new();
    for (freed_at, page_id) in entries.iter_mut() {
        if *freed_at != CHAIN_METADATA_CID && safe.contains(page_id) {
            *freed_at = CHAIN_METADATA_CID;
            planned.push(*page_id);
        }
    }
    planned
}

/// The planned pages that still need a blank page after the rewrite.
///
/// A carved host holds a chain page, which replaces every byte of the page.
pub(crate) fn uncarved(mut planned: Vec<u64>, carved: &HashSet<u64>) -> Vec<u64> {
    planned.retain(|page_id| !carved.contains(page_id));
    planned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retags_only_safe_entries_that_can_hold_bytes() {
        let mut entries = vec![(7, 10), (CHAIN_METADATA_CID, 11), (9, 12), (3, 13)];
        let safe = HashSet::from([10, 11, 13]);
        let planned = retag_for_scrub(&mut entries, &safe);
        assert_eq!(planned, vec![10, 13]);
        assert_eq!(
            entries,
            vec![
                (CHAIN_METADATA_CID, 10),
                (CHAIN_METADATA_CID, 11),
                (9, 12),
                (CHAIN_METADATA_CID, 13),
            ]
        );
    }

    #[test]
    fn carved_hosts_need_no_blank_page() {
        let carved = HashSet::from([13]);
        assert_eq!(uncarved(vec![10, 13, 14], &carved), vec![10, 14]);
    }
}

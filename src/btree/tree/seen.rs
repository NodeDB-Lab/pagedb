//! Duplicate-page detection for B+ tree descents.

use std::collections::BTreeSet;

use crate::Result;
use crate::errors::PagedbError;

/// A descent reached a page twice, or followed a zero child pointer.
///
/// Both mean the pointer graph has no terminator, which no honest writer can
/// produce. Named for the walk rather than reported as a generic header
/// failure, so `fsck` can say which page repeated and in which structure.
fn malformed_btree_topology(structure: &'static str, page_id: u64) -> PagedbError {
    PagedbError::page_chain_cycle(structure, page_id)
}

// Keep common shallow descents stack-only and small; deeper trees spill into
// the exact set instead of weakening cycle detection.
const INLINE_SEEN_PAGE_IDS: usize = 4;

/// Duplicate-page detector for B-tree descents. Shallow trees stay on the
/// inline array; deeper trees preserve exact detection through the overflow set.
pub(super) struct SeenPageIds {
    /// Which walk this is, so a rejection can name the structure it was in.
    structure: &'static str,
    inline: [u64; INLINE_SEEN_PAGE_IDS],
    len: usize,
    overflow: Option<BTreeSet<u64>>,
}

impl SeenPageIds {
    pub(super) fn new(structure: &'static str) -> Self {
        Self {
            structure,
            inline: [0; INLINE_SEEN_PAGE_IDS],
            len: 0,
            overflow: None,
        }
    }

    pub(super) fn from_existing(structure: &'static str, path: &[u64]) -> Result<Self> {
        let mut seen = Self::new(structure);
        for &page_id in path {
            seen.insert(page_id)?;
        }
        Ok(seen)
    }

    pub(super) fn insert(&mut self, page_id: u64) -> Result<()> {
        if page_id == 0 || !self.insert_inner(page_id) {
            return Err(malformed_btree_topology(self.structure, page_id));
        }
        Ok(())
    }

    fn insert_inner(&mut self, page_id: u64) -> bool {
        if let Some(overflow) = &mut self.overflow {
            return overflow.insert(page_id);
        }
        if self.inline[..self.len].contains(&page_id) {
            return false;
        }
        if self.len < INLINE_SEEN_PAGE_IDS {
            self.inline[self.len] = page_id;
            self.len += 1;
            return true;
        }
        let mut overflow = BTreeSet::new();
        overflow.extend(self.inline);
        let inserted = overflow.insert(page_id);
        self.overflow = Some(overflow);
        inserted
    }
}

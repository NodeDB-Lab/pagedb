//! The opt-in structural check a commit runs before it publishes: no page the
//! candidate frees may still be reachable from its live trees.

use std::collections::HashSet;

use crate::errors::PagedbError;
use crate::txn::db::Db;
use crate::vfs::Vfs;

#[derive(Debug)]
pub(super) enum FreedPageInvariantViolation {
    Dangling {
        commit_id: u64,
        tree_name: &'static str,
        root: u64,
        description: String,
    },
    Traversal {
        commit_id: u64,
        tree_name: &'static str,
        root: u64,
        error: PagedbError,
    },
    ReachableFreed {
        commit_id: u64,
        page_id: u64,
    },
}

impl std::fmt::Display for FreedPageInvariantViolation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dangling {
                commit_id,
                tree_name,
                root,
                description,
            } => write!(
                formatter,
                "PAGEDB INVARIANT VIOLATED: commit {commit_id} \
                 {tree_name}_root={root}: {description}"
            ),
            Self::Traversal {
                commit_id,
                tree_name,
                root,
                error,
            } => write!(
                formatter,
                "PAGEDB INVARIANT VIOLATED: commit {commit_id} could not traverse the \
                 new {tree_name} tree rooted at page {root}: {error}"
            ),
            Self::ReachableFreed { commit_id, page_id } => write!(
                formatter,
                "PAGEDB INVARIANT VIOLATED: commit {commit_id} freed page {page_id}, but it is \
                 still reachable from the new data/catalog/history roots"
            ),
        }
    }
}

/// Reject a candidate commit that would free a page still reachable from any
/// of its live trees, or whose live trees cannot be authenticated and decoded.
///
/// Each root is walked twice, and the two walks are not redundant.
/// `find_dangling` selects a node's decoder from the node body's own header
/// byte and reports the first bad *pointer* with its parent, which is what
/// localizes a use-after-free. `collect_all_page_ids` selects the decoder from
/// the *authenticated* envelope kind, so it also catches a page whose envelope
/// and body disagree — invisible to the first walk — and its error must be
/// propagated rather than dropped, or the freed-set check below would pass
/// merely because the reachable set came back short.
pub(super) async fn assert_freed_pages_unreachable<V: Vfs + Clone>(
    db: &Db<V>,
    roots: [(&'static str, u64); 3],
    next_page_id: u64,
    freed: &HashSet<u64>,
    commit_id: u64,
) -> std::result::Result<(), FreedPageInvariantViolation> {
    let mut reachable = std::collections::BTreeSet::new();
    for (tree_name, root) in roots.into_iter().filter(|(_, root)| *root != 0) {
        let tree = crate::btree::BTree::open(
            db.pager.clone(),
            db.realm_id,
            root,
            next_page_id,
            db.page_size,
        );
        if let Some(description) = tree.find_dangling().await {
            return Err(FreedPageInvariantViolation::Dangling {
                commit_id,
                tree_name,
                root,
                description,
            });
        }
        tree.collect_all_page_ids(&mut reachable)
            .await
            .map_err(|error| FreedPageInvariantViolation::Traversal {
                commit_id,
                tree_name,
                root,
                error,
            })?;
    }

    for page_id in reachable {
        if freed.contains(&page_id) {
            return Err(FreedPageInvariantViolation::ReachableFreed { commit_id, page_id });
        }
    }
    Ok(())
}

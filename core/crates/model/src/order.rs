use crate::{List, Task};
use std::cmp::Ordering;

/// The display order of siblings: by sort key, then by id. A strict total
/// order even when two devices picked the same sort key concurrently.
pub fn sibling_order(a: &Task, b: &Task) -> Ordering {
    a.sort_key.cmp(&b.sort_key).then_with(|| a.id.cmp(&b.id))
}

/// The display order of lists: by sort key, then by id.
pub fn list_order(a: &List, b: &List) -> Ordering {
    a.sort_key.cmp(&b.sort_key).then_with(|| a.id.cmp(&b.id))
}

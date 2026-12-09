//! Ways in from outside the app (docs/adr/0032): Siri, Shortcuts, the
//! Action button. The lists a spoken or typed name could mean, and adding
//! a task in one call, so every platform answers them the same way.

use crate::records::ListItem;
use crate::text::{fold, parse_when};
use crate::{Client, ClientError, Env, typed};

/// A name as words to compare: folded (case, accents), split at anything
/// that isn't a letter or a digit, so "🛒 Groceries!" is `["groceries"]`.
fn words(s: &str) -> Vec<String> {
    fold(s)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// How well a list's name fits what was said, best first; `None` if not
/// at all.
fn rank(name: &[String], said: &[String]) -> Option<u8> {
    if name.is_empty() {
        return None;
    }
    // The same words, spaces aside: "To do" is "todo".
    if name.concat() == said.concat() {
        return Some(0);
    }
    // The start of the name: "Work" for "Work projects".
    if name.starts_with(said) {
        return Some(1);
    }
    // Each word said starts a word of the name, as when typing: "groc".
    if said
        .iter()
        .all(|s| name.iter().any(|n| n.starts_with(s.as_str())))
    {
        return Some(2);
    }
    // The whole name inside what was said: "my groceries list".
    if name.iter().all(|n| said.contains(n)) {
        return Some(3);
    }
    None
}

// App shell, not the library's API: see the `todomu` crate's docs.
#[doc(hidden)]
impl<E: Env> Client<E> {
    /// The lists a task can be added to (mine to edit, not archived) whose
    /// name could be `name`, as Siri heard it or someone typed it in
    /// Shortcuts: best match first, then in the lists' order. Every such
    /// list when `name` has no words. My Inbox also answers to
    /// `inbox_name`, the name the device shows for it, and to "Inbox".
    pub fn find_lists(&self, name: &str, inbox_name: &str) -> Vec<ListItem> {
        let said = words(name);
        let open = self
            .lists()
            .into_iter()
            .filter(|l| !l.archived && l.my_role.is_some());
        if said.is_empty() {
            return open.collect();
        }
        let mut found: Vec<(u8, ListItem)> = open
            .filter_map(|l| {
                let mut best = rank(&words(&l.name), &said);
                if l.inbox {
                    best = best
                        .into_iter()
                        .chain(rank(&words(inbox_name), &said))
                        .chain(rank(&words(crate::INBOX_NAME), &said))
                        .min();
                }
                best.map(|r| (r, l))
            })
            .collect();
        // Stable: the same rank keeps the lists' order.
        found.sort_by_key(|(r, _)| *r);
        found.into_iter().map(|(_, l)| l).collect()
    }

    /// Adds a task from outside the app; returns its id. `title` is
    /// trimmed, its line breaks made spaces. Without `list` it goes to my
    /// Inbox; with `planned_for` (a day, or any `when`) it is planned
    /// then. An archived list takes nothing.
    ///
    /// Dates, times and repeats in the title are read as the entry field
    /// reads them (docs/adr/0037): "Call mum tomorrow 5pm" is "Call mum"
    /// planned for tomorrow at 17:00. A given `planned_for` wins over a
    /// day in the title, which then stays in it.
    pub fn add_task_from_outside(
        &mut self,
        title: &str,
        list: Option<&str>,
        planned_for: Option<&str>,
    ) -> Result<String, ClientError> {
        let title: String = title
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let title = title.trim();
        if title.is_empty() {
            return Err(ClientError::invalid("an empty title"));
        }
        // Before the task is added, so a bad day leaves nothing behind.
        let given = planned_for.map(parse_when).transpose()?;
        let list = match list {
            Some(id) => {
                let l = self
                    .lists()
                    .into_iter()
                    .find(|l| l.id == id)
                    .ok_or(ClientError::UnknownList)?;
                if l.my_role.is_none() {
                    return Err(ClientError::NotAllowed);
                }
                if l.archived {
                    return Err(ClientError::invalid("the list is archived"));
                }
                l.id
            }
            None => self.inbox()?,
        };
        let read = typed::read(title, self.local_now(), &[], given);
        let id = self.add_task(&list, &read.title)?;
        self.set_typed(&id, read.planned, &read)?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::{rank, words};

    fn r(name: &str, said: &str) -> Option<u8> {
        rank(&words(name), &words(said))
    }

    #[test]
    fn words_fold_and_drop_symbols() {
        assert_eq!(words("🛒 Groceries!"), ["groceries"]);
        assert_eq!(words("Über-Straße 2"), ["uber", "strasse", "2"]);
        assert!(words("🛒 ✨").is_empty());
    }

    #[test]
    fn ranks_from_same_name_to_name_inside_the_phrase() {
        assert_eq!(r("Groceries", "groceries"), Some(0));
        assert_eq!(r("To do", "todo"), Some(0));
        assert_eq!(r("Work projects", "work"), Some(1));
        assert_eq!(r("Groceries", "groc"), Some(2));
        assert_eq!(r("Home repairs", "rep"), Some(2));
        assert_eq!(r("Groceries", "my groceries list"), Some(3));
        assert_eq!(r("Groceries", "work"), None);
        assert_eq!(
            r("🛒", "groceries"),
            None,
            "a name of no words matches nothing"
        );
    }
}

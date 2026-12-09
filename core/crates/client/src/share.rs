//! A task from another app's share menu (issue #111): what was shared
//! becomes a title and notes, and the share sheet adds it.
//!
//! - A link goes into the notes; the title is the page's title (the
//!   share's subject) or, without one, the shared text.
//! - Text alone: its first line is the title, the rest the notes.
//! - The title is a draft: the sheet shows it in a field that reads typed
//!   dates (docs/adr/0037), with the same highlight as the entry field, so
//!   a page title that only looks like a date can be kept as text.

use serde::Serialize;

use crate::{Client, ClientError, Env};

/// The longest title a share drafts, in characters; the rest goes to the
/// notes.
pub const MAX_SHARED_TITLE: usize = 200;

/// What the share sheet shows before the person adds the task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct SharedTask {
    /// The task's title; empty when nothing usable was shared.
    pub title: String,
    /// The notes: the rest of the text, then the link.
    pub notes: Option<String>,
}

/// The draft for what another app shared: its `text`, a `url` it gave
/// apart from the text, and a `subject` (a page's title, an email's
/// subject). Android's share gives text and subject, a link inside the
/// text; Apple's gives a URL and text apart.
pub fn shared_task(text: Option<&str>, url: Option<&str>, subject: Option<&str>) -> SharedTask {
    let text = text.map(str::trim).unwrap_or_default();
    let given = url.map(str::trim).filter(|u| !u.is_empty());
    // A link given apart, else the first one in the text.
    let link = given
        .map(str::to_string)
        .or_else(|| first_link(text).map(str::to_string));
    // The text without the link (it goes to the notes on its own).
    let rest = match &link {
        Some(l) => text.replacen(l.as_str(), "", 1),
        None => text.to_string(),
    };
    let rest = rest.trim();
    let subject = subject.map(one_line).unwrap_or_default();

    let (title, more) = if !subject.is_empty() {
        // A page that shares its title as the text too says nothing more.
        let more = if one_line(rest) == subject { "" } else { rest };
        (subject, more.to_string())
    } else {
        let mut lines = rest.splitn(2, '\n');
        let first = one_line(lines.next().unwrap_or_default());
        let after = lines.next().unwrap_or_default().trim().to_string();
        (first, after)
    };
    let (title, cut) = shorten(&title);
    let title = if title.is_empty() {
        link.as_deref().map(link_name).unwrap_or_default()
    } else {
        title
    };

    let notes: Vec<String> = [cut, more, link.unwrap_or_default()]
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    SharedTask {
        title,
        notes: (!notes.is_empty()).then(|| notes.join("\n\n")),
    }
}

/// `s` on one line: control characters and runs of white space made one
/// space, the ends trimmed.
fn one_line(s: &str) -> String {
    s.split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// `title` cut at [`MAX_SHARED_TITLE`] characters, at a space where there
/// is one; the cut-off part comes back for the notes.
fn shorten(title: &str) -> (String, String) {
    if title.chars().count() <= MAX_SHARED_TITLE {
        return (title.to_string(), String::new());
    }
    let at = title
        .char_indices()
        .nth(MAX_SHARED_TITLE)
        .map_or(title.len(), |(i, _)| i);
    let at = title[..at].rfind(' ').filter(|&i| i > 0).unwrap_or(at);
    (
        title[..at].trim().to_string(),
        title[at..].trim().to_string(),
    )
}

/// The first http(s) link in `text`, up to white space.
fn first_link(text: &str) -> Option<&str> {
    text.split_whitespace()
        .map(|w| w.trim_matches(|c: char| matches!(c, '<' | '>' | '(' | ')' | '"' | '\'')))
        .find(|w| w.starts_with("https://") || w.starts_with("http://"))
}

/// A link as a title when nothing else names it: without its scheme,
/// `www.` and a trailing slash.
fn link_name(link: &str) -> String {
    let s = link
        .strip_prefix("https://")
        .or_else(|| link.strip_prefix("http://"))
        .unwrap_or(link);
    let s = s.strip_prefix("www.").unwrap_or(s);
    shorten(s.trim_end_matches('/')).0
}

// App shell, not the library's API: see the `todomu` crate's docs.
#[doc(hidden)]
impl<E: Env> Client<E> {
    /// Adds the task the share sheet shows; returns its id. `text` is the
    /// title as the person left it, read like the entry field (`keep`:
    /// parts to leave as text); without `list` it goes to my Inbox.
    pub fn add_shared_task(
        &mut self,
        list: Option<&str>,
        text: &str,
        keep: Vec<String>,
        notes: Option<String>,
    ) -> Result<String, ClientError> {
        if text.trim().is_empty() {
            return Err(ClientError::invalid("an empty title"));
        }
        let list = match list {
            Some(l) => l.to_string(),
            None => self.inbox()?,
        };
        let id = self.add_typed_task(&list, text, keep, None)?;
        let notes = notes
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty());
        if notes.is_some() {
            self.set_notes(&id, notes)?;
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(
        text: Option<&str>,
        url: Option<&str>,
        subject: Option<&str>,
    ) -> (String, Option<String>) {
        let s = shared_task(text, url, subject);
        (s.title, s.notes)
    }

    #[test]
    fn a_page_from_safari_is_its_title_with_the_link_in_the_notes() {
        assert_eq!(
            draft(
                Some("How to repot a fern"),
                Some("https://example.com/ferns"),
                None
            ),
            (
                "How to repot a fern".into(),
                Some("https://example.com/ferns".into())
            )
        );
    }

    #[test]
    fn a_page_from_chrome_on_android_is_its_subject_and_the_link_in_the_text() {
        assert_eq!(
            draft(
                Some("https://example.com/ferns"),
                None,
                Some("How to repot a fern")
            ),
            (
                "How to repot a fern".into(),
                Some("https://example.com/ferns".into())
            )
        );
        // Some apps put the title before the link in the text as well.
        assert_eq!(
            draft(
                Some("How to repot a fern https://example.com/ferns"),
                None,
                Some("How to repot a fern")
            ),
            (
                "How to repot a fern".into(),
                Some("https://example.com/ferns".into())
            )
        );
    }

    #[test]
    fn text_with_a_link_is_the_text_with_the_link_in_the_notes() {
        assert_eq!(
            draft(
                Some("Look at this: https://example.com/a?b=1 later"),
                None,
                None
            ),
            (
                "Look at this: later".into(),
                Some("https://example.com/a?b=1".into())
            )
        );
    }

    #[test]
    fn a_bare_link_is_named_by_its_address() {
        assert_eq!(
            draft(None, Some("https://www.example.com/ferns/"), None),
            (
                "example.com/ferns".into(),
                Some("https://www.example.com/ferns/".into())
            )
        );
    }

    #[test]
    fn text_alone_is_its_first_line_with_the_rest_in_the_notes() {
        assert_eq!(
            draft(Some("  Buy oat milk  "), None, None),
            ("Buy oat milk".into(), None)
        );
        assert_eq!(
            draft(
                Some("Reply to Anna\nShe asked about Saturday.\nAnd the keys."),
                None,
                None
            ),
            (
                "Reply to Anna".into(),
                Some("She asked about Saturday.\nAnd the keys.".into())
            )
        );
    }

    #[test]
    fn a_long_title_is_cut_at_a_space_and_the_rest_kept_in_the_notes() {
        let long = format!("{} end", "word ".repeat(60));
        let s = shared_task(Some(&long), None, None);
        assert!(s.title.chars().count() <= MAX_SHARED_TITLE);
        assert!(!s.title.ends_with(' '));
        assert!(s.notes.unwrap().ends_with("end"));
    }

    #[test]
    fn nothing_usable_is_an_empty_draft() {
        assert_eq!(draft(Some("   "), None, Some("")), (String::new(), None));
        assert_eq!(draft(None, None, None), (String::new(), None));
    }
}

//! Documents (docs/adr/0047): papers kept in a vault, with files, dates
//! and links to tasks.

use crate::attachment::AttachmentInfo;
use crate::ids::*;
use crate::tags::Tag;
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use todomu_hlc::Hlc;
use todomu_ordering::FractionalIndex;

/// What a document is. Its number is what the `Kind` field holds; a number
/// this app doesn't know shows as [`DocumentKind::Other`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DocumentKind {
    /// 0.
    Contract,
    /// 1.
    Insurance,
    /// 2.
    Tax,
    /// 3: an identity document.
    Id,
    /// 4.
    Medical,
    /// 5.
    Warranty,
    /// 6.
    Letter,
    /// 7, and any number this app doesn't know. The default.
    #[default]
    Other,
}

impl DocumentKind {
    /// Every kind, in number order.
    pub const ALL: [DocumentKind; 8] = [
        DocumentKind::Contract,
        DocumentKind::Insurance,
        DocumentKind::Tax,
        DocumentKind::Id,
        DocumentKind::Medical,
        DocumentKind::Warranty,
        DocumentKind::Letter,
        DocumentKind::Other,
    ];

    /// The kind's number, as written in the `Kind` field.
    pub fn number(self) -> u8 {
        DocumentKind::ALL
            .iter()
            .position(|k| *k == self)
            .expect("in ALL") as u8
    }

    /// The kind numbered `n`; one this app doesn't know is `Other`.
    pub fn from_number(n: u8) -> DocumentKind {
        DocumentKind::ALL
            .get(usize::from(n))
            .copied()
            .unwrap_or(DocumentKind::Other)
    }
}

/// Which of a document's dates. Its number is the `Date` field's id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DocumentDate {
    /// 0: the document is valid until this date.
    ValidUntil,
    /// 1: it renews on this date.
    RenewsOn,
    /// 2: cancel by this date to stop it renewing.
    CancelBy,
}

impl DocumentDate {
    /// Every date, in number order.
    pub const ALL: [DocumentDate; 3] = [
        DocumentDate::ValidUntil,
        DocumentDate::RenewsOn,
        DocumentDate::CancelBy,
    ];

    /// The date's number, as written in the `Date` field.
    pub fn number(self) -> u8 {
        match self {
            DocumentDate::ValidUntil => 0,
            DocumentDate::RenewsOn => 1,
            DocumentDate::CancelBy => 2,
        }
    }

    /// The date numbered `n`, if this app knows it.
    pub fn from_number(n: u8) -> Option<DocumentDate> {
        DocumentDate::ALL.get(usize::from(n)).copied()
    }
}

/// A document's dates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentDates {
    /// See [`DocumentDate::ValidUntil`]; `None` when not set.
    pub valid_until: Option<NaiveDate>,
    /// See [`DocumentDate::RenewsOn`]; `None` when not set.
    pub renews_on: Option<NaiveDate>,
    /// See [`DocumentDate::CancelBy`]; `None` when not set.
    pub cancel_by: Option<NaiveDate>,
}

impl DocumentDates {
    /// One of the dates, if set.
    pub fn get(&self, which: DocumentDate) -> Option<NaiveDate> {
        match which {
            DocumentDate::ValidUntil => self.valid_until,
            DocumentDate::RenewsOn => self.renews_on,
            DocumentDate::CancelBy => self.cancel_by,
        }
    }

    /// Sets one of the dates; `None` clears it.
    pub fn set(&mut self, which: DocumentDate, date: Option<NaiveDate>) {
        match which {
            DocumentDate::ValidUntil => self.valid_until = date,
            DocumentDate::RenewsOn => self.renews_on = date,
            DocumentDate::CancelBy => self.cancel_by = date,
        }
    }

    /// The earliest date on or after `today`, and which it is.
    pub fn next(&self, today: NaiveDate) -> Option<(DocumentDate, NaiveDate)> {
        DocumentDate::ALL
            .iter()
            .filter_map(|w| Some((*w, self.get(*w)?)))
            .filter(|(_, d)| *d >= today)
            .min_by_key(|(w, d)| (*d, *w))
    }
}

/// A document, as a device shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    /// Immutable.
    pub id: DocumentId,
    /// The vault it's in.
    pub list_id: ListId,
    /// Encrypted, like everything below.
    pub title: String,
    /// What kind of paper it is.
    pub kind: DocumentKind,
    /// Free text, or `None` if never written.
    pub notes: Option<String>,
    /// Position in the vault; ties broken by id ([`document_order`]).
    pub sort_key: FractionalIndex,
    /// Valid until, renews on and cancel by.
    pub dates: DocumentDates,
    /// Its files (docs/adr/0026), by when they were added, then id.
    pub attachments: Vec<AttachmentInfo>,
    /// By name ignoring case (docs/adr/0038).
    pub tags: Vec<Tag>,
    /// The tasks it is about, in any list, by id. Ones this device can't
    /// see are here too: the apps show the ones they can.
    pub links: Vec<TaskId>,
    /// Text read from its files (docs/adr/0048), for search: only files it
    /// still has.
    #[serde(default)]
    pub texts: BTreeMap<AttachmentId, String>,
    /// The HLC of the earliest create op.
    pub created_at: Hlc,
    /// The newest HLC among the create op and the writes of every field
    /// above (docs/spec/1-model.md, 1.11).
    pub last_touched: Hlc,
}

/// The order a vault shows its documents in: by sort key, then id.
pub fn document_order(a: &Document, b: &Document) -> Ordering {
    a.sort_key.cmp(&b.sort_key).then(a.id.cmp(&b.id))
}

/// At most this many files on one document (docs/adr/0047).
pub const DOCUMENT_FILES_MAX: usize = 20;
/// A document's title: 1 to this many characters.
pub const DOCUMENT_TITLE_MAX: usize = 200;
/// The text kept from one file, in bytes (docs/adr/0048): about ten pages
/// of a letter, as an inline file.
pub const FILE_TEXT_MAX: usize = 32 * 1024;

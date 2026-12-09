//! The Vault (docs/adr/0047): vaults, their documents, and the documents'
//! links to tasks. A document's files are attachments; see
//! `attachments.rs`.

use crate::records::*;
use crate::text::{
    date_text, fold, parse_attachment_id, parse_date, parse_document_id, parse_list_id,
    parse_task_id,
};
use crate::{Client, ClientError, Env, convert, count, task_item};
use todomu_model as m;
use todomu_model::{ListKind, Snapshot};

/// The client's kind for the model's.
pub(crate) fn kind(k: m::DocumentKind) -> DocumentKind {
    match k {
        m::DocumentKind::Contract => DocumentKind::Contract,
        m::DocumentKind::Insurance => DocumentKind::Insurance,
        m::DocumentKind::Tax => DocumentKind::Tax,
        m::DocumentKind::Id => DocumentKind::Id,
        m::DocumentKind::Medical => DocumentKind::Medical,
        m::DocumentKind::Warranty => DocumentKind::Warranty,
        m::DocumentKind::Letter => DocumentKind::Letter,
        m::DocumentKind::Other => DocumentKind::Other,
    }
}

fn model_kind(k: DocumentKind) -> m::DocumentKind {
    match k {
        DocumentKind::Contract => m::DocumentKind::Contract,
        DocumentKind::Insurance => m::DocumentKind::Insurance,
        DocumentKind::Tax => m::DocumentKind::Tax,
        DocumentKind::Id => m::DocumentKind::Id,
        DocumentKind::Medical => m::DocumentKind::Medical,
        DocumentKind::Warranty => m::DocumentKind::Warranty,
        DocumentKind::Letter => m::DocumentKind::Letter,
        DocumentKind::Other => m::DocumentKind::Other,
    }
}

fn which(w: m::DocumentDate) -> DocumentDate {
    match w {
        m::DocumentDate::ValidUntil => DocumentDate::ValidUntil,
        m::DocumentDate::RenewsOn => DocumentDate::RenewsOn,
        m::DocumentDate::CancelBy => DocumentDate::CancelBy,
    }
}

fn model_which(w: DocumentDate) -> m::DocumentDate {
    match w {
        DocumentDate::ValidUntil => m::DocumentDate::ValidUntil,
        DocumentDate::RenewsOn => m::DocumentDate::RenewsOn,
        DocumentDate::CancelBy => m::DocumentDate::CancelBy,
    }
}

/// `d`, as the apps show it, `today` being the device's date; `can_edit`
/// says whether I may change its vault.
pub(crate) fn item(
    snap: &Snapshot,
    d: &m::Document,
    today: chrono::NaiveDate,
    can_edit: bool,
) -> DocumentItem {
    let date = |(w, d): (m::DocumentDate, chrono::NaiveDate)| DocumentDateItem {
        which: which(w),
        date: date_text(d),
    };
    let mut tags: Vec<&m::Tag> = d.tags.iter().collect();
    tags.sort_by_key(|t| m::tag_key(&t.name));
    DocumentItem {
        id: d.id.to_string(),
        vault_id: d.list_id.to_string(),
        vault_name: snap
            .list(d.list_id)
            .map(|l| l.name.clone())
            .unwrap_or_default(),
        title: d.title.clone(),
        kind: kind(d.kind),
        notes: d.notes.clone(),
        dates: m::DocumentDate::ALL
            .iter()
            .filter_map(|w| Some(date((*w, d.dates.get(*w)?))))
            .collect(),
        next_date: d.dates.next(today).map(date),
        file_count: count(d.attachments.iter()),
        tags: tags.into_iter().map(|t| t.name.clone()).collect(),
        task_count: count(d.links.iter().filter(|t| snap.task(**t).is_some())),
        can_edit,
    }
}

/// The Vault's order: the next date first, documents without one after,
/// then by title.
pub(crate) fn by_next_date(a: &DocumentItem, b: &DocumentItem) -> std::cmp::Ordering {
    let next = |d: &DocumentItem| d.next_date.as_ref().map(|n| n.date.clone());
    match (next(a), next(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
    .then_with(|| fold(&a.title).cmp(&fold(&b.title)))
    .then_with(|| a.id.cmp(&b.id))
}

impl<E: Env> Client<E> {
    /// My vaults, in the order they were made. Empty until I make one
    /// ("My vault" on first use) or join one.
    pub fn vaults(&self) -> Vec<VaultItem> {
        let snap = self.ws.snapshot();
        let me = self.ws.user_id();
        let mut vaults: Vec<&m::List> = snap
            .lists
            .iter()
            .filter(|l| l.kind == ListKind::Vault)
            .collect();
        vaults.sort_by(|a, b| m::list_order(a, b));
        vaults
            .into_iter()
            .map(|l| VaultItem {
                id: l.id.to_string(),
                name: l.name.clone(),
                documents: count(snap.documents.iter().filter(|d| d.list_id == l.id)),
                shared: l.members.len() > 1,
                my_role: me
                    .and_then(|u| l.members.iter().find(|m| m.user == u))
                    .map(|m| convert::role(m.role)),
                can_edit: self.ws.can_edit(l.id),
            })
            .collect()
    }

    /// Makes a vault with me its owner. Every device of mine has to run
    /// an app that reads the newer op encoding first (`NeedsNewerApps`).
    pub fn create_vault(&mut self, name: &str) -> Result<String, ClientError> {
        let id = self.ws.create_vault(name)?.to_string();
        self.saved(id)
    }

    /// The documents of `vault`, or of every vault with `None`: the next
    /// date first, then those without one, by title.
    pub fn documents(&mut self, vault: Option<String>) -> Result<Vec<DocumentItem>, ClientError> {
        let vault = vault.as_deref().map(parse_list_id).transpose()?;
        let today = self.today_date();
        let snap = self.ws.snapshot();
        if let Some(v) = vault
            && snap.list(v).is_none_or(|l| l.kind != ListKind::Vault)
        {
            return Err(ClientError::UnknownList);
        }
        let mut out: Vec<DocumentItem> = snap
            .documents
            .iter()
            .filter(|d| vault.is_none_or(|v| d.list_id == v))
            .map(|d| item(&snap, d, today, self.ws.can_edit(d.list_id)))
            .collect();
        out.sort_by(by_next_date);
        Ok(out)
    }

    /// One document, as [`Client::documents`] lists it.
    pub fn document(&mut self, document: &str) -> Result<DocumentItem, ClientError> {
        let id = parse_document_id(document)?;
        let today = self.today_date();
        let snap = self.ws.snapshot();
        let d = snap.document(id).ok_or(ClientError::UnknownDocument)?;
        Ok(item(&snap, d, today, self.ws.can_edit(d.list_id)))
    }

    /// Documents matching `query`, best first: [`Client::search`] limited
    /// to documents (docs/adr/0049). Empty for an empty query.
    pub fn search_documents(&mut self, query: &str) -> Vec<DocumentItem> {
        self.search(query, &[crate::SearchKind::Document], 0)
            .into_iter()
            .filter_map(|h| h.document)
            .collect()
    }

    /// Adds a document to `vault`, with no files yet. Returns its id.
    pub fn add_document(
        &mut self,
        vault: &str,
        title: &str,
        kind: DocumentKind,
    ) -> Result<String, ClientError> {
        let vault = parse_list_id(vault)?;
        let id = self.ws.add_document(vault, title, model_kind(kind))?;
        self.saved(id.to_string())
    }

    /// Renames a document, trimmed. `InvalidInput` when empty or too long.
    pub fn set_document_title(&mut self, document: &str, title: &str) -> Result<(), ClientError> {
        let id = parse_document_id(document)?;
        self.ws.set_document_title(id, title)?;
        self.save()
    }

    /// Sets what a document is.
    pub fn set_document_kind(
        &mut self,
        document: &str,
        kind: DocumentKind,
    ) -> Result<(), ClientError> {
        let id = parse_document_id(document)?;
        self.ws.set_document_kind(id, model_kind(kind))?;
        self.save()
    }

    /// Sets a document's notes; `None` or only whitespace clears them.
    pub fn set_document_notes(
        &mut self,
        document: &str,
        notes: Option<String>,
    ) -> Result<(), ClientError> {
        let id = parse_document_id(document)?;
        self.ws.set_document_notes(id, notes)?;
        self.save()
    }

    /// Sets one of a document's dates (`2026-01-31`), or clears it with
    /// `None`. Dates never remind anyone: a task made from one does
    /// ([`Client::task_from_date`]).
    pub fn set_document_date(
        &mut self,
        document: &str,
        which: DocumentDate,
        date: Option<String>,
    ) -> Result<(), ClientError> {
        let id = parse_document_id(document)?;
        let date = date.as_deref().map(parse_date).transpose()?;
        self.ws.set_document_date(id, model_which(which), date)?;
        self.save()
    }

    /// Gives a document exactly the tags `tags`. Returns them as named.
    pub fn set_document_tags(
        &mut self,
        document: &str,
        tags: Vec<String>,
    ) -> Result<Vec<String>, ClientError> {
        let id = parse_document_id(document)?;
        let r = self.ws.set_document_tags(id, &tags)?;
        self.saved(r)
    }

    /// Links a document to a task (in any list I can see), or unlinks it.
    pub fn link_document(
        &mut self,
        document: &str,
        task: &str,
        linked: bool,
    ) -> Result<(), ClientError> {
        let id = parse_document_id(document)?;
        let task = parse_task_id(task)?;
        self.ws.link_document(id, task, linked)?;
        self.save()
    }

    /// Moves a document to `index` among its vault's.
    pub fn move_document(&mut self, document: &str, index: u32) -> Result<(), ClientError> {
        let id = parse_document_id(document)?;
        self.ws
            .move_document(id, usize::try_from(index).unwrap_or(usize::MAX))?;
        self.save()
    }

    /// Deletes a document, its files with it, until
    /// [`Client::restore_document`] undoes it.
    pub fn delete_document(&mut self, document: &str) -> Result<(), ClientError> {
        let id = parse_document_id(document)?;
        self.ws.delete_document(id)?;
        self.save()
    }

    /// Undoes [`Client::delete_document`] of `document` in `vault`.
    pub fn restore_document(&mut self, vault: &str, document: &str) -> Result<(), ClientError> {
        let vault = parse_list_id(vault)?;
        let id = parse_document_id(document)?;
        self.ws.restore_document(vault, id)?;
        self.save()
    }

    /// The tasks a document links that this device can see, in the order
    /// it links them.
    pub fn document_tasks(&self, document: &str) -> Result<Vec<TaskItem>, ClientError> {
        let id = parse_document_id(document)?;
        let snap = self.ws.snapshot();
        let d = snap.document(id).ok_or(ClientError::UnknownDocument)?;
        Ok(d.links
            .iter()
            .filter_map(|t| snap.task(*t))
            .map(|t| task_item(&snap, t))
            .collect())
    }

    /// The documents that link `task`, for the task screen.
    pub fn task_documents(&mut self, task: &str) -> Result<Vec<DocumentItem>, ClientError> {
        let task = parse_task_id(task)?;
        let today = self.today_date();
        let snap = self.ws.snapshot();
        snap.task(task).ok_or(ClientError::UnknownTask)?;
        Ok(snap
            .documents_of(task)
            .into_iter()
            .map(|d| item(&snap, d, today, self.ws.can_edit(d.list_id)))
            .collect())
    }

    /// Makes a task from one of a document's dates: `title`, in `list`
    /// (my Quick List with `None`), with the date as its deadline, linked
    /// to the document. Returns the task's id.
    pub fn task_from_date(
        &mut self,
        document: &str,
        which: DocumentDate,
        list: Option<String>,
        title: &str,
    ) -> Result<String, ClientError> {
        let id = parse_document_id(document)?;
        let list = match list {
            Some(l) => parse_list_id(&l)?,
            None => parse_list_id(&self.inbox()?)?,
        };
        let task = self
            .ws
            .task_from_date(id, model_which(which), list, title)?;
        self.saved(task.to_string())
    }

    /// Makes a task for a document (docs/adr/0048): in `list` (my Quick
    /// List with `None`), titled `title`, due on `deadline`
    /// (`2026-03-12`), linked to the document. Returns its id.
    pub fn add_document_task(
        &mut self,
        document: &str,
        list: Option<String>,
        title: &str,
        deadline: &str,
    ) -> Result<String, ClientError> {
        let id = parse_document_id(document)?;
        let deadline = parse_date(deadline)?;
        let list = match list {
            Some(l) => parse_list_id(&l)?,
            None => parse_list_id(&self.inbox()?)?,
        };
        let task = self.ws.document_task(id, list, title.trim(), deadline)?;
        self.saved(task.to_string())
    }

    /// Keeps the text read from file `file` of a document, for search
    /// (docs/adr/0048); `None` clears it. Text past 32 KiB is cut at a word.
    pub fn set_document_file_text(
        &mut self,
        document: &str,
        file: &str,
        text: Option<String>,
    ) -> Result<(), ClientError> {
        let id = parse_document_id(document)?;
        let file = parse_attachment_id(file)?;
        self.ws.set_document_file_text(id, file, text.as_deref())?;
        self.save()
    }

    /// The text kept from file `file` of a document, if any: `None` means
    /// it hasn't been read yet.
    pub fn document_file_text(
        &mut self,
        document: &str,
        file: &str,
    ) -> Result<Option<String>, ClientError> {
        let id = parse_document_id(document)?;
        let file = parse_attachment_id(file)?;
        let d = self.ws.document(id)?;
        Ok(d.texts.get(&file).cloned())
    }
}

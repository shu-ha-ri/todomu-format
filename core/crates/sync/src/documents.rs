//! Vaults and their documents (docs/adr/0047). A vault is a list of its
//! own kind: its key, members and log work as any list's; it holds
//! documents and no tasks, and has no share links.

use crate::op::{DocumentField, ListField, OP_ENCODING_V2, OpKind};
use crate::replica::{document_title_ok, extensions_fit};
use crate::workspace::{CommandError, Env, Workspace, extension_ok};
use chrono::NaiveDate;
use std::collections::BTreeMap;
use todomu_model::*;

impl<E: Env> Workspace<E> {
    /// Makes a vault named `name`, with me its owner. Its ops go out in
    /// `0x02` from the first one, so every device of mine has to read it
    /// first (`NeedsNewerApps`).
    pub fn create_vault(&mut self, name: impl Into<String>) -> Result<ListId, CommandError> {
        // No wait for my other devices (docs/adr/0047): a new vault holds
        // nothing an older app could lose, and an older app can't show a
        // vault anyway. It marks the vault's list incomplete until updated.
        let me = self.user_id().ok_or(CommandError::NotAllowed)?;
        self.create_list_with(
            name.into(),
            vec![
                ListField::Kind(ListKind::Vault.number()),
                ListField::OpsVersion {
                    user: me,
                    version: OP_ENCODING_V2,
                },
            ],
        )
    }

    /// `list`, if it is a vault this device shows.
    fn vault(&self, snapshot: &Snapshot, list: ListId) -> Result<(), CommandError> {
        match snapshot.list(list) {
            Some(l) if l.kind == ListKind::Vault => Ok(()),
            Some(_) => Err(CommandError::WrongKindOfList),
            None => Err(CommandError::UnknownList),
        }
    }

    /// Adds a document at the end of `vault`'s documents.
    pub fn add_document(
        &mut self,
        vault: ListId,
        title: &str,
        kind: DocumentKind,
    ) -> Result<DocumentId, CommandError> {
        let title = title.trim().to_string();
        if !document_title_ok(&title) {
            return Err(CommandError::InvalidTitle);
        }
        let snapshot = self.snapshot();
        self.vault(&snapshot, vault)?;
        let last = snapshot
            .documents
            .iter()
            .filter(|d| d.list_id == vault)
            .max_by(|a, b| document_order(a, b))
            .map(|d| d.sort_key.clone());
        let sort_key = self.key_between(last.as_ref(), None)?;
        let id = DocumentId::from_random_bytes(self.random());
        let fields = vec![
            DocumentField::Title(title),
            DocumentField::Kind(kind.number()),
            DocumentField::SortKey(sort_key),
        ];
        self.commit(vault, |_| OpKind::CreateDocument {
            document: id,
            fields,
        })?;
        Ok(id)
    }

    /// `id`, as this device shows it.
    pub fn document(&self, id: DocumentId) -> Result<Document, CommandError> {
        self.snapshot()
            .document(id)
            .cloned()
            .ok_or(CommandError::UnknownDocument)
    }

    fn update_document(
        &mut self,
        id: DocumentId,
        fields: Vec<DocumentField>,
    ) -> Result<(), CommandError> {
        let d = self.document(id)?;
        self.commit(d.list_id, |_| OpKind::UpdateDocument {
            document: id,
            fields,
        })?;
        Ok(())
    }

    /// Renames document `id`, trimmed. Refused as
    /// [`CommandError::InvalidTitle`] when empty or too long.
    pub fn set_document_title(&mut self, id: DocumentId, title: &str) -> Result<(), CommandError> {
        let title = title.trim().to_string();
        if !document_title_ok(&title) {
            return Err(CommandError::InvalidTitle);
        }
        self.update_document(id, vec![DocumentField::Title(title)])
    }

    /// Sets what kind of document `id` is.
    pub fn set_document_kind(
        &mut self,
        id: DocumentId,
        kind: DocumentKind,
    ) -> Result<(), CommandError> {
        self.update_document(id, vec![DocumentField::Kind(kind.number())])
    }

    /// Sets document `id`'s notes; `None` or only whitespace clears them.
    pub fn set_document_notes(
        &mut self,
        id: DocumentId,
        notes: Option<String>,
    ) -> Result<(), CommandError> {
        let notes = notes.filter(|n| !n.trim().is_empty());
        self.update_document(id, vec![DocumentField::Notes(notes)])
    }

    /// Sets (or with `None` clears) one of a document's dates.
    pub fn set_document_date(
        &mut self,
        id: DocumentId,
        which: DocumentDate,
        date: Option<NaiveDate>,
    ) -> Result<(), CommandError> {
        self.update_document(
            id,
            vec![DocumentField::Date {
                which: which.number(),
                date,
            }],
        )
    }

    /// Gives document `id` exactly the tags `names`, spelled as tags of
    /// mine already are. Returns its tags, by name ignoring case.
    pub fn set_document_tags(
        &mut self,
        id: DocumentId,
        names: &[String],
    ) -> Result<Vec<String>, CommandError> {
        let snapshot = self.snapshot();
        let d = snapshot.document(id).ok_or(CommandError::UnknownDocument)?;
        // Refused even when nothing would change (docs/adr/0053).
        self.check_not_viewer(d.list_id)?;
        let mut known = snapshot.all_tags();
        known.extend(
            snapshot
                .documents
                .iter()
                .flat_map(|d| d.tags.iter().map(|t| t.name.clone())),
        );
        let mut wanted: Vec<String> = Vec::new();
        for n in names {
            let name = tag_name(n).ok_or(CommandError::InvalidTag)?;
            let name = known
                .iter()
                .find(|k| tag_key(k) == tag_key(&name))
                .cloned()
                .unwrap_or(name);
            if !wanted.iter().any(|w| tag_key(w) == tag_key(&name)) {
                wanted.push(name);
            }
        }
        let has = |list: &[String], name: &str| list.iter().any(|n| tag_key(n) == tag_key(name));
        let before: Vec<String> = d.tags.iter().map(|t| t.name.clone()).collect();
        let mut fields: Vec<DocumentField> = before
            .iter()
            .filter(|n| !has(&wanted, n))
            .map(|n| DocumentField::Tag {
                name: n.clone(),
                on: false,
            })
            .collect();
        fields.extend(
            wanted
                .iter()
                .filter(|n| !has(&before, n))
                .map(|n| DocumentField::Tag {
                    name: n.clone(),
                    on: true,
                }),
        );
        if !fields.is_empty() {
            self.update_document(id, fields)?;
        }
        wanted.sort_by_key(|n| tag_key(n));
        Ok(wanted)
    }

    /// Links document `id` to `task` (`on`) or unlinks it. The task can be
    /// in any list this device shows; the link needs edit rights in the
    /// vault only.
    pub fn link_document(
        &mut self,
        id: DocumentId,
        task: TaskId,
        on: bool,
    ) -> Result<(), CommandError> {
        if on {
            self.snapshot()
                .task(task)
                .ok_or(CommandError::UnknownTask)?;
        }
        self.update_document(id, vec![DocumentField::Link { task, on }])
    }

    /// Moves a document to `index` (clamped) among its vault's documents.
    pub fn move_document(&mut self, id: DocumentId, index: usize) -> Result<(), CommandError> {
        let snapshot = self.snapshot();
        let d = snapshot.document(id).ok_or(CommandError::UnknownDocument)?;
        let mut others: Vec<&Document> = snapshot
            .documents
            .iter()
            .filter(|o| o.list_id == d.list_id && o.id != id)
            .collect();
        others.sort_by(|a, b| document_order(a, b));
        let index = index.min(others.len());
        let lower = index.checked_sub(1).map(|i| &others[i].sort_key);
        let upper = others.get(index).map(|o| &o.sort_key);
        let sort_key = self.key_between(lower, upper)?;
        self.update_document(id, vec![DocumentField::SortKey(sort_key)])
    }

    /// Deletes a document: a tombstone, which
    /// [`restore_document`](Self::restore_document) undoes. Its files go
    /// from every device with it.
    pub fn delete_document(&mut self, id: DocumentId) -> Result<(), CommandError> {
        self.update_document(id, vec![DocumentField::Deleted(true)])
    }

    /// Undoes [`delete_document`](Self::delete_document).
    pub fn restore_document(&mut self, vault: ListId, id: DocumentId) -> Result<(), CommandError> {
        let known = self
            .lists
            .get(&vault)
            .is_some_and(|s| s.overlay().has_document(vault, id));
        if !known {
            return Err(CommandError::UnknownDocument);
        }
        self.commit(vault, |_| OpKind::UpdateDocument {
            document: id,
            fields: vec![DocumentField::Deleted(false)],
        })?;
        Ok(())
    }

    /// Adds a file to a document: refused past 20 files (`TooManyFiles`),
    /// or as [`add_attachment`](Self::add_attachment) is.
    pub fn add_document_file(
        &mut self,
        document: DocumentId,
        mut attachment: Attachment,
    ) -> Result<AttachmentId, CommandError> {
        let d = self.document(document)?;
        if d.attachments.len() >= DOCUMENT_FILES_MAX {
            return Err(CommandError::TooManyFiles);
        }
        attachment.name = attachment.name.trim().to_string();
        if attachment.validate().is_err() {
            return Err(CommandError::NotAllowed);
        }
        let id = AttachmentId::from_random_bytes(self.random());
        self.update_document(
            document,
            vec![DocumentField::File {
                id,
                attachment: Some(attachment),
            }],
        )?;
        Ok(id)
    }

    /// Removes file `id` from a document, and the text read from it.
    pub fn remove_document_file(
        &mut self,
        document: DocumentId,
        id: AttachmentId,
    ) -> Result<(), CommandError> {
        let mut fields = vec![DocumentField::File {
            id,
            attachment: None,
        }];
        if self.document(document)?.texts.contains_key(&id) {
            fields.push(DocumentField::FileText { id, text: None });
        }
        self.update_document(document, fields)
    }

    /// Keeps `text`, read from file `id` (docs/adr/0048), for search; `None`
    /// or blank text clears it. Text past [`FILE_TEXT_MAX`] bytes is cut at
    /// the last space before it.
    pub fn set_document_file_text(
        &mut self,
        document: DocumentId,
        id: AttachmentId,
        text: Option<&str>,
    ) -> Result<(), CommandError> {
        let d = self.document(document)?;
        if !d.attachments.iter().any(|a| a.id == id) {
            return Err(CommandError::NotAllowed);
        }
        let text = text.map(str::trim).filter(|t| !t.is_empty()).map(cut_text);
        if d.texts.get(&id) == text.as_ref() {
            return Ok(());
        }
        self.update_document(document, vec![DocumentField::FileText { id, text }])
    }

    /// The full record of file `id` on `document` of `list`, as
    /// [`attachment`](Self::attachment).
    pub fn document_file(
        &self,
        list: ListId,
        document: DocumentId,
        id: AttachmentId,
    ) -> Option<Attachment> {
        if self.declining.contains(&list) {
            return None;
        }
        let state = self.lists.get(&list)?;
        state.overlay().document_file(list, document, id).cloned()
    }

    /// Sets or deletes extension field `name` on a document, as
    /// [`set_task_extension`](Self::set_task_extension).
    pub fn set_document_extension(
        &mut self,
        id: DocumentId,
        name: &str,
        value: Option<Vec<u8>>,
    ) -> Result<(), CommandError> {
        let fields = [(name.to_string(), value.clone())];
        if !extension_ok(name, value.as_deref())
            || !extensions_fit(&self.document_extensions(id), &fields)
        {
            return Err(CommandError::InvalidExtension);
        }
        self.update_document(
            id,
            vec![DocumentField::Extension {
                name: name.to_string(),
                value,
            }],
        )
    }

    /// A document's extension fields (docs/adr/0046).
    pub fn document_extensions(&self, id: DocumentId) -> BTreeMap<String, Vec<u8>> {
        let Some(list) = self.snapshot().document(id).map(|d| d.list_id) else {
            return BTreeMap::new();
        };
        self.lists
            .get(&list)
            .map(|s| s.overlay().document_extensions(list, id))
            .unwrap_or_default()
    }

    /// Makes a task from one of a document's dates (docs/adr/0047): in
    /// `list`, titled `title`, with the date as its deadline, linked to
    /// the document.
    pub fn task_from_date(
        &mut self,
        document: DocumentId,
        which: DocumentDate,
        list: ListId,
        title: &str,
    ) -> Result<TaskId, CommandError> {
        let d = self.document(document)?;
        let date = d.dates.get(which).ok_or(CommandError::UnknownDocument)?;
        if self.snapshot().list(list).map(|l| l.kind) != Some(ListKind::Tasks) {
            return Err(CommandError::WrongKindOfList);
        }
        self.document_task(document, list, title, date)
    }

    /// Makes a task for a document (docs/adr/0048): in `list`, titled
    /// `title`, due on `deadline`, linked to the document.
    pub fn document_task(
        &mut self,
        document: DocumentId,
        list: ListId,
        title: &str,
        deadline: NaiveDate,
    ) -> Result<TaskId, CommandError> {
        let vault = self.document(document)?.list_id;
        if self.snapshot().list(list).map(|l| l.kind) != Some(ListKind::Tasks) {
            return Err(CommandError::WrongKindOfList);
        }
        // Both lists are written: refused before either is if I only view
        // one of them (docs/adr/0053).
        self.check_not_viewer(vault)?;
        self.check_not_viewer(list)?;
        let task = self.add_task(list, None, title)?;
        self.set_deadline(task, Some(When::Date(deadline)))?;
        self.link_document(document, task, true)?;
        Ok(task)
    }
}

/// `text` within [`FILE_TEXT_MAX`] bytes: cut at the last whitespace before
/// the limit, or at a character when there is none.
fn cut_text(text: &str) -> String {
    if text.len() <= FILE_TEXT_MAX {
        return text.to_string();
    }
    let mut end = FILE_TEXT_MAX;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let head = &text[..end];
    let at = head
        .rfind(char::is_whitespace)
        .filter(|&i| i > 0)
        .unwrap_or(end);
    head[..at].trim_end().to_string()
}

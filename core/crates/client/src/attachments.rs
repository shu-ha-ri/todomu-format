//! Attachments (docs/adr/0026, docs/process/attachments-brief.md), on
//! tasks and on documents (docs/adr/0047): every call that takes a task's
//! id takes a document's too.
//!
//! The app stores the encrypted chunks, named by their hash; the core
//! seals and opens them and keeps the index of what this device holds
//! (`todomu_sync::FileIndex`, in the `app/files` record). Uploads being
//! sealed live in memory only: one cut off by the app quitting is
//! cancelled, and its chunks are deleted with the next
//! [`Client::take_chunk_deletions`].

use crate::records::*;
use crate::text::parse_attachment_id;
use crate::{Client, ClientError, Env};
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto::{FileId, FileKey, FileOpener, FileSealer, chunk_hash};
use todomu_model::{Attachment, AttachmentInfo, DocumentId, ListId, Place, TaskId};
use todomu_protocol::ChunkHash;
use todomu_sync::{
    FileEntry, FileHolder, FileIndex, FileState, Workspace, hash_hex, parse_hash_hex,
};
use zeroize::Zeroizing;

/// The index's record (`app/files`).
pub(crate) const RECORD: &str = "files";

/// Restores the index from its record, if there is one.
pub(crate) fn restore<E: Env>(ws: &mut Workspace<E>, app: &BTreeMap<String, Zeroizing<Vec<u8>>>) {
    if let Some(bytes) = app.get(RECORD) {
        *ws.files_mut() = FileIndex::decode(bytes);
    }
}

/// An attachment being sealed.
pub(crate) struct Upload {
    list: ListId,
    holder: FileHolder,
    name: String,
    media_type: String,
    size: u64,
    thumbnail: Option<Vec<u8>>,
    file_id: FileId,
    key: FileKey,
    /// `None` for a file that goes inline.
    sealer: Option<FileSealer>,
    inline: Zeroizing<Vec<u8>>,
    /// Plaintext bytes taken so far.
    taken: u64,
    sealed: Vec<ChunkHash>,
}

impl std::fmt::Debug for Upload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upload")
            .field("size", &self.size)
            .field("taken", &self.taken)
            .field("sealed", &self.sealed.len())
            .finish_non_exhaustive()
    }
}

fn internal(e: impl std::fmt::Display) -> ClientError {
    ClientError::Internal {
        reason: e.to_string(),
    }
}

fn unknown_upload() -> ClientError {
    ClientError::invalid("no such upload under way")
}

fn state(s: FileState) -> AttachmentState {
    match s {
        FileState::Here => AttachmentState::Here,
        FileState::Uploading { done, total } => AttachmentState::Uploading { done, total },
        FileState::Downloading { done, total } => AttachmentState::Downloading { done, total },
        FileState::NotDownloaded => AttachmentState::NotDownloaded,
        FileState::Waiting => AttachmentState::Waiting,
        FileState::Unavailable => AttachmentState::Unavailable,
    }
}

fn hexes(hashes: &[ChunkHash]) -> Vec<String> {
    hashes.iter().map(hash_hex).collect()
}

impl<E: Env> Client<E> {
    /// What `holder` names, a task or a document this device shows: its
    /// list and files.
    fn holder(
        &self,
        holder: &str,
    ) -> Result<(ListId, FileHolder, Vec<AttachmentInfo>), ClientError> {
        let id = uuid::Uuid::try_parse(holder)
            .map_err(|_| ClientError::invalid(format!("not a task or document id: {holder:?}")))?;
        let snap = self.ws.snapshot();
        if let Some(t) = snap.task(TaskId(id)) {
            return Ok((t.list_id, FileHolder::Task(t.id), t.attachments.clone()));
        }
        if let Some(d) = snap.document(DocumentId(id)) {
            return Ok((d.list_id, FileHolder::Document(d.id), d.attachments.clone()));
        }
        Err(ClientError::UnknownTask)
    }

    /// The full record of file `id` on `holder`, as this device sees it.
    fn file_of(
        &self,
        list: ListId,
        holder: FileHolder,
        id: todomu_model::AttachmentId,
    ) -> Option<Attachment> {
        match holder {
            FileHolder::Task(t) => self.ws.attachment(list, t, id),
            FileHolder::Document(d) => self.ws.document_file(list, d, id),
        }
    }

    /// The attachment `attachment` on `task` (or document), as this device
    /// sees it.
    fn file_entry(&self, task: &str, attachment: &str) -> Result<FileEntry, ClientError> {
        let (list, holder, infos) = self.holder(task)?;
        let id = parse_attachment_id(attachment)?;
        let added_ms = infos
            .iter()
            .find(|a| a.id == id)
            .map_or(0, |a| a.added.wall_ms);
        let attachment = self
            .file_of(list, holder, id)
            .ok_or_else(|| ClientError::invalid("unknown attachment"))?;
        Ok(FileEntry {
            list,
            holder,
            id,
            attachment,
            added_ms,
        })
    }

    /// Chunks sealed for uploads not finished yet: never garbage.
    fn sealing(&self) -> BTreeSet<ChunkHash> {
        self.uploads
            .values()
            .flat_map(|u| u.sealed.iter().copied())
            .collect()
    }

    /// Starts attaching a file of `size` bytes to `task`. The app checks
    /// nothing itself: a file over 10 MiB is refused here with
    /// [`ClientError::FileTooLarge`] before anything is read, as are a
    /// name, media type or thumbnail the attachment can't have. Returns
    /// the upload's id for [`Client::seal_attachment_chunk`].
    pub fn begin_attachment(
        &mut self,
        task: &str,
        name: &str,
        media_type: &str,
        size: u64,
        thumbnail: Option<Vec<u8>>,
    ) -> Result<String, ClientError> {
        if size > Attachment::MAX_SIZE {
            return Err(ClientError::FileTooLarge {
                limit: Attachment::MAX_SIZE,
            });
        }
        let (list, holder, infos) = self.holder(task)?;
        // A viewer's file is refused before it is read (docs/adr/0053).
        self.ws.check_not_viewer(list)?;
        if matches!(holder, FileHolder::Document(_))
            && infos.len() >= todomu_model::DOCUMENT_FILES_MAX
        {
            return Err(ClientError::TooManyFiles);
        }
        let name = name.trim().to_string();
        // The limits on what isn't the file, checked before it is read.
        let probe = Attachment {
            name: name.clone(),
            media_type: media_type.to_string(),
            size: 0,
            file_id: [0; 16],
            key: [0; 32],
            chunks: Vec::new(),
            thumbnail: thumbnail.clone(),
            places: vec![Place::Inline(Vec::new())],
        };
        if let Err(e) = probe.validate() {
            return Err(ClientError::invalid(e.to_string()));
        }
        let key = FileKey::generate().map_err(internal)?;
        let file_id = FileId::generate().map_err(internal)?;
        let inline = size <= Attachment::MAX_INLINE as u64;
        let mut b = [0u8; 16];
        self.ws.env_mut().fill_random(&mut b);
        let upload: String = b.iter().map(|x| format!("{x:02x}")).collect();
        self.uploads.insert(
            upload.clone(),
            Upload {
                list,
                holder,
                name,
                media_type: media_type.to_string(),
                size,
                thumbnail,
                file_id,
                sealer: (!inline).then(|| FileSealer::new(&key, file_id)),
                key,
                inline: Zeroizing::new(Vec::new()),
                taken: 0,
                sealed: Vec::new(),
            },
        );
        Ok(upload)
    }

    /// The next plaintext piece of the file, in order: exactly 1 MiB
    /// (`1 << 20`) except the last. Returns the sealed chunk for the app
    /// to store under its hash, or `None` for a file of at most 32 KiB,
    /// which goes inline in the task.
    pub fn seal_attachment_chunk(
        &mut self,
        upload: &str,
        plaintext: Vec<u8>,
    ) -> Result<Option<SealedChunk>, ClientError> {
        let plaintext = Zeroizing::new(plaintext);
        let u = self.uploads.get_mut(upload).ok_or_else(unknown_upload)?;
        let taken = u.taken + plaintext.len() as u64;
        if taken > u.size {
            return Err(ClientError::invalid("more bytes than the file's size"));
        }
        let Some(sealer) = u.sealer.as_mut() else {
            u.inline.extend_from_slice(&plaintext);
            u.taken = taken;
            return Ok(None);
        };
        let n = Attachment::chunk_count(u.size);
        let last = u.sealed.len() as u64 + 1 == n;
        let want = if last {
            u.size - (n - 1) * Attachment::CHUNK
        } else {
            Attachment::CHUNK
        };
        if u.sealed.len() as u64 >= n || plaintext.len() as u64 != want {
            return Err(ClientError::invalid(
                "each piece is 1 MiB, the last one the rest of the file",
            ));
        }
        let bytes = sealer
            .seal_chunk(&plaintext, last)
            .map_err(|e| ClientError::invalid(e.to_string()))?;
        let hash = chunk_hash(&bytes);
        u.sealed.push(hash);
        u.taken = taken;
        self.ws.files_mut().hold(hash, bytes.len());
        // Saved, so the chunk is known (and deleted if the upload never
        // finishes) whatever happens next.
        self.save()?;
        Ok(Some(SealedChunk {
            hash: hash_hex(&hash),
            bytes,
        }))
    }

    /// Adds the attachment to its task once every piece was sealed; its
    /// chunks go to the relay with the next sync rounds. Returns the
    /// attachment's id. If it fails, the upload is still there to cancel.
    pub fn finish_attachment(&mut self, upload: &str) -> Result<String, ClientError> {
        let u = self.uploads.get(upload).ok_or_else(unknown_upload)?;
        if u.taken != u.size {
            return Err(ClientError::invalid("the file isn't sealed to its end"));
        }
        let (chunks, places) = match &u.sealer {
            None => (Vec::new(), vec![Place::Inline(u.inline.to_vec())]),
            Some(_) => {
                if u.sealed.len() as u64 != Attachment::chunk_count(u.size) {
                    return Err(ClientError::invalid("the file isn't sealed to its end"));
                }
                (u.sealed.clone(), vec![Place::Relay])
            }
        };
        let attachment = Attachment {
            name: u.name.clone(),
            media_type: u.media_type.clone(),
            size: u.size,
            file_id: *u.file_id.as_bytes(),
            key: *u.key.expose_bytes(),
            chunks,
            thumbnail: u.thumbnail.clone(),
            places,
        };
        let relayed = u.sealer.is_some();
        let id = match (u.list, u.holder) {
            (list, FileHolder::Task(task)) => self.ws.add_attachment(list, task, attachment)?,
            (_, FileHolder::Document(d)) => self.ws.add_document_file(d, attachment)?,
        };
        if relayed {
            self.ws.files_mut().start_upload(id);
        }
        self.uploads.remove(upload);
        self.saved(id.to_string())
    }

    /// Stops an upload. Returns the hashes of the chunks it stored, to
    /// delete.
    pub fn cancel_attachment(&mut self, upload: &str) -> Vec<String> {
        let Some(u) = self.uploads.remove(upload) else {
            return Vec::new();
        };
        self.ws.files_mut().drop_chunks(&u.sealed);
        let _ = self.save();
        hexes(&u.sealed)
    }

    /// The task's (or document's) files, in the order added, with where
    /// each stands here.
    pub fn attachments(&self, task: &str) -> Vec<AttachmentItem> {
        let Ok((list, holder, infos)) = self.holder(task) else {
            return Vec::new();
        };
        infos
            .iter()
            .filter_map(|info| {
                let attachment = self.file_of(list, holder, info.id)?;
                let e = FileEntry {
                    list,
                    holder,
                    id: info.id,
                    attachment,
                    added_ms: info.added.wall_ms,
                };
                Some(AttachmentItem {
                    id: info.id.to_string(),
                    name: e.attachment.name.clone(),
                    media_type: e.attachment.media_type.clone(),
                    size: e.attachment.size,
                    state: state(self.ws.files().state(&e)),
                    thumbnail: e.attachment.thumbnail,
                })
            })
            .collect()
    }

    /// Removes a file from its task, for everyone in the list. Its chunks
    /// come back from [`Client::take_chunk_deletions`] on every device.
    pub fn remove_attachment(&mut self, task: &str, attachment: &str) -> Result<(), ClientError> {
        let e = self.file_entry(task, attachment)?;
        match e.holder {
            FileHolder::Task(t) => self.ws.remove_attachment(e.list, t, e.id)?,
            FileHolder::Document(d) => self.ws.remove_document_file(d, e.id)?,
        }
        self.save()
    }

    /// Fetches a file with the next sync rounds, also with automatic
    /// downloads off or after its space was freed.
    pub fn download_attachment(&mut self, task: &str, attachment: &str) -> Result<(), ClientError> {
        let e = self.file_entry(task, attachment)?;
        self.ws.files_mut().request(e.id);
        self.save()
    }

    /// An inline file's bytes; `None` for a file in chunks.
    pub fn inline_attachment(
        &self,
        task: &str,
        attachment: &str,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        let e = self.file_entry(task, attachment)?;
        Ok(e.attachment.inline().map(<[u8]>::to_vec))
    }

    /// The file's chunk hashes in order (empty for an inline file): read
    /// each stored chunk and open it with
    /// [`Client::open_attachment_chunk`].
    pub fn attachment_chunks(
        &self,
        task: &str,
        attachment: &str,
    ) -> Result<Vec<String>, ClientError> {
        let e = self.file_entry(task, attachment)?;
        Ok(hexes(&e.attachment.chunks))
    }

    /// Checks chunk `index` of the file against its hash and decrypts it.
    pub fn open_attachment_chunk(
        &self,
        task: &str,
        attachment: &str,
        index: u32,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, ClientError> {
        let e = self.file_entry(task, attachment)?;
        let a = &e.attachment;
        let opener = FileOpener::new(
            &FileKey::from_bytes(a.key),
            FileId::from_bytes(a.file_id),
            &a.chunks,
            a.size,
        )
        .map_err(|err| ClientError::invalid(err.to_string()))?;
        let plain = opener
            .open_chunk(index, &ciphertext)
            .map_err(|err| ClientError::invalid(format!("the chunk doesn't open: {err}")))?;
        Ok(plain.to_vec())
    }

    /// "Download attachments automatically" on this device (on unless
    /// set; the web app turns it off at its first launch). Kept with the
    /// device's records.
    pub fn set_auto_download(&mut self, on: bool) -> Result<(), ClientError> {
        self.ws.files_mut().set_auto_download(on);
        self.save()
    }

    /// Whether attachments download automatically on this device
    /// ([`Client::set_auto_download`]).
    pub fn auto_download(&self) -> bool {
        self.ws.files().auto_download()
    }

    /// Bytes of chunks this device keeps.
    pub fn attachment_storage(&self) -> u64 {
        self.ws.files().held_bytes()
    }

    /// Frees the space files take here: every chunk the relay surely
    /// still has (confirmed within its 14 days less a day), except what
    /// an upload still needs; the rest stays, as it may be the last copy. Returns the
    /// hashes to delete. The files download again when asked for
    /// ([`Client::download_attachment`]).
    pub fn free_attachment_storage(&mut self) -> Vec<String> {
        let catalog = self.ws.file_catalog();
        let keep = self.sealing();
        let now = self.ws.env_mut().now_ms();
        let gone = self.ws.files_mut().free(&catalog, &keep, now);
        let _ = self.save();
        hexes(&gone)
    }

    /// At launch, after opening the client: the hashes the app's chunk
    /// store holds. The core forgets chunks it thought were here but
    /// aren't (a restored backup, a lost file), so they download again,
    /// and returns stored names nothing needs any more (orphans from a
    /// crash or an identity switch, or not a hash at all): delete them.
    pub fn reconcile_chunks(&mut self, stored: Vec<String>) -> Vec<String> {
        let mut out = Vec::new();
        let mut set = BTreeSet::new();
        for s in stored {
            match parse_hash_hex(&s) {
                Some(h) if hash_hex(&h) == s => {
                    set.insert(h);
                }
                _ => out.push(s),
            }
        }
        let catalog = self.ws.file_catalog();
        let keep = self.sealing();
        let gone = self.ws.files_mut().reconcile(&set, &catalog, &keep);
        let _ = self.save();
        out.extend(hexes(&gone));
        out
    }

    /// Opening found these chunk files of the attachment missing or
    /// unreadable: the core forgets them and fetches them again (as
    /// [`Client::download_attachment`]).
    pub fn chunks_missing(
        &mut self,
        task: &str,
        attachment: &str,
        hashes: Vec<String>,
    ) -> Result<(), ClientError> {
        let e = self.file_entry(task, attachment)?;
        let mut lost = Vec::new();
        for s in &hashes {
            let h = parse_hash_hex(s).ok_or_else(|| ClientError::invalid("not a chunk hash"))?;
            if !e.attachment.chunks.contains(&h) {
                return Err(ClientError::invalid("not a chunk of this attachment"));
            }
            lost.push(h);
        }
        let files = self.ws.files_mut();
        for h in &lost {
            files.forget(h);
        }
        files.request(e.id);
        self.save()
    }

    /// Stops a download that is waiting or under way: the attachment goes
    /// back to `NotDownloaded`, and automatic downloads leave it until
    /// [`Client::download_attachment`]. Returns the hashes already fetched
    /// for it that no other file here uses, to delete. A file that is
    /// here (or uploading) stays as it is.
    pub fn cancel_download(
        &mut self,
        task: &str,
        attachment: &str,
    ) -> Result<Vec<String>, ClientError> {
        let e = self.file_entry(task, attachment)?;
        if matches!(
            self.ws.files().state(&e),
            FileState::Here | FileState::Uploading { .. }
        ) {
            return Ok(Vec::new());
        }
        let catalog = self.ws.file_catalog();
        let gone = self.ws.files_mut().cancel(&e, &catalog);
        self.save()?;
        Ok(hexes(&gone))
    }

    /// Chunks no longer needed here (the attachment was removed, its task
    /// deleted, its list left, its upload cancelled): delete them. Call
    /// after every sync round and edit.
    pub fn take_chunk_deletions(&mut self) -> Vec<String> {
        let catalog = self.ws.file_catalog();
        let keep = self.sealing();
        let gone = self.ws.files_mut().take_deletions(&catalog, &keep);
        if !gone.is_empty() {
            let _ = self.save();
        }
        hexes(&gone)
    }
}

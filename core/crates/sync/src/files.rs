//! What a device knows about attachment files (docs/adr/0026): which
//! encrypted chunks it holds, which the relay confirmed, which files are
//! wanted here. The app keeps the chunk bytes; this index is all the core
//! keeps, sealed in the client's `app/files` record.
//!
//! Everything about a file comes from two places: its [`Attachment`] in
//! the list (the chunk hashes) and this index. Chunks of attachments that
//! are no longer in any list this device follows are garbage
//! ([`FileIndex::take_deletions`]).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use todomu_model::{Attachment, AttachmentId, DocumentId, ListId, Place, TaskId};
use todomu_protocol::{ChunkHash, FILE_STAY_MS};

/// Freeing space keeps a chunk unless the relay confirmed it this much
/// less than [`FILE_STAY_MS`] ago, so the relay's copy outlives the
/// device's by at least a day.
pub const FREE_MARGIN_MS: u64 = 24 * 60 * 60 * 1000;

/// What a file hangs off: a task, or a document (docs/adr/0047).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileHolder {
    /// Attached to this task.
    Task(TaskId),
    /// Attached to this document.
    Document(DocumentId),
}

/// One attachment of a list this device follows, on a task or document
/// it shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// The list it's in.
    pub list: ListId,
    /// The task or document it hangs off.
    pub holder: FileHolder,
    /// The attachment's id.
    pub id: AttachmentId,
    /// The attachment as the list holds it: name, size, chunk hashes,
    /// where the chunks travel.
    pub attachment: Attachment,
    /// When it was added (its latest write, by the writer's clock): its
    /// chunks went to the relay then, so the relay keeps them at least
    /// until 14 days after.
    pub added_ms: u64,
}

impl FileEntry {
    /// Whether every device keeps it, whatever the download setting: a
    /// document's file (docs/adr/0047).
    pub fn kept(&self) -> bool {
        matches!(self.holder, FileHolder::Document(_))
    }

    /// Whether its chunks travel through the relay's mailbox.
    pub fn at_relay(&self) -> bool {
        !self.attachment.chunks.is_empty() && self.attachment.places.contains(&Place::Relay)
    }

    /// The ciphertext length of chunk `i`.
    pub fn chunk_len(&self, i: usize) -> u64 {
        let n = self.attachment.chunks.len() as u64;
        let i = i as u64;
        let plain = if i + 1 < n {
            Attachment::CHUNK
        } else {
            self.attachment.size - (n - 1) * Attachment::CHUNK
        };
        plain + todomu_crypto::FILE_CHUNK_OVERHEAD as u64
    }
}

/// Where a file stands on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState {
    /// Every chunk is here (or the file is inline in the list).
    Here,
    /// Added here, and its chunks are still going to the relay.
    Uploading {
        /// Chunks the relay has.
        done: u32,
        /// Chunks in the file.
        total: u32,
    },
    /// Some chunks are here, the rest are being fetched.
    Downloading {
        /// Chunks held here.
        done: u32,
        /// Chunks in the file.
        total: u32,
    },
    /// Not here, and not wanted here (or it doesn't travel through the
    /// relay): it downloads when asked for.
    NotDownloaded,
    /// Wanted here, but no chunk has arrived yet.
    Waiting,
    /// Wanted here, but the relay lacks a chunk this device doesn't hold;
    /// the list's devices are asked for it.
    Unavailable,
}

/// This device's file index. Saved by the client.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIndex {
    /// "Only when opened": automatic downloads off (default: on).
    manual: bool,
    /// Chunks the app stores for this device, with their length.
    held: BTreeMap<ChunkHash, u32>,
    /// Chunks the relay has, as far as this device knows, with when this
    /// device last uploaded each (by its clock), which starts the relay's
    /// 14 days again; 0 when it only saw the chunk there (said to be there,
    /// or fetched), so its stay may end any time. The relay may have let
    /// them go since.
    at_relay: BTreeMap<ChunkHash, u64>,
    /// Attachments added on this device whose chunks still go to the
    /// relay.
    uploads: BTreeSet<AttachmentId>,
    /// Attachments asked for here ("download").
    requested: BTreeSet<AttachmentId>,
    /// Attachments whose chunks were freed here: not downloaded again
    /// automatically, only when asked for.
    freed: BTreeSet<AttachmentId>,
    /// Chunks the relay didn't have, and when the list's devices were
    /// last asked for them (0: not yet).
    missing: BTreeMap<ChunkHash, u64>,
    /// Chunks the app stored that nothing here wants any more (a download
    /// cancelled while its chunk was on the way): for the app to delete.
    discard: BTreeSet<ChunkHash>,
}

#[derive(Serialize, Deserialize)]
enum Stored {
    V1(FileIndex),
}

/// A chunk hash as lowercase hex, the app's name for the chunk.
pub fn hash_hex(h: &ChunkHash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// A lowercase (or uppercase) hex SHA-256.
pub fn parse_hash_hex(s: &str) -> Option<ChunkHash> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

impl FileIndex {
    /// The bytes the client saves; [`FileIndex::decode`] reads them.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(&Stored::V1(self.clone())).expect("the index always serializes")
    }

    /// A damaged or unknown record is an empty index: the app's chunks
    /// are then garbage and deleted, and files download again.
    pub fn decode(bytes: &[u8]) -> Self {
        match postcard::from_bytes(bytes) {
            Ok(Stored::V1(i)) => i,
            Err(_) => Self::default(),
        }
    }

    /// Whether files download on their own (the default), rather than
    /// only when opened.
    pub fn auto_download(&self) -> bool {
        !self.manual
    }

    /// Turns automatic downloads on or off. Turning them on wants freed
    /// files again too.
    pub fn set_auto_download(&mut self, on: bool) {
        self.manual = !on;
        if on {
            // "Automatically" means every file again, freed ones too.
            self.freed.clear();
        }
    }

    /// Bytes of chunks this device holds.
    pub fn held_bytes(&self) -> u64 {
        self.held.values().map(|&n| u64::from(n)).sum()
    }

    /// Whether the app stores chunk `h` for this device.
    pub fn holds(&self, h: &ChunkHash) -> bool {
        self.held.contains_key(h)
    }

    /// The length in bytes of chunk `h`, if it's held here.
    pub fn held_len(&self, h: &ChunkHash) -> Option<u32> {
        self.held.get(h).copied()
    }

    /// Whether the relay has chunk `h`, as far as this device knows.
    pub fn is_at_relay(&self, h: &ChunkHash) -> bool {
        self.at_relay.contains_key(h)
    }

    /// When the relay last confirmed `h`, if it did.
    pub fn at_relay_since(&self, h: &ChunkHash) -> Option<u64> {
        self.at_relay.get(h).copied()
    }

    /// Whether the relay surely still holds `h` for a while: confirmed
    /// within [`FILE_STAY_MS`] less [`FREE_MARGIN_MS`].
    fn safe_at_relay(&self, h: &ChunkHash, now_ms: u64) -> bool {
        self.at_relay
            .get(h)
            .is_some_and(|&at| at > 0 && now_ms.saturating_sub(at) < FILE_STAY_MS - FREE_MARGIN_MS)
    }

    /// Whether the relay said it doesn't have chunk `h`, and it hasn't
    /// turned up since.
    pub fn is_missing(&self, h: &ChunkHash) -> bool {
        self.missing.contains_key(h)
    }

    /// For a missing chunk, when the list's devices were last asked for
    /// it, in ms by this device's clock: `Some(0)` if not yet, `None` if
    /// it isn't missing.
    pub fn missing_asked_at(&self, h: &ChunkHash) -> Option<u64> {
        self.missing.get(h).copied()
    }

    /// Whether `id` was added here and its chunks still go to the relay.
    pub fn is_upload(&self, id: &AttachmentId) -> bool {
        self.uploads.contains(id)
    }

    /// The attachments still uploading from here.
    pub fn uploads(&self) -> impl Iterator<Item = &AttachmentId> {
        self.uploads.iter()
    }

    /// The app stored this chunk.
    pub fn hold(&mut self, h: ChunkHash, len: usize) {
        self.held.insert(h, u32::try_from(len).unwrap_or(u32::MAX));
        self.missing.remove(&h);
        self.discard.remove(&h);
    }

    /// The app no longer has this chunk: a file using it downloads it
    /// again (if wanted here).
    pub fn forget(&mut self, h: &ChunkHash) {
        self.held.remove(h);
    }

    /// The app stored a chunk nothing here wants: it goes with the next
    /// [`FileIndex::take_deletions`].
    pub fn discard(&mut self, h: ChunkHash) {
        if !self.held.contains_key(&h) {
            self.discard.insert(h);
        }
    }

    /// The app's chunk store holds `stored`, at launch. Chunks the index
    /// has that aren't stored are forgotten (they download again); stored
    /// chunks of `files` the index doesn't know are taken in. Returns the
    /// stored chunks nothing needs (nor `keep`), for the app to delete.
    pub fn reconcile(
        &mut self,
        stored: &BTreeSet<ChunkHash>,
        files: &[FileEntry],
        keep: &BTreeSet<ChunkHash>,
    ) -> Vec<ChunkHash> {
        self.held.retain(|h, _| stored.contains(h));
        let mut lens: BTreeMap<ChunkHash, u64> = BTreeMap::new();
        for e in files {
            for (i, h) in e.attachment.chunks.iter().enumerate() {
                lens.entry(*h).or_insert_with(|| e.chunk_len(i));
            }
        }
        let mut gone = Vec::new();
        for h in stored {
            if self.held.contains_key(h) || keep.contains(h) {
                continue;
            }
            match lens.get(h) {
                Some(&len) if !self.discard.contains(h) => {
                    self.hold(*h, usize::try_from(len).unwrap_or(usize::MAX));
                }
                _ => gone.push(*h),
            }
        }
        self.discard.clear();
        gone
    }

    /// Chunks the app should delete: `hashes` and forgotten.
    pub fn drop_chunks(&mut self, hashes: &[ChunkHash]) {
        for h in hashes {
            self.held.remove(h);
        }
    }

    /// The relay took my upload of `h` now: it keeps it 14 days from now.
    pub fn confirm_at_relay(&mut self, h: ChunkHash, now_ms: u64) {
        self.at_relay.insert(h, now_ms);
        self.missing.remove(&h);
    }

    /// The relay has `h` (it said so, or sent it). It keeps it 14 days
    /// from its latest upload, which was at `since` or later (0: unknown).
    /// Keeps a later time already known, such as my own upload.
    pub fn seen_at_relay(&mut self, h: ChunkHash, since: u64) {
        let at = self.at_relay.entry(h).or_insert(0);
        *at = (*at).max(since);
        self.missing.remove(&h);
    }

    /// The relay no longer has it (it said so).
    pub fn gone_from_relay(&mut self, h: &ChunkHash) {
        self.at_relay.remove(h);
    }

    /// The relay said it doesn't have `h`: ask the list's devices for it.
    pub fn mark_missing(&mut self, h: ChunkHash) {
        self.at_relay.remove(&h);
        self.missing.entry(h).or_insert(0);
    }

    /// The list's devices were asked for missing chunk `h` at `now_ms`.
    pub fn asked_for(&mut self, h: &ChunkHash, now_ms: u64) {
        if let Some(at) = self.missing.get_mut(h) {
            *at = now_ms.max(1);
        }
    }

    /// The relay has it again.
    pub fn found(&mut self, h: &ChunkHash) {
        self.seen_at_relay(*h, 0);
    }

    /// An attachment added here: its chunks go to the relay.
    pub fn start_upload(&mut self, id: AttachmentId) {
        self.uploads.insert(id);
    }

    /// Every chunk of `id` reached the relay.
    pub fn upload_done(&mut self, id: &AttachmentId) {
        self.uploads.remove(id);
    }

    /// Asked for on this device: downloaded even with automatic downloads
    /// off, or after it was freed.
    pub fn request(&mut self, id: AttachmentId) {
        self.requested.insert(id);
        self.freed.remove(&id);
    }

    /// Not wanted here any more (a download cancelled): not fetched again
    /// automatically, only when asked for. Returns the file's chunks held
    /// here that no other file in `files` still uses, forgotten, for the
    /// app to delete.
    pub fn cancel(&mut self, e: &FileEntry, files: &[FileEntry]) -> Vec<ChunkHash> {
        self.requested.remove(&e.id);
        self.freed.insert(e.id);
        let used: BTreeSet<ChunkHash> = files
            .iter()
            .filter(|o| {
                o.id != e.id
                    && o.attachment
                        .chunks
                        .iter()
                        .any(|h| e.attachment.chunks.contains(h))
            })
            .filter(|o| {
                self.wants(o)
                    || self.uploads.contains(&o.id)
                    || o.attachment.chunks.iter().all(|h| self.holds(h))
            })
            .flat_map(|o| o.attachment.chunks.iter().copied())
            .collect();
        let mut gone = Vec::new();
        for h in &e.attachment.chunks {
            if self.held.contains_key(h) && !used.contains(h) && !gone.contains(h) {
                self.held.remove(h);
                gone.push(*h);
            }
        }
        gone
    }

    /// Whether this device fetches the file's chunks: a document's always
    /// (docs/adr/0047).
    pub fn wants(&self, e: &FileEntry) -> bool {
        e.kept() || self.requested.contains(&e.id) || (!self.manual && !self.freed.contains(&e.id))
    }

    /// Where `e` stands here.
    pub fn state(&self, e: &FileEntry) -> FileState {
        let a = &e.attachment;
        if a.inline().is_some() {
            return FileState::Here;
        }
        let total = count(a.chunks.len());
        let held = a.chunks.iter().filter(|h| self.holds(h)).count();
        if held == a.chunks.len() {
            if self.uploads.contains(&e.id) {
                let done = a.chunks.iter().filter(|h| self.is_at_relay(h)).count();
                if done < a.chunks.len() {
                    return FileState::Uploading {
                        done: count(done),
                        total,
                    };
                }
            }
            return FileState::Here;
        }
        if !self.wants(e) || !e.at_relay() {
            return FileState::NotDownloaded;
        }
        let unavailable = a
            .chunks
            .iter()
            .any(|h| !self.holds(h) && self.is_missing(h));
        if unavailable {
            FileState::Unavailable
        } else if held > 0 {
            FileState::Downloading {
                done: count(held),
                total,
            }
        } else {
            FileState::Waiting
        }
    }

    /// Frees the space files take here: every chunk the relay surely
    /// still has (confirmed within [`FILE_STAY_MS`] less a day), so no
    /// last copy goes; never one an upload needs (nor in `keep`). Freed
    /// files download again when asked for. The hashes to delete.
    pub fn free(
        &mut self,
        files: &[FileEntry],
        keep: &BTreeSet<ChunkHash>,
        now_ms: u64,
    ) -> Vec<ChunkHash> {
        let mut needed: BTreeSet<ChunkHash> = keep.clone();
        for e in files.iter().filter(|e| self.uploads.contains(&e.id)) {
            needed.extend(e.attachment.chunks.iter().filter(|h| !self.is_at_relay(h)));
        }
        // Documents' files stay (docs/adr/0047).
        for e in files.iter().filter(|e| e.kept()) {
            needed.extend(e.attachment.chunks.iter().copied());
        }
        let gone: Vec<ChunkHash> = self
            .held
            .keys()
            .filter(|h| !needed.contains(*h) && self.safe_at_relay(h, now_ms))
            .copied()
            .collect();
        for h in &gone {
            self.held.remove(h);
        }
        let gone_set: BTreeSet<&ChunkHash> = gone.iter().collect();
        for e in files {
            if e.attachment.chunks.iter().any(|h| gone_set.contains(h)) {
                self.requested.remove(&e.id);
                self.freed.insert(e.id);
            }
        }
        gone
    }

    /// Chunks no attachment in `files` needs (removed, its task deleted,
    /// its list left) and not in `keep` (an upload under way): forgotten
    /// here, for the app to delete. Prunes the rest of the index too.
    pub fn take_deletions(
        &mut self,
        files: &[FileEntry],
        keep: &BTreeSet<ChunkHash>,
    ) -> Vec<ChunkHash> {
        let mut live: BTreeSet<ChunkHash> = keep.clone();
        let mut ids = BTreeSet::new();
        for e in files {
            live.extend(e.attachment.chunks.iter().copied());
            ids.insert(e.id);
        }
        let mut gone: Vec<ChunkHash> = self
            .held
            .keys()
            .filter(|h| !live.contains(*h))
            .copied()
            .collect();
        for h in &gone {
            self.held.remove(h);
        }
        gone.extend(std::mem::take(&mut self.discard));
        self.at_relay.retain(|h, _| live.contains(h));
        self.missing.retain(|h, _| live.contains(h));
        self.uploads.retain(|id| ids.contains(id));
        self.requested.retain(|id| ids.contains(id));
        self.freed.retain(|id| ids.contains(id));
        gone
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 24 * 60 * 60 * 1000;

    fn entry(n: u8, chunks: &[u8]) -> FileEntry {
        FileEntry {
            list: ListId::from_random_bytes([1; 16]),
            holder: FileHolder::Task(TaskId::from_random_bytes([2; 16])),
            id: AttachmentId::from_random_bytes([n; 16]),
            attachment: Attachment {
                name: "a".into(),
                media_type: "x/y".into(),
                size: chunks.len() as u64 * Attachment::CHUNK,
                file_id: [n; 16],
                key: [n; 32],
                chunks: chunks.iter().map(|&c| [c; 32]).collect(),
                thumbnail: None,
                places: vec![Place::Relay],
            },
            added_ms: 0,
        }
    }

    #[test]
    fn freeing_keeps_chunks_the_relay_confirmed_too_long_ago() {
        let mut ix = FileIndex::default();
        let now = 100 * DAY;
        let files = [entry(1, &[1, 2, 3])];
        for c in 1..=3 {
            ix.hold([c; 32], 10);
        }
        ix.confirm_at_relay([1; 32], now - 20 * DAY);
        ix.confirm_at_relay([2; 32], now - 12 * DAY);
        // [3] never confirmed: perhaps the last copy anywhere.
        let gone = ix.free(&files, &BTreeSet::new(), now);
        assert_eq!(gone, vec![[2; 32]]);
        assert!(ix.holds(&[1; 32]) && ix.holds(&[3; 32]));
        assert_eq!(ix.at_relay_since(&[1; 32]), Some(now - 20 * DAY));
        // Seen at the relay (said to be there, or fetched) isn't enough:
        // someone else's upload may end its stay tomorrow.
        ix.seen_at_relay([3; 32], 0);
        assert!(ix.free(&files, &BTreeSet::new(), now).is_empty());
        // Seeing it again keeps the time of my own upload.
        ix.confirm_at_relay([1; 32], now - DAY);
        ix.seen_at_relay([1; 32], now - 5 * DAY);
        assert_eq!(ix.at_relay_since(&[1; 32]), Some(now - DAY));
    }

    #[test]
    fn cancelling_keeps_chunks_another_file_here_uses() {
        let mut ix = FileIndex::default();
        let a = entry(1, &[1, 2, 3]);
        // A copy of the file on another task, wanted here too.
        let b = entry(2, &[2, 9]);
        ix.hold([1; 32], 10);
        ix.hold([2; 32], 10);
        let files = [a.clone(), b.clone()];
        assert_eq!(ix.cancel(&a, &files), vec![[1; 32]]);
        assert!(!ix.wants(&a) && ix.wants(&b));
        assert!(ix.holds(&[2; 32]));
        assert_eq!(ix.state(&a), FileState::NotDownloaded);
        ix.request(a.id);
        assert!(ix.wants(&a));
    }

    #[test]
    fn a_chunk_stored_after_its_download_was_cancelled_is_deleted() {
        let mut ix = FileIndex::default();
        let a = entry(1, &[1, 2]);
        ix.discard([1; 32]);
        assert_eq!(ix.take_deletions(&[a], &BTreeSet::new()), vec![[1; 32]]);
        assert!(ix.take_deletions(&[], &BTreeSet::new()).is_empty());
    }
}

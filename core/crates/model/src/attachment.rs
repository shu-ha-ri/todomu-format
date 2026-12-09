//! File attachments on tasks (issue #48, docs/adr/0026). The file itself is
//! encrypted with its own key, in chunks (crate `todomu-crypto`); what
//! travels in the list's log is an [`Attachment`]: its name, type, size,
//! key, chunk hashes, an optional thumbnail and where to fetch it.

use crate::ids::AttachmentId;
use serde::{Deserialize, Serialize};
use std::fmt;
use todomu_hlc::Hlc;

/// One file on a task. Encrypted like everything in a list: whoever can
/// read the list can open the file.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// The file name shown, trimmed, at most [`Attachment::MAX_NAME`]
    /// characters.
    pub name: String,
    /// E.g. `image/jpeg`, at most [`Attachment::MAX_MEDIA_TYPE`] bytes.
    pub media_type: String,
    /// Plaintext bytes.
    pub size: u64,
    /// The encrypted file's id (bound into each chunk's nonce).
    pub file_id: [u8; 16],
    /// The file's own key. Secret: never printed.
    pub key: [u8; 32],
    /// SHA-256 of each encrypted chunk of [`Attachment::CHUNK`] bytes, in
    /// order. Empty when the file is [`Place::Inline`].
    pub chunks: Vec<[u8; 32]>,
    /// A small preview image, at most [`Attachment::MAX_THUMBNAIL`] bytes.
    pub thumbnail: Option<Vec<u8>>,
    /// Where the encrypted chunks can be fetched. At least one.
    pub places: Vec<Place>,
}

/// Where an attachment's bytes can be fetched.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Place {
    /// The whole plaintext file, at most [`Attachment::MAX_INLINE`] bytes,
    /// inside the sealed op itself. Then it is the only place.
    Inline(Vec<u8>),
    /// The relay's short-stay mailbox, by chunk hash.
    Relay,
    /// A share link to the ciphertext in someone's own cloud. `https`
    /// only, at most [`Attachment::MAX_URL`] bytes.
    Link {
        /// The link, starting `https://`.
        url: String,
    },
}

/// Why an attachment is refused. Devices ignore an attachment write that
/// fails [`Attachment::validate`], as they do other invalid fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AttachmentError {
    /// The name is empty, not trimmed or too long.
    #[error("an attachment needs a short file name without spaces around it")]
    Name,
    /// The media type is empty, too long or not printable ASCII without
    /// spaces.
    #[error("an attachment needs a short media type")]
    MediaType,
    /// `size` is over [`Attachment::MAX_SIZE`], or
    /// [`Attachment::MAX_LINKED_SIZE`] when every place is a link.
    #[error("the file is too big")]
    TooBig,
    /// The thumbnail is over [`Attachment::MAX_THUMBNAIL`] bytes.
    #[error("the thumbnail is too big")]
    Thumbnail,
    /// No places, more than [`Attachment::MAX_PLACES`], or an inline place
    /// beside others.
    #[error("an attachment needs one to four places, an inline file only by itself")]
    Places,
    /// The wrong number of chunk hashes for `size`, or any with an inline
    /// file.
    #[error("the chunks don't match the file's size")]
    Chunks,
    /// The inline bytes aren't `size` long or are over
    /// [`Attachment::MAX_INLINE`].
    #[error("the inline file doesn't match its size or is too big")]
    Inline,
    /// A link that isn't `https://`, is too long or isn't printable ASCII.
    #[error("a link must be a short https URL")]
    Link,
}

impl Attachment {
    /// Plaintext bytes per encrypted chunk. Must match
    /// `todomu_crypto::FILE_CHUNK`.
    pub const CHUNK: u64 = 1 << 20;
    /// Longest file name, in characters.
    pub const MAX_NAME: usize = 255;
    /// Longest media type, in bytes.
    pub const MAX_MEDIA_TYPE: usize = 127;
    /// A file the relay's mailbox carries (or that is also there).
    pub const MAX_SIZE: u64 = 10 * 1024 * 1024;
    /// A file kept only behind links. Its chunk hashes (32 bytes per MiB)
    /// must fit one log entry of 64 KiB (docs/adr/0009) with the rest of
    /// the attachment: 1 GiB is 32 KiB of hashes.
    pub const MAX_LINKED_SIZE: u64 = 1024 * 1024 * 1024;
    /// A file inside the op. With the largest thumbnail and names, the op
    /// still fits one log entry.
    pub const MAX_INLINE: usize = 32 * 1024;
    /// Largest thumbnail, in bytes.
    pub const MAX_THUMBNAIL: usize = 16 * 1024;
    /// Most places one attachment may list.
    pub const MAX_PLACES: usize = 4;
    /// Longest link, in bytes.
    pub const MAX_URL: usize = 1024;

    /// Checks the limits (docs/adr/0026):
    /// - a non-empty name without surrounding spaces, at most
    ///   [`Self::MAX_NAME`] characters; a printable ASCII media type;
    /// - one to [`Self::MAX_PLACES`] places; an inline file only by itself,
    ///   with no chunks, exactly `size` bytes and at most
    ///   [`Self::MAX_INLINE`];
    /// - otherwise at most [`Self::MAX_SIZE`] (only links:
    ///   [`Self::MAX_LINKED_SIZE`]), one chunk hash per started
    ///   [`Self::CHUNK`] and at least one;
    /// - links `https://` and short; a thumbnail of at most
    ///   [`Self::MAX_THUMBNAIL`] bytes.
    pub fn validate(&self) -> Result<(), AttachmentError> {
        let name_ok = !self.name.is_empty()
            && self.name.trim() == self.name
            && self.name.chars().count() <= Self::MAX_NAME;
        if !name_ok {
            return Err(AttachmentError::Name);
        }
        let media_ok = !self.media_type.is_empty()
            && self.media_type.len() <= Self::MAX_MEDIA_TYPE
            && self.media_type.bytes().all(|b| b.is_ascii_graphic());
        if !media_ok {
            return Err(AttachmentError::MediaType);
        }
        if self
            .thumbnail
            .as_ref()
            .is_some_and(|t| t.len() > Self::MAX_THUMBNAIL)
        {
            return Err(AttachmentError::Thumbnail);
        }
        if self.places.is_empty() || self.places.len() > Self::MAX_PLACES {
            return Err(AttachmentError::Places);
        }
        for p in &self.places {
            if let Place::Link { url } = p {
                let ok = url.len() <= Self::MAX_URL
                    && url
                        .get(..8)
                        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
                    && url.len() > 8
                    && url.bytes().all(|b| b.is_ascii_graphic());
                if !ok {
                    return Err(AttachmentError::Link);
                }
            }
        }
        let inline = self.places.iter().find_map(|p| match p {
            Place::Inline(data) => Some(data),
            _ => None,
        });
        if let Some(data) = inline {
            if self.places.len() != 1 {
                return Err(AttachmentError::Places);
            }
            if !self.chunks.is_empty() {
                return Err(AttachmentError::Chunks);
            }
            if data.len() > Self::MAX_INLINE || data.len() as u64 != self.size {
                return Err(AttachmentError::Inline);
            }
            return Ok(());
        }
        let only_links = self.places.iter().all(|p| matches!(p, Place::Link { .. }));
        let max = if only_links {
            Self::MAX_LINKED_SIZE
        } else {
            Self::MAX_SIZE
        };
        if self.size > max {
            return Err(AttachmentError::TooBig);
        }
        if self.chunks.len() as u64 != Self::chunk_count(self.size) {
            return Err(AttachmentError::Chunks);
        }
        Ok(())
    }

    /// How many chunks a file of `size` bytes has: `max(1, ceil(size /
    /// CHUNK))`, as `todomu_crypto::file_chunk_count`.
    pub fn chunk_count(size: u64) -> u64 {
        size.div_ceil(Self::CHUNK).max(1)
    }

    /// The whole file, when it travels inside the op.
    pub fn inline(&self) -> Option<&[u8]> {
        self.places.iter().find_map(|p| match p {
            Place::Inline(data) => Some(data.as_slice()),
            _ => None,
        })
    }

    /// What a task shows, without the key or the file's bytes.
    pub fn info(&self, id: AttachmentId, added: Hlc) -> AttachmentInfo {
        AttachmentInfo {
            id,
            name: self.name.clone(),
            media_type: self.media_type.clone(),
            size: self.size,
            has_thumbnail: self.thumbnail.is_some(),
            inline: self.inline().is_some(),
            added,
        }
    }
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("name", &self.name)
            .field("media_type", &self.media_type)
            .field("size", &self.size)
            .field("key", &"<secret>")
            .field("chunks", &self.chunks.len())
            .field("thumbnail", &self.thumbnail.as_ref().map(Vec::len))
            .field("places", &self.places)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Place::Inline(data) => write!(f, "Inline({} bytes)", data.len()),
            Place::Relay => write!(f, "Relay"),
            Place::Link { url } => f.debug_struct("Link").field("url", url).finish(),
        }
    }
}

/// An attachment as a task shows it ([`crate::Task::attachments`]): no key
/// and no file bytes. The full record is the workspace's
/// `attachment(list, task, id)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AttachmentInfo {
    /// The attachment's id on its task or document.
    pub id: AttachmentId,
    /// The file name shown.
    pub name: String,
    /// E.g. `image/jpeg`.
    pub media_type: String,
    /// Plaintext bytes.
    pub size: u64,
    /// Whether the record carries a thumbnail.
    pub has_thumbnail: bool,
    /// The file travels inside the list: it is here already.
    pub inline: bool,
    /// The write that added it. Attachments are shown in this order, then
    /// by id.
    pub added: Hlc,
}

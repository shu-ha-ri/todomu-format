//! Encrypted file attachments (#48): a file sealed chunk by chunk under its
//! own random key, so neither side ever holds the whole file in memory.
//!
//! The normative format is §13 of the crate documentation.

use crate::CryptoError;
use crate::util::{KEY_LEN, NONCE_LEN, TAG_LEN, hkdf32, random_key, xchacha_open, xchacha_seal};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Version byte of an encrypted file chunk.
pub const FILE_CHUNK_V1: u8 = 0x01;
/// Plaintext bytes per chunk; only the last chunk of a file may be shorter.
pub const FILE_CHUNK: usize = 1 << 20;
/// Bytes a chunk's ciphertext adds to its plaintext: version and tag.
pub const FILE_CHUNK_OVERHEAD: usize = 1 + TAG_LEN;
/// HKDF info for the chunk cipher key.
const LABEL_FILE_CHUNK: &[u8] = b"todomu/v1/file-chunk";
/// Prefix of every chunk's associated data.
const DOMAIN_FILE_CHUNK: &[u8] = b"todomu/v1/file-chunk\0";
const FILE_ID_LEN: usize = 16;

/// The random key of one file. It travels only inside the sealed attachment
/// op, so whoever can read the list can open the file.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FileKey([u8; KEY_LEN]);

impl FileKey {
    /// A fresh random key; make one for every file.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(*random_key()?))
    }

    /// Restores a key from an attachment op.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw key, for the (sealed) attachment op only.
    pub fn expose_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// `HKDF-SHA256(ikm = key, salt = ∅, info = "todomu/v1/file-chunk")`.
    fn chunk_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        hkdf32(None, &self.0, &[LABEL_FILE_CHUNK])
    }
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileKey(<redacted>)")
    }
}

/// A file's public id: 16 random bytes, made together with its key. It goes
/// into every chunk's nonce and associated data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId([u8; FILE_ID_LEN]);

impl FileId {
    /// A fresh random ID; make one for every file, with its key.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut b = [0u8; FILE_ID_LEN];
        crate::util::fill_random(&mut b)?;
        Ok(Self(b))
    }

    /// Restores an ID from an attachment op.
    pub fn from_bytes(bytes: [u8; FILE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The 16 raw bytes.
    pub fn as_bytes(&self) -> &[u8; FILE_ID_LEN] {
        &self.0
    }
}

/// SHA-256 of a chunk's whole ciphertext (version byte included): the
/// chunk's name wherever it is stored.
pub fn chunk_hash(ciphertext: &[u8]) -> [u8; 32] {
    Sha256::digest(ciphertext).into()
}

/// How many chunks a file of `size` plaintext bytes has:
/// `max(1, ceil(size / FILE_CHUNK))`.
pub fn file_chunk_count(size: u64) -> u64 {
    size.div_ceil(FILE_CHUNK as u64).max(1)
}

/// What sealing a file produced, for the attachment op: every chunk's hash
/// in order, and the plaintext length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileManifest {
    /// [`chunk_hash`] of every chunk, in order.
    pub chunk_hashes: Vec<[u8; 32]>,
    /// Plaintext length in bytes.
    pub size: u64,
}

/// A whole file sealed at once ([`seal_file`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedFile {
    /// Chunk ciphertexts, in order.
    pub chunks: Vec<Vec<u8>>,
    /// The chunk hashes and plaintext length.
    pub manifest: FileManifest,
}

/// Seals a file one chunk at a time, in order.
pub struct FileSealer {
    key: Zeroizing<[u8; KEY_LEN]>,
    id: FileId,
    hashes: Vec<[u8; 32]>,
    size: u64,
    done: bool,
}

impl FileSealer {
    /// Starts sealing the file `id` under `key`.
    pub fn new(key: &FileKey, id: FileId) -> Self {
        Self {
            key: key.chunk_key(),
            id,
            hashes: Vec::new(),
            size: 0,
            done: false,
        }
    }

    /// Seals the next chunk. Every chunk but the last must be exactly
    /// [`FILE_CHUNK`] bytes; the last may be shorter, and empty only when it
    /// is the whole file. Nothing may follow the last chunk.
    pub fn seal_chunk(&mut self, plaintext: &[u8], last: bool) -> Result<Vec<u8>, CryptoError> {
        if self.done {
            return Err(CryptoError::Malformed("file already sealed"));
        }
        if plaintext.len() > FILE_CHUNK {
            return Err(CryptoError::Malformed("file chunk too long"));
        }
        if !last && plaintext.len() != FILE_CHUNK {
            return Err(CryptoError::Malformed("file chunk too short"));
        }
        if last && plaintext.is_empty() && !self.hashes.is_empty() {
            return Err(CryptoError::Malformed("empty last file chunk"));
        }
        let index = u32::try_from(self.hashes.len())
            .map_err(|_| CryptoError::Malformed("file too long"))?;
        let ct = seal_chunk_at(&self.key, &self.id, index, last, plaintext)?;
        self.hashes.push(chunk_hash(&ct));
        self.size += plaintext.len() as u64;
        self.done = last;
        Ok(ct)
    }

    /// The manifest, once the last chunk was sealed.
    pub fn finish(self) -> Result<FileManifest, CryptoError> {
        if !self.done {
            return Err(CryptoError::Malformed("last file chunk not sealed"));
        }
        Ok(FileManifest {
            chunk_hashes: self.hashes,
            size: self.size,
        })
    }
}

impl fmt::Debug for FileSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSealer")
            .field("id", &self.id)
            .field("chunks", &self.hashes.len())
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

/// Opens a file's chunks, each on its own and in any order, against the
/// manifest from its attachment op.
pub struct FileOpener {
    key: Zeroizing<[u8; KEY_LEN]>,
    id: FileId,
    hashes: Vec<[u8; 32]>,
    size: u64,
}

impl FileOpener {
    /// Fails if the number of hashes doesn't match `size`.
    pub fn new(
        key: &FileKey,
        id: FileId,
        expected_hashes: &[[u8; 32]],
        size: u64,
    ) -> Result<Self, CryptoError> {
        let count = file_chunk_count(size);
        if expected_hashes.len() as u64 != count {
            return Err(CryptoError::Malformed(
                "chunk count does not match file size",
            ));
        }
        if count > u64::from(u32::MAX) + 1 {
            return Err(CryptoError::Malformed("file too long"));
        }
        Ok(Self {
            key: key.chunk_key(),
            id,
            hashes: expected_hashes.to_vec(),
            size,
        })
    }

    /// How many chunks the file has.
    pub fn chunk_count(&self) -> usize {
        self.hashes.len()
    }

    /// Checks chunk `index` against its expected hash, then decrypts it.
    /// The plaintext is wiped when dropped.
    pub fn open_chunk(
        &self,
        index: u32,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let i = index as usize;
        let expected = self
            .hashes
            .get(i)
            .ok_or(CryptoError::Malformed("file chunk index out of range"))?;
        if chunk_hash(ciphertext) != *expected {
            return Err(CryptoError::DecryptionFailed);
        }
        match ciphertext.first() {
            Some(&FILE_CHUNK_V1) => {}
            Some(&v) => return Err(CryptoError::UnsupportedVersion(v)),
            None => return Err(CryptoError::Malformed("empty file chunk")),
        }
        let last = i == self.hashes.len() - 1;
        let len = if last {
            self.size - (self.hashes.len() as u64 - 1) * FILE_CHUNK as u64
        } else {
            FILE_CHUNK as u64
        };
        if ciphertext.len() as u64 != len + FILE_CHUNK_OVERHEAD as u64 {
            return Err(CryptoError::Malformed("file chunk has the wrong length"));
        }
        xchacha_open(
            &self.key,
            &nonce(&self.id, index, last),
            &aad(&self.id, index, last),
            &ciphertext[1..],
        )
        .map(Zeroizing::new)
    }
}

impl fmt::Debug for FileOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileOpener")
            .field("id", &self.id)
            .field("chunks", &self.hashes.len())
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// Seals a whole file held in memory; for small inputs and tests.
pub fn seal_file(key: &FileKey, id: FileId, bytes: &[u8]) -> Result<SealedFile, CryptoError> {
    let mut sealer = FileSealer::new(key, id);
    let mut chunks = Vec::with_capacity(file_chunk_count(bytes.len() as u64) as usize);
    if bytes.is_empty() {
        chunks.push(sealer.seal_chunk(&[], true)?);
    } else {
        let n = bytes.len().div_ceil(FILE_CHUNK);
        for (i, c) in bytes.chunks(FILE_CHUNK).enumerate() {
            chunks.push(sealer.seal_chunk(c, i + 1 == n)?);
        }
    }
    Ok(SealedFile {
        chunks,
        manifest: sealer.finish()?,
    })
}

/// `0x01 ‖ XChaCha20-Poly1305(chunk_key, nonce, aad, plaintext)`.
fn seal_chunk_at(
    key: &[u8; KEY_LEN],
    id: &FileId,
    index: u32,
    last: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ct = xchacha_seal(
        key,
        &nonce(id, index, last),
        &aad(id, index, last),
        plaintext,
    )?;
    let mut out = Vec::with_capacity(1 + ct.len());
    out.push(FILE_CHUNK_V1);
    out.extend(ct);
    Ok(out)
}

/// `file_id(16) ‖ index(4, BE) ‖ last(1) ‖ 0x00 0x00 0x00`.
fn nonce(id: &FileId, index: u32, last: bool) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[..16].copy_from_slice(&id.0);
    n[16..20].copy_from_slice(&index.to_be_bytes());
    n[20] = u8::from(last);
    n
}

/// `"todomu/v1/file-chunk\0" ‖ 0x01 ‖ file_id(16) ‖ index(4, BE) ‖ last(1)`.
fn aad(id: &FileId, index: u32, last: bool) -> Vec<u8> {
    let mut a = Vec::with_capacity(DOMAIN_FILE_CHUNK.len() + 1 + 16 + 4 + 1);
    a.extend_from_slice(DOMAIN_FILE_CHUNK);
    a.push(FILE_CHUNK_V1);
    a.extend_from_slice(&id.0);
    a.extend_from_slice(&index.to_be_bytes());
    a.push(u8::from(last));
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> FileKey {
        FileKey::from_bytes([0x44; 32])
    }

    fn id() -> FileId {
        FileId::from_bytes([0x55; 16])
    }

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 + i / 7) as u8).collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn open_all(f: &SealedFile) -> Result<Vec<u8>, CryptoError> {
        let m = &f.manifest;
        let o = FileOpener::new(&key(), id(), &m.chunk_hashes, m.size)?;
        let mut out = Vec::new();
        for (i, c) in f.chunks.iter().enumerate() {
            out.extend_from_slice(&o.open_chunk(i as u32, c)?);
        }
        Ok(out)
    }

    #[test]
    fn round_trips() {
        for n in [
            0,
            1,
            FILE_CHUNK - 1,
            FILE_CHUNK,
            FILE_CHUNK + 1,
            3 * FILE_CHUNK + 5,
        ] {
            let pt = data(n);
            let f = seal_file(&key(), id(), &pt).unwrap();
            assert_eq!(f.chunks.len() as u64, file_chunk_count(n as u64), "{n}");
            assert_eq!(f.manifest.chunk_hashes.len(), f.chunks.len());
            assert_eq!(f.manifest.size, n as u64);
            for (c, h) in f.chunks.iter().zip(&f.manifest.chunk_hashes) {
                assert_eq!(chunk_hash(c), *h);
                assert_eq!(c[0], FILE_CHUNK_V1);
            }
            assert_eq!(open_all(&f).unwrap(), pt, "{n}");
        }
    }

    #[test]
    fn chunks_open_in_any_order() {
        let pt = data(3 * FILE_CHUNK + 5);
        let f = seal_file(&key(), id(), &pt).unwrap();
        let o = FileOpener::new(&key(), id(), &f.manifest.chunk_hashes, f.manifest.size).unwrap();
        for i in [3u32, 1, 0, 2] {
            let p = o.open_chunk(i, &f.chunks[i as usize]).unwrap();
            let start = i as usize * FILE_CHUNK;
            assert_eq!(&p[..], &pt[start..(start + FILE_CHUNK).min(pt.len())]);
        }
    }

    #[test]
    fn deterministic() {
        let pt = data(FILE_CHUNK + 1);
        assert_eq!(
            seal_file(&key(), id(), &pt).unwrap(),
            seal_file(&key(), id(), &pt).unwrap()
        );
        // Another id or key changes every chunk.
        let other = seal_file(&key(), FileId::from_bytes([0x56; 16]), &pt).unwrap();
        let a = seal_file(&key(), id(), &pt).unwrap();
        assert_ne!(other.manifest.chunk_hashes[0], a.manifest.chunk_hashes[0]);
        assert_ne!(other.manifest.chunk_hashes[1], a.manifest.chunk_hashes[1]);
    }

    #[test]
    fn kat_first_chunk() {
        // Computed once from this implementation (the hash cross-checked
        // with `shasum -a 256`). If it changes, the chunk key derivation,
        // nonce, AAD or layout changed: a breaking change.
        let f = seal_file(&key(), id(), b"hello").unwrap();
        assert_eq!(f.chunks.len(), 1);
        assert_eq!(f.chunks[0].len(), 5 + FILE_CHUNK_OVERHEAD);
        assert_eq!(hex(&f.chunks[0]), KAT_CHUNK);
        assert_eq!(hex(&f.manifest.chunk_hashes[0]), KAT_HASH);
    }

    const KAT_CHUNK: &str = "01c1241fd6524eb025e75099f40ff896ff3c2a78aff4";
    const KAT_HASH: &str = "afb0b3e701c5467843b9ed86de19ffa88eea67c61b4ec1c9a6ff9b984e400932";

    #[test]
    fn tampering_fails() {
        let pt = data(2 * FILE_CHUNK + 9);
        let f = seal_file(&key(), id(), &pt).unwrap();
        let m = &f.manifest;
        let o = FileOpener::new(&key(), id(), &m.chunk_hashes, m.size).unwrap();

        // A flipped byte: caught by the hash...
        let mut bad = f.chunks[1].clone();
        bad[100] ^= 1;
        assert_eq!(o.open_chunk(1, &bad), Err(CryptoError::DecryptionFailed));
        // ...and by the tag, even with a matching hash.
        let mut hashes = m.chunk_hashes.clone();
        hashes[1] = chunk_hash(&bad);
        let o2 = FileOpener::new(&key(), id(), &hashes, m.size).unwrap();
        assert_eq!(o2.open_chunk(1, &bad), Err(CryptoError::DecryptionFailed));

        // Swapped chunks: wrong hash, and wrong index even if the hashes
        // are swapped too.
        assert!(o.open_chunk(0, &f.chunks[1]).is_err());
        let mut swapped = m.chunk_hashes.clone();
        swapped.swap(0, 1);
        let o3 = FileOpener::new(&key(), id(), &swapped, m.size).unwrap();
        assert_eq!(
            o3.open_chunk(0, &f.chunks[1]),
            Err(CryptoError::DecryptionFailed)
        );
        assert_eq!(
            o3.open_chunk(1, &f.chunks[0]),
            Err(CryptoError::DecryptionFailed)
        );

        // A wrong key fails.
        let o4 =
            FileOpener::new(&FileKey::from_bytes([1; 32]), id(), &m.chunk_hashes, m.size).unwrap();
        assert_eq!(
            o4.open_chunk(0, &f.chunks[0]),
            Err(CryptoError::DecryptionFailed)
        );

        // Index out of range.
        assert!(o.open_chunk(3, &f.chunks[2]).is_err());
    }

    #[test]
    fn a_chunk_from_another_file_fails() {
        let pt = data(FILE_CHUNK + 3);
        let other_id = FileId::from_bytes([0x66; 16]);
        let theirs = seal_file(&key(), other_id, &pt).unwrap();
        // Even with their hashes, under our id the chunks don't open.
        let m = &theirs.manifest;
        let o = FileOpener::new(&key(), id(), &m.chunk_hashes, m.size).unwrap();
        for (i, c) in theirs.chunks.iter().enumerate() {
            assert_eq!(
                o.open_chunk(i as u32, c),
                Err(CryptoError::DecryptionFailed)
            );
        }
        // A chunk of theirs in place of ours fails on the hash.
        let ours = seal_file(&key(), id(), &pt).unwrap();
        let mo = &ours.manifest;
        let o = FileOpener::new(&key(), id(), &mo.chunk_hashes, mo.size).unwrap();
        assert!(o.open_chunk(0, &theirs.chunks[0]).is_err());
    }

    #[test]
    fn truncation_and_extension_fail() {
        // Dropped last chunk: the file claims to end after chunk 1.
        let f = seal_file(&key(), id(), &data(2 * FILE_CHUNK + 7)).unwrap();
        let m = &f.manifest;
        let o = FileOpener::new(&key(), id(), &m.chunk_hashes[..2], 2 * FILE_CHUNK as u64).unwrap();
        assert!(o.open_chunk(0, &f.chunks[0]).is_ok());
        assert_eq!(
            o.open_chunk(1, &f.chunks[1]),
            Err(CryptoError::DecryptionFailed)
        );

        // A non-last chunk presented as the last (one-chunk file).
        let o = FileOpener::new(&key(), id(), &m.chunk_hashes[..1], FILE_CHUNK as u64).unwrap();
        assert_eq!(
            o.open_chunk(0, &f.chunks[0]),
            Err(CryptoError::DecryptionFailed)
        );

        // The last chunk presented as a non-last one: wrong length, and
        // wrong flag.
        let o = FileOpener::new(
            &key(),
            id(),
            &[m.chunk_hashes[2], m.chunk_hashes[2]],
            FILE_CHUNK as u64 + 7,
        )
        .unwrap();
        assert!(o.open_chunk(0, &f.chunks[2]).is_err());
    }

    #[test]
    fn wrong_size_fails() {
        let f = seal_file(&key(), id(), &data(FILE_CHUNK + 10)).unwrap();
        let h = &f.manifest.chunk_hashes;
        // Size implying a different chunk count.
        assert!(FileOpener::new(&key(), id(), h, FILE_CHUNK as u64).is_err());
        assert!(FileOpener::new(&key(), id(), h, 2 * FILE_CHUNK as u64 + 1).is_err());
        assert!(FileOpener::new(&key(), id(), &[], 0).is_err());
        // Same count, wrong last-chunk size.
        for size in [FILE_CHUNK as u64 + 9, FILE_CHUNK as u64 + 11] {
            let o = FileOpener::new(&key(), id(), h, size).unwrap();
            assert!(o.open_chunk(0, &f.chunks[0]).is_ok());
            assert!(o.open_chunk(1, &f.chunks[1]).is_err(), "{size}");
        }
    }

    #[test]
    fn sealer_rejects_bad_chunks() {
        let mut s = FileSealer::new(&key(), id());
        assert!(s.seal_chunk(&data(FILE_CHUNK - 1), false).is_err());
        assert!(s.seal_chunk(&data(FILE_CHUNK + 1), false).is_err());
        assert!(s.seal_chunk(&data(FILE_CHUNK + 1), true).is_err());
        assert!(s.seal_chunk(&data(FILE_CHUNK), false).is_ok());
        // Empty last chunk only for an empty file.
        assert!(s.seal_chunk(&[], true).is_err());
        assert!(s.seal_chunk(&data(3), true).is_ok());
        // Nothing after the last chunk.
        assert!(s.seal_chunk(&data(3), true).is_err());
        assert!(s.seal_chunk(&data(FILE_CHUNK), false).is_err());
        let m = s.finish().unwrap();
        assert_eq!(m.size, FILE_CHUNK as u64 + 3);
        assert_eq!(m.chunk_hashes.len(), 2);

        // finish before the last chunk fails.
        let mut s = FileSealer::new(&key(), id());
        assert!(FileSealer::new(&key(), id()).finish().is_err());
        s.seal_chunk(&data(FILE_CHUNK), false).unwrap();
        assert!(s.finish().is_err());

        // The empty file is one empty chunk.
        let mut s = FileSealer::new(&key(), id());
        assert_eq!(s.seal_chunk(&[], true).unwrap().len(), FILE_CHUNK_OVERHEAD);
        assert_eq!(s.finish().unwrap().size, 0);
    }

    #[test]
    fn unknown_version_is_rejected() {
        let f = seal_file(&key(), id(), b"x").unwrap();
        let mut c = f.chunks[0].clone();
        c[0] = 0x02;
        let o = FileOpener::new(&key(), id(), &[chunk_hash(&c)], 1).unwrap();
        assert_eq!(o.open_chunk(0, &c), Err(CryptoError::UnsupportedVersion(2)));
    }

    #[test]
    fn debug_hides_the_key() {
        let k = FileKey::from_bytes([0xab; 32]);
        let d = format!("{k:?}");
        assert!(!d.contains("ab") && !d.contains("171"), "{d}");
        let s = format!("{:?}", FileSealer::new(&k, id()));
        assert!(
            !s.contains("171") && !s.to_lowercase().contains("abab"),
            "{s}"
        );
        assert_ne!(
            FileKey::generate().unwrap().expose_bytes(),
            FileKey::generate().unwrap().expose_bytes()
        );
        assert_ne!(FileId::generate().unwrap(), FileId::generate().unwrap());
    }
}

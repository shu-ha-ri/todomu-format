//! Just enough of the zip format for Todoist's backups: the central
//! directory, stored and deflated files, no zip64 or encryption.

use crate::ClientError;

/// The most a backup may unpack to, all files together: a zip bomb stops
/// here.
const MAX_UNPACKED: usize = 64 * 1024 * 1024;

/// The magic a zip file starts with.
pub(super) fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06")
}

/// Every file in the zip, in the directory's order: its name and bytes.
/// Folders are left out.
pub(super) fn files(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, ClientError> {
    let bad = |why: &str| ClientError::invalid(format!("not a zip file Todomu can read: {why}"));
    let u16_at = |at: usize| -> Result<usize, ClientError> {
        let b = bytes.get(at..at + 2).ok_or_else(|| bad("cut short"))?;
        Ok(usize::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let u32_at = |at: usize| -> Result<usize, ClientError> {
        let b = bytes.get(at..at + 4).ok_or_else(|| bad("cut short"))?;
        usize::try_from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).map_err(|_| bad("too big"))
    };

    // The end record is in the last 22 + 65535 bytes (after it, a comment).
    let from = bytes.len().saturating_sub(22 + 0xFFFF);
    let end = (from..bytes.len().saturating_sub(21))
        .rev()
        .find(|&i| bytes[i..].starts_with(b"PK\x05\x06"))
        .ok_or_else(|| bad("no directory"))?;
    let count = u16_at(end + 10)?;
    let mut at = u32_at(end + 16)?;

    let mut out = Vec::new();
    let mut unpacked = 0usize;
    for _ in 0..count {
        if !bytes
            .get(at..)
            .is_some_and(|b| b.starts_with(b"PK\x01\x02"))
        {
            return Err(bad("damaged directory"));
        }
        let flags = u16_at(at + 8)?;
        let method = u16_at(at + 10)?;
        let packed = u32_at(at + 20)?;
        let size = u32_at(at + 24)?;
        let name_len = u16_at(at + 28)?;
        let extra_len = u16_at(at + 30)?;
        let comment_len = u16_at(at + 32)?;
        let local = u32_at(at + 42)?;
        let name = bytes
            .get(at + 46..at + 46 + name_len)
            .ok_or_else(|| bad("cut short"))?;
        let name = String::from_utf8_lossy(name).into_owned();
        at += 46 + name_len + extra_len + comment_len;

        if name.ends_with('/') {
            continue;
        }
        if flags & 1 != 0 {
            return Err(bad("encrypted"));
        }
        if packed == 0xFFFF_FFFF || size == 0xFFFF_FFFF {
            return Err(bad("zip64"));
        }
        unpacked = unpacked.saturating_add(size);
        if unpacked > MAX_UNPACKED {
            return Err(bad("too big"));
        }
        if !bytes
            .get(local..)
            .is_some_and(|b| b.starts_with(b"PK\x03\x04"))
        {
            return Err(bad("damaged file entry"));
        }
        let data = local + 30 + u16_at(local + 26)? + u16_at(local + 28)?;
        let data = bytes
            .get(data..data + packed)
            .ok_or_else(|| bad("cut short"))?;
        let content = match method {
            0 => data.to_vec(),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(data, size)
                .map_err(|_| bad("damaged data"))?,
            _ => return Err(bad("compression method")),
        };
        out.push((name, content));
    }
    Ok(out)
}

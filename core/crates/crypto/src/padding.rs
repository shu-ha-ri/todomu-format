//! Length hiding. Every plaintext is padded before sealing so blob sizes
//! reveal almost nothing about titles, notes or op types.
//!
//! Scheme: `plaintext ‖ 0x80 ‖ 0x00…` (ISO/IEC 7816-4) up to
//! [`padded_len`]: at least [`MIN_PADDED_LEN`] bytes, above that the Padmé
//! length (Nikitin et al., PETS 2019), which leaks O(log log n) bits and
//! costs at most ~12% overhead.

use crate::CryptoError;
use zeroize::Zeroizing;

/// Every sealed plaintext is at least this long, so nearly all ops (short
/// titles, dates, state changes) have exactly the same size.
pub const MIN_PADDED_LEN: usize = 256;

/// The padded length for `n` bytes of content (including the 0x80 marker).
pub fn padded_len(n: usize) -> Option<usize> {
    if n <= MIN_PADDED_LEN {
        return Some(MIN_PADDED_LEN);
    }
    let e = usize::BITS - 1 - n.leading_zeros(); // floor(log2 n)
    let s = u32::BITS - e.leading_zeros(); // floor(log2 e) + 1
    let mask = (1usize << (e - s)) - 1;
    n.checked_add(mask).map(|v| v & !mask)
}

pub(crate) fn pad(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let target = plaintext
        .len()
        .checked_add(1)
        .and_then(padded_len)
        .ok_or(CryptoError::Malformed("plaintext too long"))?;
    let mut out = Zeroizing::new(Vec::with_capacity(target));
    out.extend_from_slice(plaintext);
    out.push(0x80);
    out.resize(target, 0);
    Ok(out)
}

/// Strips padding in place. Only ever called on authenticated plaintext, so
/// a malformed pad means a buggy or hostile *member*, not a padding oracle.
pub(crate) fn unpad(padded: &mut Zeroizing<Vec<u8>>) -> Result<(), CryptoError> {
    let marker = padded
        .iter()
        .rposition(|&b| b != 0)
        .ok_or(CryptoError::Malformed("bad padding"))?;
    if padded[marker] != 0x80 {
        return Err(CryptoError::Malformed("bad padding"));
    }
    padded.truncate(marker);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn small_plaintexts_share_one_size() {
        for n in [0, 1, 50, 200, 255] {
            assert_eq!(pad(&vec![7; n]).unwrap().len(), MIN_PADDED_LEN, "{n}");
        }
        assert_eq!(pad(&[7; 256]).unwrap().len(), padded_len(257).unwrap());
    }

    #[test]
    fn padme_values() {
        // Hand-computed: e = 9, s = 4, mask = 31 for 512..1023.
        assert_eq!(padded_len(513), Some(544));
        assert_eq!(padded_len(1000), Some(1024));
        assert_eq!(padded_len(257), Some(272)); // e = 8, s = 4, mask = 15
    }

    proptest! {
        #[test]
        fn round_trip_and_bounded_overhead(pt in prop::collection::vec(any::<u8>(), 0..5000)) {
            let mut p = pad(&pt).unwrap();
            let len = p.len();
            prop_assert!(len >= MIN_PADDED_LEN);
            prop_assert!(len <= MIN_PADDED_LEN.max((pt.len() + 1) * 113 / 100 + 1));
            unpad(&mut p).unwrap();
            prop_assert_eq!(&p[..], &pt[..]);
        }
    }
}

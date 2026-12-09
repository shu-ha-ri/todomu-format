//! Proof of work for registration and guest logins: a small, adjustable
//! cost per identity or browser session, so mass sign-ups cost real CPU
//! time (brief §2.4). Apple App Attest and Play Integrity come on top for
//! the native apps.
//!
//! Find `solution` such that
//! `SHA-256("todomu/v1/pow\0" ‖ nonce ‖ solution(8, BE))` starts with
//! `bits` zero bits. Each extra bit doubles the expected work; 20 bits is
//! about a million hashes.

use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"todomu/v1/pow\0";

/// The hardest difficulty a client will attempt; a server asking for more
/// is broken or hostile.
pub const MAX_BITS: u8 = 32;

fn leading_zero_bits(nonce: &[u8; 32], solution: u64) -> u32 {
    let digest = Sha256::new()
        .chain_update(DOMAIN)
        .chain_update(nonce)
        .chain_update(solution.to_be_bytes())
        .finalize();
    let mut zeros = 0;
    for byte in digest {
        if byte == 0 {
            zeros += 8;
        } else {
            zeros += byte.leading_zeros();
            break;
        }
    }
    zeros
}

/// Whether `solution` meets `bits` for `nonce`. Every solution meets 0 bits.
pub fn check(nonce: &[u8; 32], solution: u64, bits: u8) -> bool {
    bits == 0 || leading_zero_bits(nonce, solution) >= u32::from(bits)
}

/// Searches for a solution. `None` only if `bits` is above [`MAX_BITS`].
pub fn solve(nonce: &[u8; 32], bits: u8) -> Option<u64> {
    if bits == 0 {
        return Some(0);
    }
    if bits > MAX_BITS {
        return None;
    }
    (0..u64::MAX).find(|s| check(nonce, *s, bits))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solutions_verify_and_others_mostly_dont() {
        let nonce = [42; 32];
        for bits in [0, 1, 8, 12] {
            let s = solve(&nonce, bits).unwrap();
            assert!(check(&nonce, s, bits));
        }
        let s = solve(&nonce, 12).unwrap();
        assert!(!check(&[43; 32], s, 12) || !check(&[44; 32], s, 12));
        assert_eq!(solve(&nonce, MAX_BITS + 1), None);
    }

    #[test]
    fn kat_pow() {
        // Known-answer vector, cross-checked with Python's hashlib. If it
        // changes, the domain or the hashed layout changed, and every
        // client and the relay must change together.
        // SHA-256("todomu/v1/pow\0" ‖ [42; 32] ‖ s(8, BE)) for s =
        //   0:     a2930b9e…  (0 zero bits)
        //   199:   000d79b2…  (12)
        //   29698: 00005660…  (17)
        let nonce = [42; 32];
        assert_eq!(leading_zero_bits(&nonce, 0), 0);
        assert_eq!(leading_zero_bits(&nonce, 199), 12);
        assert_eq!(leading_zero_bits(&nonce, 29698), 17);
        assert_eq!(solve(&nonce, 8), Some(199));
        assert_eq!(solve(&nonce, 16), Some(29698));
        assert!(check(&nonce, 29698, 17) && !check(&nonce, 29698, 18));
    }
}

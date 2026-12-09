//! The recovery phrase (docs/adr/0018): 24 words from the BIP39 English
//! list that bring an identity back on a new device when every other
//! device is gone.
//!
//! The phrase encodes a **recovery secret**, and the identity seed is
//! derived from it one way:
//!
//! ```text
//! seed = HKDF-SHA256(ikm = recovery secret, info = "todomu/v1/identity-from-recovery")
//! ```
//!
//! So the phrase can later also be the authority over the identity (a
//! signing key derived from the secret), which holding the seed alone
//! doesn't give.
//!
//! Identities made before recovery phrases have no secret; their phrase
//! encodes the seed itself. The two kinds use different checksums, and a
//! recovery secret is only ever chosen so that its phrase fails the
//! other kind's checksum, so a phrase never reads as both.
//!
//! ```text
//! words = 24 × 11 bits of data(32) ‖ checksum(1)
//! checksum = SHA-256(domain ‖ data)[0]
//! ```

use crate::CryptoError;
use crate::identity::IdentitySeed;
use crate::util::{fill_random, hkdf32};
use bip39::Language;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

const DOMAIN_RECOVERY: &[u8] = b"todomu/v1/recovery-phrase\0";
const DOMAIN_SEED: &[u8] = b"todomu/v1/seed-phrase\0";
const LABEL_SEED_FROM_RECOVERY: &[u8] = b"todomu/v1/identity-from-recovery";
/// Words in a phrase.
pub const RECOVERY_WORDS: usize = 24;

/// The secret a recovery phrase spells.
pub struct RecoverySecret(Zeroizing<[u8; 32]>);

impl fmt::Debug for RecoverySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoverySecret(..)")
    }
}

impl RecoverySecret {
    /// A fresh random secret, never one whose phrase would also read as a seed
    /// phrase.
    pub fn generate() -> Result<Self, CryptoError> {
        loop {
            let mut b = Zeroizing::new([0u8; 32]);
            fill_random(&mut *b)?;
            // Never a phrase that also reads as a seed phrase.
            if checksum(DOMAIN_RECOVERY, &b) != checksum(DOMAIN_SEED, &b) {
                return Ok(Self(b));
            }
        }
    }

    /// Restores a secret, e.g. from the keychain.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw secret. Keep it out of logs.
    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The identity this secret makes.
    pub fn identity_seed(&self) -> IdentitySeed {
        let seed = hkdf32(None, &*self.0, &[LABEL_SEED_FROM_RECOVERY]);
        IdentitySeed::from_bytes(*seed)
    }

    /// The 24 words. Secret.
    pub fn phrase(&self) -> Vec<&'static str> {
        encode(DOMAIN_RECOVERY, &self.0)
    }
}

/// The phrase of an identity made before recovery phrases: the seed
/// itself. `None` for the rare seed (1 in 256) whose phrase would also
/// read as a recovery phrase.
pub fn seed_phrase(seed: &IdentitySeed) -> Option<Vec<&'static str>> {
    let b = seed.expose_bytes();
    (checksum(DOMAIN_SEED, b) != checksum(DOMAIN_RECOVERY, b)).then(|| encode(DOMAIN_SEED, b))
}

/// What a phrase brings back.
#[derive(Debug)]
pub enum Recovered {
    /// A recovery phrase: the secret, and the identity it makes.
    Secret(RecoverySecret),
    /// An older identity's phrase: the seed itself.
    Seed(IdentitySeed),
}

impl Recovered {
    /// The identity seed either kind of phrase gives.
    pub fn identity_seed(&self) -> IdentitySeed {
        match self {
            Recovered::Secret(s) => s.identity_seed(),
            Recovered::Seed(s) => IdentitySeed::from_bytes(*s.expose_bytes()),
        }
    }
}

/// Reads a phrase as typed: any case, any spacing or numbering, and each
/// word may be cut to its first four letters (enough to tell BIP39 words
/// apart).
pub fn parse_recovery_phrase(text: &str) -> Result<Recovered, CryptoError> {
    let words = phrase_words(text);
    if words.len() != RECOVERY_WORDS {
        return Err(CryptoError::Malformed("a recovery phrase has 24 words"));
    }
    let mut bits: Vec<bool> = Vec::with_capacity(RECOVERY_WORDS * 11);
    for w in &words {
        let index =
            lookup(w).ok_or(CryptoError::Malformed("a word that isn't in the word list"))?;
        bits.extend((0..11).rev().map(|i| index >> i & 1 == 1));
    }
    let mut bytes = Zeroizing::new([0u8; 33]);
    for (i, b) in bits.iter().enumerate() {
        if *b {
            bytes[i / 8] |= 0x80 >> (i % 8);
        }
    }
    let mut data = Zeroizing::new([0u8; 32]);
    data.copy_from_slice(&bytes[..32]);
    let sum = bytes[32];
    if sum == checksum(DOMAIN_SEED, &data) {
        Ok(Recovered::Seed(IdentitySeed::from_bytes(*data)))
    } else if sum == checksum(DOMAIN_RECOVERY, &data) {
        Ok(Recovered::Secret(RecoverySecret(data)))
    } else {
        Err(CryptoError::Malformed(
            "the words don't fit together (a typo?)",
        ))
    }
}

/// The words as typed: any case, any spacing or numbering.
pub fn phrase_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// The first word (1-based) that isn't in the word list, to point at.
pub fn first_unknown_word(text: &str) -> Option<(usize, String)> {
    phrase_words(text)
        .into_iter()
        .enumerate()
        .find(|(_, w)| lookup(w).is_none())
        .map(|(i, w)| (i + 1, w))
}

/// A word, or its first four (or more) letters when they name one word.
fn lookup(w: &str) -> Option<u16> {
    let lang = Language::English;
    lang.find_word(w).or_else(|| {
        if w.len() < 4 {
            return None;
        }
        let mut found = lang
            .word_list()
            .iter()
            .enumerate()
            .filter(|(_, x)| x.starts_with(w));
        match (found.next(), found.next()) {
            (Some((i, _)), None) => u16::try_from(i).ok(),
            _ => None,
        }
    })
}

fn checksum(domain: &[u8], data: &[u8; 32]) -> u8 {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(data);
    h.finalize()[0]
}

fn encode(domain: &[u8], data: &[u8; 32]) -> Vec<&'static str> {
    let mut bytes = Zeroizing::new([0u8; 33]);
    bytes[..32].copy_from_slice(data);
    bytes[32] = checksum(domain, data);
    let list = Language::English.word_list();
    let mut out = Vec::with_capacity(RECOVERY_WORDS);
    for w in 0..RECOVERY_WORDS {
        let mut index = 0usize;
        for i in 0..11 {
            let bit = w * 11 + i;
            let set = bytes[bit / 8] & (0x80 >> (bit % 8)) != 0;
            index = index << 1 | usize::from(set);
        }
        out.push(list[index]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recovery_phrase_brings_back_the_identity() {
        let secret = RecoverySecret::generate().unwrap();
        let words = secret.phrase();
        assert_eq!(words.len(), 24);
        let typed = words
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {}", i + 1, w.to_uppercase()))
            .collect::<Vec<_>>()
            .join("\n");
        let Recovered::Secret(back) = parse_recovery_phrase(&typed).unwrap() else {
            panic!("read as the wrong kind")
        };
        assert_eq!(back.expose_bytes(), secret.expose_bytes());
        assert_eq!(
            back.identity_seed().expose_bytes(),
            secret.identity_seed().expose_bytes()
        );
        // The first four letters are enough.
        let short: Vec<String> = words.iter().map(|w| w.chars().take(4).collect()).collect();
        assert!(matches!(
            parse_recovery_phrase(&short.join(" ")),
            Ok(Recovered::Secret(_))
        ));
    }

    #[test]
    fn older_identities_get_their_seed_back() {
        // Some seeds' phrases would be ambiguous; those have none.
        let mut shown = 0;
        for n in 0..=255u8 {
            let seed = IdentitySeed::from_bytes([n; 32]);
            if let Some(words) = seed_phrase(&seed) {
                shown += 1;
                let Recovered::Seed(back) = parse_recovery_phrase(&words.join(" ")).unwrap() else {
                    panic!("read as the wrong kind")
                };
                assert_eq!(back.expose_bytes(), seed.expose_bytes());
            }
        }
        assert!(shown > 240);
    }

    #[test]
    fn mistakes_are_caught() {
        let secret = RecoverySecret::generate().unwrap();
        let mut words: Vec<&str> = secret.phrase();
        assert!(parse_recovery_phrase(&words[..23].join(" ")).is_err());
        let mut typo = words.clone();
        typo[3] = "notaword";
        assert!(parse_recovery_phrase(&typo.join(" ")).is_err());
        // Two words swapped: the checksum catches nearly all of these.
        let mut caught = 0;
        for i in 0..23 {
            words.swap(i, i + 1);
            if words[i] != words[i + 1] && parse_recovery_phrase(&words.join(" ")).is_err() {
                caught += 1;
            }
            words.swap(i, i + 1);
        }
        assert!(caught >= 20, "{caught}");
    }
}

//! The recovery phrase (docs/adr/0018).

use crate::ClientError;
use crate::records::{NewIdentity, RestoredIdentity};
use todomu_crypto::{IdentitySeed, Recovered, RecoverySecret, parse_recovery_phrase, seed_phrase};

fn internal(e: todomu_crypto::CryptoError) -> ClientError {
    ClientError::Internal {
        reason: e.to_string(),
    }
}

fn bytes32(b: &[u8], what: &str) -> Result<[u8; 32], ClientError> {
    b.try_into()
        .map_err(|_| ClientError::invalid(format!("{what} must be 32 bytes")))
}

/// A new identity, made from a fresh recovery secret.
pub fn new_identity() -> Result<NewIdentity, ClientError> {
    let secret = RecoverySecret::generate().map_err(internal)?;
    Ok(NewIdentity {
        identity_seed: secret.identity_seed().expose_bytes().to_vec(),
        recovery_secret: secret.expose_bytes().to_vec(),
    })
}

/// The 24 words for this identity. With its recovery secret, the
/// recovery phrase; without (an identity made before recovery phrases),
/// the phrase of the seed itself. Secret: show it only to its owner.
pub fn recovery_phrase(
    identity_seed: &[u8],
    recovery_secret: Option<Vec<u8>>,
) -> Result<Vec<String>, ClientError> {
    let seed = IdentitySeed::from_bytes(bytes32(identity_seed, "the identity seed")?);
    if let Some(r) = recovery_secret {
        let secret = RecoverySecret::from_bytes(bytes32(&r, "the recovery secret")?);
        if secret.identity_seed().expose_bytes() == seed.expose_bytes() {
            return Ok(secret.phrase().iter().map(|w| (*w).to_string()).collect());
        }
    }
    seed_phrase(&seed)
        .map(|w| w.iter().map(|w| (*w).to_string()).collect())
        .ok_or_else(|| {
            ClientError::invalid(
                "this identity has no recovery phrase; add your other devices by pairing instead",
            )
        })
}

/// The identity a recovery phrase brings back.
pub fn restore_identity(phrase: &str) -> Result<RestoredIdentity, ClientError> {
    let count = todomu_crypto::phrase_words(phrase).len();
    if count != todomu_crypto::RECOVERY_WORDS {
        return Err(ClientError::invalid(format!(
            "that's {count} words; a recovery phrase has 24"
        )));
    }
    if let Some((n, word)) = todomu_crypto::first_unknown_word(phrase) {
        return Err(ClientError::invalid(format!(
            "word {n}, \u{201c}{word}\u{201d}, isn't one of the recovery words"
        )));
    }
    let recovered = parse_recovery_phrase(phrase).map_err(|e| match e {
        todomu_crypto::CryptoError::Malformed(why) => ClientError::invalid(why),
        other => internal(other),
    })?;
    Ok(RestoredIdentity {
        identity_seed: recovered.identity_seed().expose_bytes().to_vec(),
        recovery_secret: match recovered {
            Recovered::Secret(s) => Some(s.expose_bytes().to_vec()),
            Recovered::Seed(_) => None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_identities_restore_with_their_secret() {
        let id = new_identity().unwrap();
        let words = recovery_phrase(&id.identity_seed, Some(id.recovery_secret.clone())).unwrap();
        let back = restore_identity(&words.join(" ")).unwrap();
        assert_eq!(back.identity_seed, id.identity_seed);
        assert_eq!(back.recovery_secret, Some(id.recovery_secret));
        // Without the secret (an older identity), the seed's own phrase.
        let old = vec![9u8; 32];
        let words = recovery_phrase(&old, None).unwrap();
        let back = restore_identity(&words.join(" ")).unwrap();
        assert_eq!((back.identity_seed, back.recovery_secret), (old, None));
        // Mistakes say where.
        let mut typo = words.clone();
        typo[6] = "lunh".into();
        let ClientError::InvalidInput { reason } = restore_identity(&typo.join(" ")).unwrap_err()
        else {
            panic!()
        };
        assert!(
            reason.contains("word 7") && reason.contains("lunh"),
            "{reason}"
        );
        let ClientError::InvalidInput { reason } = restore_identity("just where").unwrap_err()
        else {
            panic!()
        };
        assert!(reason.contains("2 words"), "{reason}");
    }
}

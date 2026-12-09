//! A known-answer vector for the op envelopes in a list log: one op sealed
//! with `OP_CONTEXT` as its context, under the crypto crate's fixed test
//! inputs (seed 00..1f, list 0x11…, epoch-7 key 0x22…, nonce 0x33…). If it
//! stops opening, the context label changed, and no device could open the
//! logs it already holds.
//!
//! The blob was cross-checked with an independent implementation (Python:
//! hashlib/hmac for HKDF and SHA-256, libsodium via PyNaCl for Ed25519 and
//! XChaCha20-Poly1305).

use todomu_crypto::{
    Author, CryptoError, Identity, IdentitySeed, LinkAuthPublic, ListKey, ListKeyring,
    PublicIdentity, SignerDirectory, open_op,
};
use todomu_model::{ListId, ShareLinkId, UserId};
use todomu_sync::OP_CONTEXT;

const SEALED_OP: &str = concat!(
    "010000000733333333333333333333333333333333333333333333333393fbce",
    "f14726116a2876b170a5cbb71ff015717f3d0852ac930b116ad9abaa42a372b0",
    "fa410addb397a886e7c55fcc6f29334b62891608300511f4f37a85c11e163b5a",
    "eab44eddc43739f73dd51fe15084076a7298fca71fff347cb8cce30afdf46a2c",
    "9d9a70a0510ac876757ec978f8747a536747f084bdd9f87a7b5a4768c3766918",
    "e74cd641349aeae9660db054a707c7330836f0e3cbb86ce3f830de7b28208832",
    "14935bed862ee554457a2f21ca111bcdc3eaf1a1194d3eb9befb8e8d6bf1701a",
    "a2dafdeb5d72f91da422e512327a9f1328ce87e5741b242f6c0f903a302e96f5",
    "257384d2b06825cade68dc857ce20af0e4af04cd287d55f6d5385edd622b7c01",
    "8c321217330dad97f8fdba33aa",
);

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct OneMember(PublicIdentity);

impl SignerDirectory for OneMember {
    fn member(&self, user: &UserId) -> Option<PublicIdentity> {
        (self.0.user_id() == *user).then_some(self.0)
    }
    fn link(&self, _: &ShareLinkId) -> Option<LinkAuthPublic> {
        None
    }
}

#[test]
fn kat_list_log_op() {
    assert_eq!(OP_CONTEXT, b"todomu/v1/list-log-op");
    let me = Identity::from_seed(IdentitySeed::from_bytes(core::array::from_fn(|i| i as u8)));
    let list = ListId::from_random_bytes([0x11; 16]);
    let ring = ListKeyring::from_key(ListKey::from_bytes(7, [0x22; 32]));
    let directory = OneMember(*me.public());
    let blob = unhex(SEALED_OP);

    let op = open_op(&ring, &list, OP_CONTEXT, &blob, &directory).unwrap();
    assert_eq!(op.author, Author::Member(me.user_id()));
    assert_eq!(op.epoch, 7);
    assert_eq!(op.payload.as_slice(), b"hello");

    // The context is part of what was sealed.
    assert_eq!(
        open_op(&ring, &list, b"todomu/v1/list-log", &blob, &directory).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

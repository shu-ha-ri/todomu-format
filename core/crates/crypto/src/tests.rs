//! Unit tests that need crate internals: known-answer vectors (fixed nonces
//! and ephemeral keys) and format-level checks.

use super::*;
use todomu_model::{ListId, ShareLinkId, UserId};
use x25519_dalek::StaticSecret;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn kat_identity() -> Identity {
    Identity::from_seed(IdentitySeed::from_bytes(core::array::from_fn(|i| i as u8)))
}

fn kat_list() -> ListId {
    ListId::from_random_bytes([0x11; 16])
}

fn kat_key() -> ListKey {
    ListKey::from_bytes(7, [0x22; 32])
}

// Known-answer vectors. These were computed once from this implementation
// (the UserId was cross-checked with an independent SHA-256). If any of them
// changes, a KDF label, AAD layout or wire format changed: that is a breaking
// change for every existing user and must come with a new version byte.

#[test]
fn kat_identity_derivation() {
    let id = kat_identity();
    assert_eq!(
        id.public().sign.to_vec(),
        unhex("9166a2dc6bfb589b6afd80bb128d0e8b1c7eb0878510efe138f8cd3b04f95958")
    );
    assert_eq!(
        id.public().agree.to_vec(),
        unhex("3f4490a2fa7b66e1ee4bc6b7c105bb1dd9b4be80909a3ae518536554a595f92a")
    );
    assert_eq!(
        id.user_id().as_bytes().to_vec(),
        unhex("ea9c82e274ec886eb8dbfb2d1c38dd75707660f60c1d9fdaff6db72b342b542a")
    );
}

#[test]
fn kat_sealed_blob() {
    // 1 + 4 + 24 header, 256 padded plaintext, 16 tag. The first five
    // ciphertext bytes equal the unpadded v0 vector (same key stream XOR
    // "hello"), which cross-checks that padding comes after the content.
    let blob =
        aead::seal_with_nonce(&kat_key(), &kat_list(), b"ctx", b"hello", &[0x33; 24]).unwrap();
    assert_eq!(
        blob,
        unhex(
            "0100000007333333333333333333333333333333333333333333333333\
             fa9f4801aa446586a01809ab5ee6ab272d6001095dfe5eb10cd1ee076e809e69\
             f7588e2793a606d075344fd91548753f83caeca7fa024b125b2bd8f01c795bdb\
             fa2a75781e2929db20d946ff0803a14a82a9aa9a44f996efc09d422d3b361269\
             346544f8f61ccfd10ac876757ec978f8747a536747f084bdd9f87a7b5a4768c3\
             766918e74cd641349aeae9660db054a707c7330836f0e3cbb86ce3f830de7b28\
             20883214935bed862ee554457a2f21ca111bcdc3eaf1a1194d3eb9befb8e8d6b\
             f1701aa2dafdeb5d72f91da422e512327a9f1328ce87e5741b242f6c0f903a30\
             2e96f5257384d2b06825cade68dc857ce20af0e4af04cd287d55f6d5385edd62\
             2a0f648d32dc3738c73081b1487c904b"
        )
    );
    let ring = ListKeyring::from_key(kat_key());
    assert_eq!(
        open(&ring, &kat_list(), b"ctx", &blob).unwrap().as_slice(),
        b"hello"
    );
}

#[test]
fn kat_member_wrap() {
    let id = kat_identity();
    let eph = StaticSecret::from([0x44; 32]);
    let w =
        member_wrap::wrap_with(&kat_key(), &kat_list(), id.public(), &eph, &[0x55; 24]).unwrap();
    assert_eq!(
        w,
        unhex(
            "01ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b\
             555555555555555555555555555555555555555555555555\
             5296cb8cb5d387de47940ef56b98d6c79459589e92b1aec218658a685f569609\
             b60713dad19d1bdd7954104081b2cb76"
        )
    );
    let k = unwrap_list_key_as_member(&id, &kat_list(), 7, &w).unwrap();
    assert_eq!(k.expose_bytes(), &[0x22; 32]);
}

fn sha256(b: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha256::digest(b).to_vec()
}

/// The identity's ML-KEM-768 key (docs/adr/0030). The seed and the
/// encapsulation key were cross-checked with OpenSSL 4.1
/// (`genpkey -algorithm ML-KEM-768 -pkeyopt hexseed:<kem seed>`).
#[test]
fn kat_identity_kem_key() {
    let id = kat_identity();
    let mut seed = [0u8; 64];
    hkdf::Hkdf::<sha2::Sha256>::new(None, id.seed().expose_bytes())
        .expand(identity::LABEL_KEM, &mut seed)
        .unwrap();
    assert_eq!(
        seed.to_vec(),
        unhex(
            "4fcb933563e4cbab8b167c32d715cece4257dfb64936acca18004e10cbc1a6a9\
             43b49db72d4430a2cf4d06e1cf8dab1f942770c5170a6f93a5a11b453c425fa1"
        )
    );
    assert_eq!(
        sha256(id.kem_public().as_bytes()),
        unhex("51c7da5f3185d7840614a7aad9f976cae9df4c6b43955b17698d002639b68f43")
    );
    // The signed statement (1313 bytes), as its SHA-256. Ed25519 is
    // deterministic, so it never changes.
    let statement = id.kem_key_statement().to_bytes();
    assert_eq!(statement.len(), SIGNED_KEM_KEY_LEN);
    assert_eq!(
        sha256(&statement),
        unhex("73327953e1a9b5fca9d7c764fe62160470e94cd040cd2a14aab82804d871d2b6")
    );
    let parsed = SignedKemKey::from_bytes(&statement).unwrap();
    parsed.verify().unwrap();
    assert_eq!(parsed.user_id(), id.user_id());
}

/// A hybrid (`0x02`) member wrap with a fixed ephemeral key, ML-KEM
/// randomness and nonce. The ML-KEM ciphertext (bytes 33..1121) was
/// cross-checked with OpenSSL 4.1 (`pkeyutl -encap -pkeyopt hexikme:66…`).
#[test]
fn kat_member_wrap_hybrid() {
    let id = kat_identity();
    let eph = StaticSecret::from([0x44; 32]);
    let w = member_wrap::wrap_hybrid_with(
        &kat_key(),
        &kat_list(),
        id.public(),
        id.kem_public(),
        &eph,
        &[0x66; 32],
        &[0x55; 24],
    )
    .unwrap();
    assert_eq!(MEMBER_WRAP_V2_LEN, 1193);
    assert_eq!(LINK_WRAP_V2_LEN, 1193);
    assert_eq!(SIGNED_KEM_KEY_LEN, 1313);
    assert_eq!(w.len(), MEMBER_WRAP_V2_LEN);
    // Version and ephemeral key (the same as in the v1 vector).
    assert_eq!(
        w[..33],
        unhex("02ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b")
    );
    assert_eq!(
        sha256(&w[33..1121]),
        unhex("41c20c7470623d1e064be4ae1219911b17ee44edc6773727c26b8155e59822fc")
    );
    // Nonce, then the wrapped key and tag.
    assert_eq!(
        w[1121..],
        unhex(
            "555555555555555555555555555555555555555555555555\
             84934dcb68ea6845926237e8de26a44e05f1d21cfc54fd5d0ad963fd80225c36\
             201cd418a117773a6a1d4d6caafc25c9"
        )
    );
    assert_eq!(
        sha256(&w),
        unhex("b3cba8a06a42208d81b923c458b12a297b7d76ae49d73c595d84e9cd79982d84")
    );
    let k = unwrap_list_key_as_member(&id, &kat_list(), 7, &w).unwrap();
    assert_eq!(k.expose_bytes(), &[0x22; 32]);
}

#[test]
fn kat_link_wrap() {
    let link = ShareLinkId::from_random_bytes([0x66; 16]);
    let secret = ShareLinkSecret::from_bytes([0x77; 32]);
    let public = crate::LinkKeys::derive(&secret, &link).public();
    let eph = x25519_dalek::StaticSecret::from([0x99; 32]);
    let w = link::wrap_with(&public, &link, &kat_key(), &kat_list(), &eph, &[0x88; 24]).unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        hex(&public.agree),
        "0949b3e9f3a53d80359c00067b74a5c17d3e3bfbffb65aa8bed7bd5a6e6db41e"
    );
    assert_eq!(
        hex(&w),
        concat!(
            "01ba193836cff1f4e866c139715d306408d26a76f76d638a39afc1001084d25411",
            "888888888888888888888888888888888888888888888888",
            "ede488f592ee91d05e279225c3919601dba2d88a160a2280ce029c8dd2c39b42",
            "2d13fc133a2f4cd622eab316fc194f50",
        )
    );
    let k = unwrap_list_key_from_link(&secret, &link, &kat_list(), 7, &w).unwrap();
    assert_eq!(k.expose_bytes(), &[0x22; 32]);
}

/// A hybrid (`0x02`) link wrap, to the link's derived ML-KEM key.
#[test]
fn kat_link_wrap_hybrid() {
    let link = ShareLinkId::from_random_bytes([0x66; 16]);
    let secret = ShareLinkSecret::from_bytes([0x77; 32]);
    let public = crate::LinkKeys::derive(&secret, &link).public();
    let kem = link_kem_public(&secret, &link);
    assert_eq!(
        sha256(kem.as_bytes()),
        unhex("386ad8cf53257cfe106094bccf111d8a3ed5724e08a2dee5a2084c3d1f0ec668")
    );
    let eph = StaticSecret::from([0x99; 32]);
    let w = link::wrap_hybrid_with(
        &public,
        &kem,
        &link,
        &kat_key(),
        &kat_list(),
        &eph,
        &[0x66; 32],
        &[0x88; 24],
    )
    .unwrap();
    assert_eq!(w.len(), LINK_WRAP_V2_LEN);
    assert_eq!(
        sha256(&w),
        unhex("75ae3f8b4b789c62adbddafe433f9d1bb6fa1784c732b8bf4265eeba20f54d58")
    );
    let k = unwrap_list_key_from_link(&secret, &link, &kat_list(), 7, &w).unwrap();
    assert_eq!(k.expose_bytes(), &[0x22; 32]);
}

#[test]
fn documented_lengths() {
    assert_eq!(SEALED_OVERHEAD, 45);
    assert_eq!(MEMBER_WRAP_V1_LEN, 105);
    assert_eq!(LINK_WRAP_V1_LEN, 105);
    assert_eq!(aead::LABEL_ITEM.len(), 14);
}

#[test]
fn low_order_recipient_key_is_rejected() {
    let mut bad = *kat_identity().public();
    bad.agree = [0u8; 32];
    assert!(matches!(
        wrap_list_key_for_member(&kat_key(), &kat_list(), &bad),
        Err(CryptoError::Malformed(_))
    ));
}

#[test]
fn low_order_ephemeral_key_is_rejected() {
    let id = kat_identity();
    let mut w = wrap_list_key_for_member(&kat_key(), &kat_list(), id.public()).unwrap();
    w[1..33].fill(0);
    assert_eq!(
        unwrap_list_key_as_member(&id, &kat_list(), 7, &w).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn debug_never_prints_secrets() {
    let seed = IdentitySeed::from_bytes([0xab; 32]);
    let id = Identity::from_seed(seed.clone());
    let key = ListKey::from_bytes(3, [0xab; 32]);
    let ring = ListKeyring::from_key(key.clone());
    let secret = ShareLinkSecret::from_bytes([0xab; 32]);
    let all = format!("{seed:?} {id:?} {key:?} {ring:?} {secret:?}");
    assert!(
        !all.contains("ab, ab") && !all.contains("171") && !all.contains("abab"),
        "{all}"
    );
    assert!(all.contains("redacted"));
}

// Cross-checked with an independent HKDF-SHA256 (Python's hmac/hashlib).
#[test]
fn kat_inbox_derivation() {
    let seed = IdentitySeed::from_bytes(core::array::from_fn(|i| i as u8));
    let inbox = derive_inbox(&seed);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        inbox.list.0.to_string(),
        "e41bd8f8-1150-4845-9caf-e2af4d09f4e1"
    );
    assert_eq!(
        hex(inbox.key.expose_bytes()),
        "2ee6fcc0aa25a7c08c08102db222d9007e46b6577c0240e71c5cfa74f95e10af"
    );
    assert_eq!(inbox.key.epoch(), 0);
    // Deterministic, and another seed's Inbox is another list.
    assert_eq!(derive_inbox(&seed).list, inbox.list);
    let other = derive_inbox(&IdentitySeed::from_bytes([9; 32]));
    assert_ne!(other.list, inbox.list);
    assert_ne!(other.key.expose_bytes(), inbox.key.expose_bytes());
    // Not the seed, and the id isn't a piece of the key.
    assert_ne!(inbox.key.expose_bytes(), seed.expose_bytes());
    assert_ne!(inbox.list.as_bytes()[..], inbox.key.expose_bytes()[..16]);
}

#[test]
fn kat_signed_formats() {
    // Ed25519 signatures are deterministic, so these freeze every new label.
    let (id, list, key) = (kat_identity(), kat_list(), kat_key());
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let commitment = crate::key_commitment(&list, &key);
    let link = todomu_model::ShareLinkId::from_random_bytes([0x44; 16]);
    let link_auth = crate::LinkKeys::derive(&crate::ShareLinkSecret::from_bytes([0x55; 32]), &link)
        .auth_public();
    let ann = crate::announce_key(
        &id,
        &list,
        &key,
        crate::KeyChangeReason::ListCreated,
        &[id.user_id()],
        &[link],
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    // Cross-checked against an independent HKDF-SHA256 (Python hmac/hashlib).
    assert_eq!(
        hex(&commitment),
        "0c3a9345512af287c1eb59fb543beb3b72e7b2ba37300098eacff9bbc32062e1"
    );
    assert_eq!(
        hex(&link_auth.0),
        "cef8c8bd6b26491abe750ac8aff2f93b4b24d4ea1c159c47f08daf0ce49a212d"
    );
    assert_eq!(
        hex(&ann),
        concat!(
            "01111111111111411191111111111111110000000",
            "70c3a9345512af287c1eb59fb543beb3b72e7b2ba37300098eacff9bbc32062e1",
            "01",
            "9166a2dc6bfb589b6afd80bb128d0e8b1c7eb0878510efe138f8cd3b04f95958",
            "3f4490a2fa7b66e1ee4bc6b7c105bb1dd9b4be80909a3ae518536554a595f92a",
            "00000001",
            "ea9c82e274ec886eb8dbfb2d1c38dd75707660f60c1d9fdaff6db72b342b542a",
            "00000001",
            "44444444444444448444444444444444",
            "83be5269cbb6c59f4146fa7da685175570484b6744131edee88abb121f666160",
            "418bb2cf53095f8fd2fe2fdfc688d4860c378281745a36a5ca52f95c7baae109",
        )
    );
}

#[test]
fn kat_invite_tag() {
    // Cross-checked with an independent HMAC-SHA256 (the list id's bytes
    // are 0x11 with the UUID version and variant bits set).
    let tag = invite_tag(
        &ContactSecret::from_bytes([0x77; 16]),
        &kat_list(),
        &todomu_model::UserId([0x44; 32]),
        &todomu_model::UserId([0x55; 32]),
        &todomu_model::UserId([0x66; 32]),
    );
    assert_eq!(
        tag.to_vec(),
        unhex("19816533fa0cf76e943cc19c3111ba4800a0aecc346054e91f97238d20ee714b")
    );
}

#[test]
fn kat_contact_link_id() {
    // Cross-checked with an independent HMAC-SHA256.
    let id = ContactSecret::from_bytes([0x77; 16]).link_id();
    assert_eq!(id.to_vec(), unhex("f2485912f09f1fb63114c1f5d050b0fc"));
}

#[test]
fn kat_sealed_invite() {
    let anna = kat_identity();
    let ben = Identity::from_seed(IdentitySeed::from_bytes([0x99; 32]));
    let sealed = invite::seal_invite_with(
        &anna,
        ben.public(),
        &ContactSecret::from_bytes([0x77; 16]),
        &InviteDetails {
            list: &kat_list(),
            creator: &anna.user_id(),
            list_name: "Groceries",
            profile: Some(&todomu_model::Profile {
                name: "Anna".into(),
                avatar: Some("fox".into()),
                color: "green".into(),
            }),
            role: todomu_model::Role::Editor,
            kind: todomu_model::ListKind::Tasks,
        },
        &StaticSecret::from([0x44; 32]),
        &[0x33; 24],
    )
    .unwrap();
    // 1 + 32 + 24 header, 272 padded plaintext (268 + marker), 16 tag.
    assert_eq!(sealed.len(), 345);
    // The whole blob, as its SHA-256.
    use sha2::Digest as _;
    assert_eq!(
        sha2::Sha256::digest(&sealed).to_vec(),
        unhex("54cc67bb7fe3f4323d901429c97dc76fad8ef48b962e5dbb0c19411cadf9e7ae")
    );
    // Cross-checked with hashlib: SHA-256("todomu/v1/invite-id\0" ‖ sealed).
    assert_eq!(hex(&invite_id(&sealed)), "00929d00506fef1e7dd587e371ed886f");
    let inv = open_invite(&ben, &kat_list(), &sealed).unwrap();
    assert_eq!(inv.creator, anna.user_id());
    assert!(inv.through(&ContactSecret::from_bytes([0x77; 16])));
}

// The vectors below were each recomputed independently in Python: HKDF,
// HMAC and SHA-256 from hashlib/hmac; Ed25519, X25519 and
// XChaCha20-Poly1305 from libsodium (PyNaCl); the BIP39 English word list
// from Trezor's `mnemonic` package.

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn kat_link() -> (ShareLinkId, crate::LinkKeys) {
    let link = ShareLinkId::from_random_bytes([0x44; 16]);
    let keys = crate::LinkKeys::derive(&ShareLinkSecret::from_bytes([0x55; 32]), &link);
    (link, keys)
}

fn kat_challenge(purpose: AuthPurpose) -> AuthChallenge {
    AuthChallenge {
        origin: "https://sync.todomu.app".into(),
        purpose,
        nonce: [0x33; 32],
        issued_at_ms: 1_700_000_000_000,
    }
}

/// The fixed identity as the only member, and the fixed link.
struct KatDirectory;

impl SignerDirectory for KatDirectory {
    fn member(&self, user: &UserId) -> Option<PublicIdentity> {
        let id = kat_identity();
        (id.user_id() == *user).then(|| *id.public())
    }
    fn link(&self, link: &ShareLinkId) -> Option<LinkAuthPublic> {
        let (id, keys) = kat_link();
        (id == *link).then(|| keys.auth_public())
    }
}

#[test]
fn kat_auth() {
    let challenge = kat_challenge(AuthPurpose::Login);
    assert_eq!(
        hex(&challenge.message().unwrap()),
        concat!(
            "746f646f6d752f76312f6175746800", // todomu/v1/auth\0
            "01",                             // version
            "02",                             // purpose: login
            "0000018bcfe56800",               // issued_at_ms
            "3333333333333333333333333333333333333333333333333333333333333333", // nonce
            "0017",                           // origin length
            "68747470733a2f2f73796e632e746f646f6d752e617070", // origin
        )
    );
    let id = kat_identity();
    let sig = id.sign_auth(&challenge).unwrap();
    assert_eq!(
        hex(&sig),
        concat!(
            "a4600b3a3842f358930b4178e4a2b973fac918bd163dc374a23920af303c18c2",
            "2c0f7c72bcee9db205855f96aea847f5ae3b2e800a368a833fc68884e332980d",
        )
    );
    id.public().verify_auth(&challenge, &sig).unwrap();

    // A browser guest answers with the link's auth key.
    let challenge = kat_challenge(AuthPurpose::LinkAccess);
    let (_, keys) = kat_link();
    let sig = keys.sign_auth(&challenge).unwrap();
    assert_eq!(
        hex(&sig),
        concat!(
            "4b58b9b7f9c87003dba585eac0db59f074db593cc7aad4dd159e004bf36068db",
            "09666a3371db75113ad9a223a109dd735939c1d041a9e1e2e5a7ea887cd62c0d",
        )
    );
    keys.auth_public().verify_auth(&challenge, &sig).unwrap();
}

#[test]
fn kat_key_grant() {
    let (id, list) = (kat_identity(), kat_list());
    let to = GrantTarget::Member(id.user_id());
    let wraps = [(6, vec![0xab; 4]), (7, vec![0xcd; 3])];
    let sig = sign_key_grant(&id, &list, &to, &wraps).unwrap();
    assert_eq!(
        hex(&sig),
        concat!(
            "37115b79c71ddf02f51064b96a66f9e9bae524a3cc781910c1c382bdd1ffe5c7",
            "f1e2db01a069a9f75fccdf0fc428473fc9660c096efa416cd87f40b3acd32705",
        )
    );
    verify_key_grant(id.public(), &list, &to, &wraps, &sig).unwrap();

    let to = GrantTarget::Link(kat_link().0);
    let wraps = [(7, vec![0xab; 4])];
    let sig = sign_key_grant(&id, &list, &to, &wraps).unwrap();
    assert_eq!(
        hex(&sig),
        concat!(
            "5073e2848fedba603f5cfe6a9646b7d82d98cf88e832143f6d2680ee980370eb",
            "4dd8e149a77cb79e468fb21428fe47bb7af74537c862535d43fc9566f7378b09",
        )
    );
    verify_key_grant(id.public(), &list, &to, &wraps, &sig).unwrap();
}

#[test]
fn kat_owners() {
    let id = kat_identity();
    let signed = sign_owners(&id, &kat_list(), 1, &[UserId([0x44; 32]), id.user_id()]).unwrap();
    assert_eq!(
        hex(&signed.to_bytes().unwrap()),
        concat!(
            "01",                                                               // version
            "11111111111141119111111111111111",                                 // list
            "00000001",                                                         // statement number
            "9166a2dc6bfb589b6afd80bb128d0e8b1c7eb0878510efe138f8cd3b04f95958", // signer
            "3f4490a2fa7b66e1ee4bc6b7c105bb1dd9b4be80909a3ae518536554a595f92a",
            "00000002", // owners, sorted
            "4444444444444444444444444444444444444444444444444444444444444444",
            "ea9c82e274ec886eb8dbfb2d1c38dd75707660f60c1d9fdaff6db72b342b542a",
            "0241dcb3ae5019bf48c9ec5b452834fe6125ef33de6cc909dfa84cb8b5be07e3", // signature
            "58855b6317f4ccc5bf2a705ba13e4dcc0de9adbb664b87572459028553b37806",
        )
    );
    signed.verify().unwrap();
}

#[test]
fn kat_guest_certificate() {
    let (link, keys) = kat_link();
    let cert = keys.certify(&kat_list(), &GuestKey::from_bytes([0xcc; 32]));
    assert_eq!(cert.link_id, link);
    assert_eq!(
        hex(&cert.guest_key),
        "ca57eed30e4a7274ef4c648f56f58f880b20d2ca25725d9e5c13c83c08c09aeb"
    );
    assert_eq!(
        hex(&cert.signature),
        concat!(
            "7a3357d5c8b73d323cf9d7c70d95a5335cd602f1e213bec4ab17c3d609cd8c16",
            "c9ada7bc8ce11f23b707b857c43c6784dc443ef5f1ee2b678dc23fa87b81240d",
        )
    );
    cert.verify(&kat_list(), &keys.auth_public()).unwrap();
}

#[test]
fn kat_op_envelopes() {
    // 29 header + 256 padded inner envelope + 16 tag. The inner envelope
    // (with the "todomu/v1/op\0" signature) is pinned in full, the sealed
    // blob as its SHA-256.
    use sha2::Digest as _;
    let (id, list) = (kat_identity(), kat_list());
    let ring = ListKeyring::from_key(kat_key());
    let nonce = [0x33; 24];

    let blob = envelope::seal_member_op_with(&id, &ring, &list, b"ctx", b"hello", &nonce).unwrap();
    assert_eq!(blob.len(), 301);
    assert_eq!(
        hex(&open(&ring, &list, b"ctx", &blob).unwrap()),
        concat!(
            "01",                                                               // envelope version
            "01",                                                               // member
            "ea9c82e274ec886eb8dbfb2d1c38dd75707660f60c1d9fdaff6db72b342b542a", // user id
            "64e2a935e5b16023d340cf973bd8d0b2ed4447dff2f105ef5ca4765addeec1c5", // signature
            "bacce28b7befd9d214652c51d573befe2ad6a6acb03a8827b57b2f389619d606",
            "68656c6c6f", // "hello"
        )
    );
    assert_eq!(
        hex(&sha2::Sha256::digest(&blob)),
        "41c1d4f2f0703ceb6bf1741b06320c57e2d167fe3cae7a2abc6a4682b6cda9d1"
    );
    let op = open_op(&ring, &list, b"ctx", &blob, &KatDirectory).unwrap();
    assert_eq!(op.author, Author::Member(id.user_id()));
    assert_eq!(op.payload.as_slice(), b"hello");

    let (_, keys) = kat_link();
    let guest = GuestKey::from_bytes([0xcc; 32]);
    let cert = keys.certify(&list, &guest);
    let blob = envelope::seal_guest_op_with(&guest, &cert, &ring, &list, b"ctx", b"hello", &nonce)
        .unwrap();
    assert_eq!(
        hex(&open(&ring, &list, b"ctx", &blob).unwrap()),
        concat!(
            "01",                                                               // envelope version
            "02",                                                               // guest
            "44444444444444448444444444444444",                                 // link id
            "ca57eed30e4a7274ef4c648f56f58f880b20d2ca25725d9e5c13c83c08c09aeb", // guest key
            "7a3357d5c8b73d323cf9d7c70d95a5335cd602f1e213bec4ab17c3d609cd8c16", // certificate
            "c9ada7bc8ce11f23b707b857c43c6784dc443ef5f1ee2b678dc23fa87b81240d",
            "992ed55d98a507fef6b1fadddf99d67864a8a579fc1b6ba6f90ce53ac1b8dd33", // signature
            "7b1b882b0b7cfe57a05b40c8d7cbf352199d742bdcb2410f1a7c4d6113e09806",
            "68656c6c6f", // "hello"
        )
    );
    assert_eq!(
        hex(&sha2::Sha256::digest(&blob)),
        "755ae7d31d2592fd0401ed3e3cefdafb051cf7d56fa8b0e413b530f9c267dbee"
    );
    let op = open_op(&ring, &list, b"ctx", &blob, &KatDirectory).unwrap();
    assert_eq!(
        op.author,
        Author::Guest {
            link_id: cert.link_id,
            guest_key: guest.public()
        }
    );
}

#[test]
fn kat_local_records() {
    // 0x01 ‖ nonce(24) ‖ ciphertext ‖ tag: no padding.
    let key = LocalStoreKey::derive(kat_identity().seed());
    let sealed = key
        .seal_with_nonce("list/a", b"hello", &[0x33; 24])
        .unwrap();
    assert_eq!(
        hex(&sealed),
        concat!(
            "01",                                               // version
            "333333333333333333333333333333333333333333333333", // nonce
            "e6aaaf8d8c479bc8e607561572298643b2137095e7",       // ciphertext and tag
        )
    );
    assert_eq!(key.open("list/a", &sealed).unwrap().as_slice(), b"hello");

    let key = LocalStoreKey::for_guest(&[0x77; 32]);
    let sealed = key
        .seal_with_nonce("list/a", b"hello", &[0x33; 24])
        .unwrap();
    assert_eq!(
        hex(&sealed),
        concat!(
            "01",
            "333333333333333333333333333333333333333333333333",
            "9c5d1e72e8d6eedddec3c7de69fd10451f7b7e9986",
        )
    );
    assert_eq!(key.open("list/a", &sealed).unwrap().as_slice(), b"hello");
}

#[test]
fn kat_pairing() {
    let mut bytes = vec![0x12; PAIRING_CHANNEL_LEN];
    bytes.extend_from_slice(&[0x34; 32]);
    let request = PairingRequest::from_bytes(&bytes).unwrap();
    assert_eq!(
        hex(&request.public()),
        "ffc951aa6f2fa03096d1d1b579735b2f6f84019fe2f617aa65ff3d68705f2527"
    );
    let target = PairingTarget {
        channel: request.channel(),
        public: request.public(),
    };
    let eph = StaticSecret::from([0x56; 32]);
    let blob = pairing::seal_for_pairing_with(&target, b"the seed", &eph, &[0x78; 24]).unwrap();
    assert_eq!(
        hex(&blob),
        concat!(
            "01",                                                               // version
            "dccf9fc001b345c77474e76e1021bde04f7ea0ed8ee61f7f6f1a4e47a5af2f54", // ephemeral public key
            "787878787878787878787878787878787878787878787878",                 // nonce
            "6b091e26bbea14d69a0fab647db2575ba79f55785d0e87ed", // ciphertext and tag
        )
    );
    assert_eq!(&request.open(&blob).unwrap()[..], b"the seed");
}

fn kat_recovery_secret(first: u8) -> RecoverySecret {
    RecoverySecret::from_bytes(core::array::from_fn(|i| first + i as u8))
}

#[test]
fn kat_recovery_phrase() {
    // Also freezes the word list.
    let secret = kat_recovery_secret(0x80);
    let words = "letter army path animal flash duck captain course merit good glove busy animal sing exact naive notable rubber chapter cry right excite kidney tomato";
    assert_eq!(secret.phrase().join(" "), words);
    let seed = secret.identity_seed();
    assert_eq!(
        hex(seed.expose_bytes()),
        "ed7a6ca5c569e71561049f157a3e327df7bb39899798b4c3fbb5bf4883618bde"
    );
    assert_eq!(
        hex(Identity::from_seed(seed).user_id().as_bytes()),
        "5b5a72593d3dd6557b15120319a5caf8568dcea46ba15a326333656e707e4246"
    );
    let Recovered::Secret(back) = parse_recovery_phrase(words).unwrap() else {
        panic!("read as a seed phrase")
    };
    assert_eq!(back.expose_bytes(), secret.expose_bytes());
}

#[test]
fn kat_seed_phrase() {
    let seed = kat_identity().seed().clone();
    let words = seed_phrase(&seed).unwrap().join(" ");
    assert_eq!(
        words,
        "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch range attend journey yard"
    );
    let Recovered::Seed(back) = parse_recovery_phrase(&words).unwrap() else {
        panic!("read as a recovery phrase")
    };
    assert_eq!(back.expose_bytes(), seed.expose_bytes());
}

#[test]
fn kat_recovery_key_pin_and_move() {
    let (old_secret, new_secret) = (kat_recovery_secret(0x80), kat_recovery_secret(0xa0));
    let old = Identity::from_seed(old_secret.identity_seed());
    let new = Identity::from_seed(new_secret.identity_seed());
    let old_recovery = old_secret.recovery_key().public();
    assert_eq!(
        hex(&old_recovery),
        "8937968d03213653e9054ed29eb363b6c3740f85fb024396eec42b8525544ad8"
    );

    let pin = RecoveryPin::sign(&old, &old_secret);
    assert_eq!(
        hex(&pin.to_bytes()),
        concat!(
            "01",                                                               // version
            "a25e7233fe3cc41895ba7a1eb3bc3919b365f2b548698aaa0c6c2db5a775b4d7", // identity
            "7bbef01df8929f16b484b48f2a58d081f75af3c796e95da034ec1b621c0d600f",
            "8937968d03213653e9054ed29eb363b6c3740f85fb024396eec42b8525544ad8", // recovery key
            "bc65e967aaf3e23d61bcb42a0e7ff2588b7fcdbc4dff74cf58c6413cfeb560c3", // by the identity
            "765ea6ce1fdb31ae47a6bfb3c75ffe22266426420cd65569adbdd5aeb77f5d06",
            "b52f07e4258c1ce8e0bfae2bcea5ad01f5939d0f0119e9b9f406793a88a6c0fa", // by the recovery key
            "9ea85aa6ab161c833a561d627514679ff155b013d61e1e6ed735a34c188edb0e",
        )
    );
    pin.verify().unwrap();

    let moved = Moved::sign(old.public(), &old_secret, &new, &new_secret);
    assert_eq!(
        hex(&moved.to_bytes()),
        concat!(
            "01",                                                               // version
            "a25e7233fe3cc41895ba7a1eb3bc3919b365f2b548698aaa0c6c2db5a775b4d7", // old identity
            "7bbef01df8929f16b484b48f2a58d081f75af3c796e95da034ec1b621c0d600f",
            "2055685a1b9aa2a06c0047eff56178f918624b4cb5e1d4192f522c7c86fe2245", // new identity
            "16a7e1c1b04bdd6c1a39ab5e76b03f82cb78165878b09169ece853de35e85923",
            "9e185f31b772f9e81a06f9dbe3d8ad28add1cb99fddc2ac35cccc60f14dcc56a", // new recovery key
            "6bee544b0bd819e37c54ab71dae2556c9154e26baced2df203dde1e3e1fb9c16", // by the old recovery key
            "89a61482bca177a24378b3c03141e11d07f755959704a8102256f1b90b6ed50a",
            "f2a4d84d81e0bd2975141e2f1de6315d7eae0ee95455c17586f2a38403129818", // by the new identity
            "8137ce2747c5cdfb5d73ff82ce70930a228f2590566f5abd5c39048ab446450c",
        )
    );
    moved.verify(&old_recovery).unwrap();
}

#[test]
fn kat_snapshot_head() {
    // Ed25519 is deterministic: this freezes "todomu/v1/snapshot\0" and
    // the head's layout (docs/adr/0029).
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let head = crate::sign_snapshot(&kat_identity(), &kat_list(), 0x0102, [0xC0; 32], [0xB0; 32]);
    assert_eq!(
        hex(&head.to_bytes()),
        concat!(
            "01",
            "11111111111141119111111111111111",
            "0000000000000102",
            "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0",
            "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0",
            "9166a2dc6bfb589b6afd80bb128d0e8b1c7eb0878510efe138f8cd3b04f95958",
            "3f4490a2fa7b66e1ee4bc6b7c105bb1dd9b4be80909a3ae518536554a595f92a",
            "0f077d7d2a79ed9ed5666f9fe2879b6bd3f1984735f21a6c6c9a6d5deaa9ca0c",
            "014db3363fecfa15c86f4979ff7e739b41d2a634bdbe2e6e3c2d27ae84d39604",
        )
    );
}

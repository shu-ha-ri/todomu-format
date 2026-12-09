//! End-to-end encryption for todomu.
//!
//! The server is a relay that must never see content. This crate composes
//! audited primitives only — Ed25519 and X25519 (`ed25519-dalek`,
//! `x25519-dalek`), HKDF-SHA256 and HMAC-SHA256 (`hkdf`, `hmac`, `sha2`),
//! XChaCha20-Poly1305 (`chacha20poly1305`) — plus ML-KEM-768 from
//! `libcrux-ml-kem`'s formally verified portable code, which is not yet
//! independently audited (docs/adr/0030) — and implements none itself. All randomness comes
//! from the OS CSPRNG via `getrandom` (`crypto.getRandomValues` on wasm).
//! Secret types zeroize on drop and print as `<redacted>`.
//!
//! This documentation is the normative description of every format below.
//! Notation: `‖` is concatenation, `BE` big-endian, string labels are ASCII
//! without a terminator unless a `\0` is shown, `list_id` and `link_id` are
//! the 16 raw UUID bytes. Any change to a label, layout or version byte is a
//! breaking wire change (the known-answer tests will fail).
//!
//! # 1. Identity ("your key is your account")
//!
//! A user is a 32-byte random [`IdentitySeed`]; it is the only thing to back
//! up. Two key pairs are derived from it with HKDF-SHA256 (RFC 5869, no salt):
//!
//! | key | derivation |
//! |---|---|
//! | Ed25519 signing key seed | `HKDF(ikm = seed, salt = ∅, info = "todomu/v1/identity/sign")[0..32]` |
//! | X25519 static secret     | `HKDF(ikm = seed, salt = ∅, info = "todomu/v1/identity/agree")[0..32]` (clamped by X25519) |
//!
//! [`PublicIdentity`] is `{ sign: [u8; 32], agree: [u8; 32] }` (Ed25519
//! verifying key, X25519 public key). The `UserId` binds both:
//!
//! ```text
//! UserId = SHA-256("todomu/v1/user-id" ‖ sign(32) ‖ agree(32))
//! ```
//!
//! **ML-KEM-768 key** (docs/adr/0030). The seed also gives an ML-KEM-768
//! key pair for hybrid wraps (§4), so the recovery phrase restores it:
//!
//! ```text
//! kem_seed = HKDF-SHA256(ikm = seed, salt = ∅, info = "todomu/v1/identity/kem")[0..64]
//! (ek, dk) = ML-KEM-768.KeyGen_internal(d = kem_seed[0..32], z = kem_seed[32..64])   (FIPS 203)
//! ```
//!
//! It is not part of the `UserId` (which stays as it was). A member
//! publishes it in each list as a [`SignedKemKey`]:
//!
//! ```text
//! body      = 0x01 ‖ sign(32) ‖ agree(32) ‖ ek(1184)
//! signature = Ed25519(sign, "todomu/v1/kem-key\0" ‖ body)
//! wire      = body ‖ signature(64)                          (1313 bytes)
//! ```
//!
//! A statement is accepted only if the signature verifies and `ek` passes
//! FIPS 203's encapsulation-key check.
//!
//! **Server auth** ([`AuthChallenge`]). There are no passwords. The server
//! issues a challenge naming its origin, a purpose, a 32-byte nonce and a
//! timestamp; the client signs
//!
//! ```text
//! "todomu/v1/auth\0" ‖ 0x01 ‖ purpose(1) ‖ issued_at_ms(8, BE) ‖ nonce(32)
//!   ‖ origin_len(2, BE) ‖ origin(UTF-8)
//! ```
//!
//! Purposes: `1` register identity, `2` login, `3` link access. The server
//! must check its origin, freshness and single use of the nonce.
//!
//! **Signature domains.** Every signed message starts with its own prefix:
//! `todomu/v1/auth\0`, `todomu/v1/key-announcement\0`,
//! `todomu/v1/key-grant\0`, `todomu/v1/op\0`, `todomu/v1/guest-cert\0`,
//! `todomu/v1/owners\0`, `todomu/v1/invite\0`, `todomu/v1/recovery-pin\0`,
//! `todomu/v1/moved\0`, `todomu/v1/kem-key\0`, `todomu/v1/snapshot\0`. No
//! prefix is a prefix of another, so no signature can be replayed for
//! another purpose.
//!
//! # 2. List keys and epochs
//!
//! Each list has a 32-byte random [`ListKey`] per *epoch* (`u32`, starting at
//! 0). A member keeps a [`ListKeyring`] of every epoch they can read. New
//! content is always sealed under the newest epoch. Removing a member or
//! revoking a link rotates to `epoch + 1` ([`rotate_list_key`]).
//!
//! # 3. Sealed blob (items and ops) — version `0x01`
//!
//! XChaCha20-Poly1305 with a fresh random 24-byte nonce per blob.
//!
//! | offset | length | field |
//! |---|---|---|
//! | 0  | 1      | version = `0x01` |
//! | 1  | 4      | key epoch, u32 BE |
//! | 5  | 24     | nonce |
//! | 29 | p + 16 | ciphertext ‖ Poly1305 tag (p = padded length) |
//!
//! **Padding.** Before encryption the plaintext becomes
//! `plaintext ‖ 0x80 ‖ 0x00…`, padded to [`padded_len`]`(n + 1)`: at least
//! [`MIN_PADDED_LEN`] (256) bytes, above that the Padmé length (leaks
//! O(log log n) bits, ≤ ~12% overhead). Most ops are therefore exactly
//! 301 bytes on the wire. Header and tag add 45 bytes ([`SEALED_OVERHEAD`]).
//! Associated data (not stored):
//!
//! ```text
//! AAD = "todomu/v1/item" ‖ 0x01 ‖ list_id(16) ‖ epoch(4, BE) ‖ context
//! ```
//!
//! `context` is caller-supplied (e.g. the op's entity id). Every field
//! before it is fixed-length, so the AAD is unambiguous. A blob therefore
//! cannot be replayed into another list, another epoch or another context.
//! The opener selects the key by the stored epoch; an epoch it does not hold
//! is [`CryptoError::UnknownEpoch`].
//!
//! # 4. List key wrapped to a member — version `0x01` (105 bytes)
//!
//! ECIES-style: a fresh ephemeral X25519 key per wrap.
//!
//! ```text
//! shared = X25519(eph_secret, recipient.agree)      (rejected if all-zero / non-contributory)
//! kek    = HKDF-SHA256(ikm  = shared,
//!                      salt = eph_pk(32) ‖ recipient.agree(32),
//!                      info = "todomu/v1/member-wrap" ‖ list_id(16) ‖ epoch(4, BE))
//! ct     = XChaCha20-Poly1305(kek, nonce, aad = 0x01, plaintext = list_key(32))
//! ```
//!
//! | offset | length | field |
//! |---|---|---|
//! | 0  | 1  | version = `0x01` |
//! | 1  | 32 | ephemeral X25519 public key |
//! | 33 | 24 | nonce |
//! | 57 | 48 | ciphertext(32) ‖ tag(16) |
//!
//! The epoch is *not* in the wrap; it travels beside it as server-visible
//! metadata and is bound through the KDF, so a wrong epoch fails to unwrap.
//!
//! **Version `0x02`: hybrid X25519 + ML-KEM-768 (1193 bytes,
//! docs/adr/0030).** For a member whose [`SignedKemKey`] (§1) is in the
//! list's log. The list key stays safe as long as *either* X25519 or
//! ML-KEM-768 does, so a recording of the relay can't be opened later by a
//! quantum computer alone:
//!
//! ```text
//! ss_x         = X25519(eph_secret, recipient.agree)      (rejected if non-contributory)
//! (ct_m, ss_m) = ML-KEM-768.Encaps(recipient.ek, m)       (m: 32 random bytes)
//! kek    = HKDF-SHA256(ikm  = ss_m(32) ‖ ss_x(32),
//!                      salt = eph_pk(32) ‖ recipient.agree(32) ‖ ct_m(1088) ‖ recipient.ek(1184),
//!                      info = "todomu/v1/member-wrap-hybrid" ‖ list_id(16) ‖ epoch(4, BE))
//! ct     = XChaCha20-Poly1305(kek, nonce, aad = 0x02, plaintext = list_key(32))
//! ```
//!
//! | offset | length | field |
//! |---|---|---|
//! | 0    | 1    | version = `0x02` |
//! | 1    | 32   | ephemeral X25519 public key |
//! | 33   | 1088 | ML-KEM-768 ciphertext |
//! | 1121 | 24   | nonce |
//! | 1145 | 48   | ciphertext(32) ‖ tag(16) |
//!
//! Both secrets, both ciphertexts and both public keys go into the KDF, so
//! the combiner needs no binding property from either KEM. Decapsulating a
//! tampered ML-KEM ciphertext gives a pseudorandom secret (implicit
//! rejection), which fails the AEAD like any other tampering.
//! [`unwrap_list_key_as_member`] reads both versions; every other version
//! byte is [`CryptoError::UnsupportedVersion`]. Which version an owner
//! sends to whom is the sync layer's rule (docs/adr/0030): `0x02` only to a
//! member who published a [`SignedKemKey`] in that list, which their
//! devices do only once every device of theirs reads `0x02`.
//!
//! # 5. Share links (browser guests)
//!
//! A [`ShareLinkSecret`] is 32 random bytes. It appears only in the URL
//! fragment, which browsers never send to servers:
//!
//! ```text
//! <base>/l/<link_id as 32 lowercase hex>#<fragment>
//! fragment = base64url(secret(32) ‖ list_id(16) ‖ creator(32)), no padding,
//!            107 chars ([`SHARE_FRAGMENT_LEN`])
//! ```
//!
//! The `link_id` (path) is visible to the server for routing, revocation and
//! rate limiting; the secret is not. Parsing requires the fragment.
//!
//! **Link keys.** Anyone holding the secret derives two key pairs; the
//! list stores only their public halves, so guests (who can read the list)
//! never learn other links' secrets:
//!
//! ```text
//! auth  = Ed25519 seed  HKDF-SHA256(ikm = secret, salt = link_id(16), info = "todomu/v1/link-auth")
//! agree = X25519 secret HKDF-SHA256(ikm = secret, salt = link_id(16), info = "todomu/v1/link-agree")
//! ```
//!
//! **Link wrap — version `0x01` (105 bytes).** Same construction and layout
//! as a member wrap (§4), to the link's `agree` key, with
//! `info = "todomu/v1/link-wrap" ‖ link_id(16) ‖ list_id(16) ‖ epoch(4, BE)`.
//! Members can wrap to a link knowing only its public keys.
//!
//! **Link wrap — version `0x02` (1193 bytes).** The hybrid construction
//! and layout of §4 to the link's `agree` key and its ML-KEM-768 key
//! ([`link_kem_public`]), with
//! `info = "todomu/v1/link-wrap-hybrid" ‖ link_id(16) ‖ list_id(16) ‖ epoch(4, BE)`:
//!
//! ```text
//! kem_seed = HKDF-SHA256(ikm = secret, salt = link_id(16), info = "todomu/v1/link-kem")[0..64]
//! (ek, dk) = ML-KEM-768.KeyGen_internal(kem_seed[0..32], kem_seed[32..64])
//! ```
//!
//! Guests read both versions. Members don't send `0x02` to links yet
//! (docs/adr/0030): a link has no way to say its guests' app reads it.
//!
//! # 6. Key announcements — version `0x01`
//!
//! A member wrap is anonymous, so it proves nothing about who chose the key.
//! Every list key is therefore introduced by a [`SignedKeyAnnouncement`]
//! signed by an authorised member, which commits to the key:
//!
//! ```text
//! commitment = HKDF-SHA256(ikm = key, salt = list_id(16),
//!                          info = "todomu/v1/key-commitment" ‖ epoch(4, BE))
//! body       = 0x01 ‖ list_id(16) ‖ epoch(4) ‖ commitment(32) ‖ reason(1)
//!              ‖ signer.sign(32) ‖ signer.agree(32)
//!              ‖ n(4) ‖ recipient UserIds(32·n, sorted)
//!              ‖ m(4) ‖ link ids(16·m, sorted)
//! signature  = Ed25519(signer, "todomu/v1/key-announcement\0" ‖ body)
//! wire       = body ‖ signature(64)
//! ```
//!
//! Reasons: `1` list created, `2` member removed, `3` link revoked,
//! `4` scheduled. A key is accepted only if it matches the commitment of a
//! validly signed announcement from an authorised signer
//! ([`verify_member_wrap`] does all of this in one call; the sync layer
//! does the same checks while processing a list's log in order). A relay
//! can neither swap a key under a genuine announcement nor sign its own.
//!
//! **Key grants** (history for someone added later) are signed by the
//! issuing owner over
//! `"todomu/v1/key-grant\0" ‖ 0x01 ‖ list_id(16) ‖ target ‖ n(4) ‖
//! n × (epoch(4) ‖ wrap_len(4) ‖ wrap)`, target `0x01 ‖ user_id(32)` or
//! `0x02 ‖ link_id(16)`.
//!
//! # 7. Revocation and history
//!
//! [`rotate_list_key`] generates the next epoch's key, announces it and wraps
//! it only for the remaining members and links. A removed member or revoked
//! link keeps whatever epochs it already had (that cannot be undone) but
//! receives nothing for the new epoch and cannot read anything sealed after
//! it. Links are wrapped by their public keys; no list holds a link secret.
//!
//! New members and links get every past epoch through
//! [`wrap_history_for_member`] / [`wrap_history_for_link`], each checked
//! against that epoch's announcement.
//!
//! # 8. Signed op envelopes — version `0x01`
//!
//! Ops are signed *inside* the encryption, so members can attribute them but
//! the server can't. The sealed plaintext (§3) is:
//!
//! ```text
//! 0x01 ‖ author ‖ signature(64) ‖ payload
//! author (member) = 0x01 ‖ user_id(32)
//! author (guest)  = 0x02 ‖ link_id(16) ‖ guest_key(32) ‖ guest_cert_sig(64)
//! signature       = Ed25519(author key, "todomu/v1/op\0" ‖ list_id(16)
//!                   ‖ epoch(4, BE) ‖ context_len(4, BE) ‖ context ‖ author ‖ payload)
//! ```
//!
//! [`open_op`] checks the author against a [`SignerDirectory`] built from the
//! list's current membership: an op from a non-member or a revoked link
//! fails with [`CryptoError::UnknownSigner`].
//!
//! # 9. Browser guests
//!
//! ```text
//! guest_cert_sig = Ed25519(link_auth_key, "todomu/v1/guest-cert\0"
//!                          ‖ list_id(16) ‖ link_id(16) ‖ guest_key(32))
//! ```
//!
//! The server stores only the link's auth *public* key (§5), so a guest proves it
//! holds the link (an [`AuthPurpose::LinkAccess`] challenge) without the
//! server learning the secret. Each browser makes its own [`GuestKey`],
//! certified by the link-auth key, so guest edits are attributable to "this
//! browser via link X" and stop verifying once the link is revoked.
//!
//! # 10. Local records — version `0x01`
//!
//! What a device stores is sealed with [`LocalStoreKey`], derived from the
//! identity seed (which stays in the platform keychain):
//!
//! ```text
//! local_key = HKDF(ikm = seed, salt = ∅, info = "todomu/v1/local-store")
//! record    = 0x01 ‖ nonce(24) ‖ XChaCha20-Poly1305(local_key, nonce,
//!               aad = "todomu/v1/local-record\0" ‖ record_name, value)
//! ```
//!
//! # 11. Owner statements — version `0x01`
//!
//! Who may manage a list's keys, readable by the relay
//! ([`SignedOwners`]; docs/adr/0012):
//!
//! ```text
//! statement = 0x01 ‖ list_id(16) ‖ version(4) ‖ signer.sign(32) ‖
//!             signer.agree(32) ‖ n(4) ‖ owners(32·n) ‖ sig(64)
//! sig       = Ed25519(signer, "todomu/v1/owners\0" ‖ statement without sig)
//! ```
//!
//! # 12. Contact links and invitations — version `0x01`
//!
//! A contact link is made for one person and carries its own 16-byte
//! [`ContactSecret`] (docs/adr/0022):
//!
//! ```text
//! <base>/contact#base64url(sign(32) ‖ agree(32) ‖ secret(16))
//! ```
//!
//! Whoever adds me through such a link writes an invite into the list's
//! log, sealed to my X25519 key the way a pairing blob is and signed inside
//! ([`seal_invite`], [`open_invite`]):
//!
//! ```text
//! tag     = HMAC-SHA256(secret, "todomu/v1/invite" ‖ list_id(16) ‖ creator(32)
//!                       ‖ inviter(32) ‖ invitee(32))
//! payload = list_id(16) ‖ creator(32) ‖ inviter.sign(32) ‖ inviter.agree(32)
//!           ‖ invitee(32) ‖ role(1) ‖ tag(32) ‖ len(2, BE) ‖ list_name ‖ profile
//!           [‖ kind(1), only for a list that isn't a list of tasks]
//! profile = 0x00
//!         | 0x01 ‖ len(1) ‖ name ‖ len(1) ‖ avatar ‖ len(1) ‖ color
//! signed  = payload ‖ Ed25519(inviter, "todomu/v1/invite\0" ‖ payload)
//! key     = HKDF-SHA256(ikm  = X25519(eph, invitee.agree),
//!                       salt = eph_pk ‖ invitee.agree,
//!                       info = "todomu/v1/invite" ‖ list_id)
//! sealed  = 0x01 ‖ eph_pk(32) ‖ nonce(24)
//!           ‖ XChaCha20-Poly1305(key, nonce, aad = 0x01 ‖ list_id, pad(signed))
//! ```
//!
//! `creator`, `inviter` and `invitee` are user ids; roles are `1` owner,
//! `2` editor, `3` viewer (docs/adr/0053); `kind` is the list's
//! `ListKind` number (docs/adr/0047); an avatar of length 0 means none; `pad` is §3's padding. A
//! sealed invite is at most [`MAX_SEALED_INVITE`] bytes: sealing leaves out
//! an avatar that isn't a short id and cuts a list name over
//! [`MAX_INVITE_LIST_NAME`] bytes rather than fail. The tag proves the
//! inviter holds one of my contact links, and which
//! ([`Invitation::through`]); the relay and my fellow members know my keys
//! but can't make one.
//!
//! The apps point at one of my links by its id, not its secret
//! ([`ContactSecret::link_id`]):
//!
//! ```text
//! link_id = HMAC-SHA256(secret, "todomu/v1/contact-link-id")[..16]
//! ```
//!
//! # 13. Encrypted file chunks (attachments) — version `0x01`
//!
//! Every attached file gets its own random 32-byte [`FileKey`] and a public
//! 16-byte [`FileId`], both carried in the task's attachment op, which is
//! sealed under the list key (§3), so whoever can read the list can open
//! the file. The plaintext is cut into chunks of exactly [`FILE_CHUNK`]
//! (1 MiB) bytes; the last may be shorter, and is empty only when the whole
//! file is (a file is at least one chunk: `count = max(1, ⌈size / 1 MiB⌉)`).
//! Chunk `i` (u32) is sealed on its own ([`FileSealer`], [`FileOpener`]):
//!
//! ```text
//! chunk_key = HKDF-SHA256(ikm = file_key, salt = ∅, info = "todomu/v1/file-chunk")
//! last      = 0x01 for the file's last chunk, else 0x00
//! nonce(24) = file_id(16) ‖ i(4, BE) ‖ last(1) ‖ 0x00 0x00 0x00
//! aad       = "todomu/v1/file-chunk\0" ‖ 0x01 ‖ file_id(16) ‖ i(4, BE) ‖ last(1)
//! chunk     = 0x01 ‖ XChaCha20-Poly1305(chunk_key, nonce, aad, plaintext_i)
//! hash      = SHA-256(chunk)            (version byte included)
//! ```
//!
//! A chunk is named by its [`chunk_hash`] wherever it is stored; the
//! attachment op lists the hashes in order and the plaintext size. The
//! opener checks a chunk's hash before decrypting it, takes `last` from the
//! position in that list and the expected length from the size, so chunks
//! can be fetched and opened in any order. The nonce is deterministic on
//! purpose: the same file sealed again under the same key and id gives the
//! same chunks, so the hashes in the task stay valid when it is re-sent.
//! The key is unique per file, so a nonce never repeats under one key. The
//! index and `last` flag stop reordering, truncation and extension.
//!
//! Chunks are **not padded**: whoever stores them learns the file's size to
//! the byte (16 + 1 bytes of overhead per chunk, [`FILE_CHUNK_OVERHEAD`]).
//! This is a known leak, accepted for now.
//!
//! # 14. My Inbox (docs/adr/0027)
//!
//! Every identity has one private Inbox list. Its id and its epoch-0 key
//! are derived from the identity seed ([`derive_inbox`]), so two devices
//! of mine that make it before they sync, or a device restored from the
//! recovery phrase, make the same list with the same key:
//!
//! ```text
//! inbox_id  = UUIDv4(HKDF-SHA256(ikm = seed, salt = ∅, info = "todomu/v1/inbox/id")[..16])
//! inbox_key = HKDF-SHA256(ikm = seed, salt = ∅, info = "todomu/v1/inbox/key")   (epoch 0)
//! ```
//!
//! `UUIDv4(b)` sets the version and variant bits of `b` as for every
//! random id. Later epochs (after a move, ADR 0025) are random as usual.
//!
//! # 15. Snapshot heads (docs/adr/0029) — version `0x01`
//!
//! A key owner's device vouches for a list's state at a log position, so
//! devices can start there and the relay can drop what came before
//! ([`SignedSnapshotHead`]). The relay reads the head; the body (key
//! history, wrapped keys, the state sealed under the current list key as
//! in §3) is the sync layer's, and the head signs its hash:
//!
//! ```text
//! head = 0x01 ‖ list_id(16) ‖ position(8, BE) ‖ chain(32) ‖ body_hash(32) ‖
//!        signer.sign(32) ‖ signer.agree(32) ‖ sig(64)
//! sig  = Ed25519(signer, "todomu/v1/snapshot\0" ‖ head without sig)
//! ```
//!
//! `position` is the snapshot's own place in the log (it covers every
//! entry before it), `chain` the log's chain hash after entry
//! `position - 1`, `body_hash` the SHA-256 of the body that follows the
//! head.
//!
//! # 16. Recovery helpers (docs/adr/0053) — version `0x01`
//!
//! The recovery secret (ADR 0018) split among 2 to 5 helpers with
//! Shamir's scheme over GF(2⁸) (the AES field, `x⁸ + x⁴ + x³ + x + 1`),
//! byte by byte, `k = 2` of 2 or 3 and `k = 3` of 4 or 5
//! ([`split_secret`], [`combine_parts`]):
//!
//! ```text
//! y_i(x) = secret_i ⊕ c_1,i·x ⊕ … ⊕ c_(k-1),i·x^(k-1)      (c random, x = 1..=n)
//! part   = 0x01 ‖ split_id(16) ‖ owner(32) ‖ k(1) ‖ n(1) ‖ x(1) ‖ y(32)      (84 bytes)
//! ```
//!
//! `owner` is the user id the secret makes; combining checks it. A new
//! device asks with a [`HelpRequest`], shown as
//! `<base>/help#base64url(request_id(16) ‖ X25519 public key(32))`; a
//! helper seals their part to it ([`seal_part`]) as pairing does:
//!
//! ```text
//! key  = HKDF-SHA256(ikm = X25519(eph, request_pk), salt = eph_pk ‖ request_pk,
//!                    info = "todomu/v1/help" ‖ request_id)
//! blob = 0x01 ‖ eph_pk(32) ‖ nonce(24)
//!        ‖ XChaCha20-Poly1305(key, nonce, aad = "todomu/v1/help\0" ‖ 0x01 ‖ request_id, part)
//! ```
//!
//! Both devices show five words, the first 55 bits of
//! `SHA-256("todomu/v1/help-words" ‖ request_id ‖ public key)` as 11-bit
//! indexes into the BIP39 English list.
//!
//! # Errors
//!
//! Everything returns [`CryptoError`]. Authentication failures are a single
//! uninformative [`CryptoError::DecryptionFailed`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod aead;
mod announce;
mod challenge;
mod contact;
mod envelope;
mod error;
mod file;
mod grant;
mod guest;
mod helpers;
mod identity;
mod inbox;
mod invite;
mod kem;
mod keys;
mod link;
mod local;
mod member_wrap;
mod moved;
mod owners;
mod padding;
mod pairing;
mod recovery;
mod rotation;
mod sign;
mod snapshot;
mod util;

#[cfg(test)]
mod tests;

pub use aead::{SEALED_OVERHEAD, SEALED_V1, open, seal, sealed_epoch};
pub use announce::{
    ANNOUNCEMENT_V1, KeyAnnouncement, KeyChangeReason, SignedKeyAnnouncement, announce_key,
    key_commitment, verify_member_wrap,
};
pub use challenge::{AuthChallenge, AuthPurpose};
pub use contact::{
    CONTACT_FRAGMENT_LEN, CONTACT_SECRET_LEN, ContactLink, ContactSecret, contact_url, invite_tag,
    invite_tag_matches, parse_contact_url,
};
pub use envelope::{
    Author, ENVELOPE_V1, OpenedOp, SignerDirectory, open_op, open_op_verified_before,
    seal_guest_op, seal_member_op,
};
pub use error::CryptoError;
pub use file::{
    FILE_CHUNK, FILE_CHUNK_OVERHEAD, FILE_CHUNK_V1, FileId, FileKey, FileManifest, FileOpener,
    FileSealer, SealedFile, chunk_hash, file_chunk_count, seal_file,
};
pub use grant::{DOMAIN_KEY_GRANT, GrantTarget, sign_key_grant, verify_key_grant};
pub use guest::{
    GuestCertificate, GuestKey, LinkAuthPublic, LinkKeys, LinkPublic, link_kem_public,
};
pub use helpers::{
    HELP_FRAGMENT_LEN, HELP_REQUEST_ID_LEN, HELP_V1, HELP_WORDS, HELPER_PART_LEN, HELPER_PART_V1,
    HelpRequest, HelpTarget, HelperPart, MAX_HELPERS, MIN_HELPERS, SEALED_HELPER_PART_LEN,
    SPLIT_ID_LEN, combine_parts, helper_threshold, parse_help_link, recover_from_parts, seal_part,
    split_secret,
};
pub use identity::{Identity, IdentitySeed, PublicIdentity};
pub use inbox::{InboxKeys, derive_inbox};
pub use invite::{
    DOMAIN_INVITE, INVITE_V1, Invitation, InviteDetails, MAX_INVITE_LIST_NAME, MAX_SEALED_INVITE,
    invite_id, open_invite, seal_invite,
};
pub use kem::{
    DOMAIN_KEM_KEY, KEM_KEY_V1, KemPublicKey, ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_PUBLIC_LEN,
    SIGNED_KEM_KEY_LEN, SignedKemKey,
};
pub use keys::{ListKey, ListKeyring};
pub use link::{
    FRAGMENT_LEN, LINK_WRAP_V1, LINK_WRAP_V1_LEN, LINK_WRAP_V2, LINK_WRAP_V2_LEN,
    SHARE_FRAGMENT_LEN, ShareLinkSecret, SharedLink, parse_share_url, share_url,
    unwrap_list_key_from_link, wrap_list_key_for_link, wrap_list_key_for_link_hybrid,
    wrap_list_key_for_link_public,
};
pub use local::{LOCAL_SEALED_OVERHEAD, LOCAL_SEALED_V1, LocalStoreKey};
pub use member_wrap::{
    MEMBER_WRAP_V1, MEMBER_WRAP_V1_LEN, MEMBER_WRAP_V2, MEMBER_WRAP_V2_LEN,
    unwrap_list_key_as_member, wrap_list_key_for_member, wrap_list_key_for_member_hybrid,
};
pub use moved::{
    DOMAIN_MOVED, DOMAIN_RECOVERY_PIN, MOVED_V1, Moved, RECOVERY_PIN_V1, RecoveryKey, RecoveryPin,
};
pub use owners::{OWNERS_V1, OwnersStatement, SignedOwners, sign_owners};
pub use padding::{MIN_PADDED_LEN, padded_len};
pub use pairing::{
    MAX_PAIRING_PAYLOAD, PAIRING_CHANNEL_LEN, PairingRequest, PairingTarget, parse_pairing_link,
    seal_for_pairing,
};
pub use recovery::{
    RECOVERY_WORDS, Recovered, RecoverySecret, first_unknown_word, parse_recovery_phrase,
    phrase_words, seed_phrase,
};
pub use rotation::{
    LinkWrap, MemberWrap, Recipient, Rotation, rotate_list_key, rotate_list_key_for,
    wrap_history_for, wrap_history_for_link, wrap_history_for_member,
};
pub use sign::{
    DOMAIN_AUTH, DOMAIN_GUEST_CERT, DOMAIN_KEY_ANNOUNCEMENT, DOMAIN_OP, DOMAIN_OWNERS,
    DOMAIN_SNAPSHOT,
};
pub use snapshot::{
    SIGNED_SNAPSHOT_HEAD_LEN, SNAPSHOT_V1, SignedSnapshotHead, SnapshotHead, sign_snapshot,
};

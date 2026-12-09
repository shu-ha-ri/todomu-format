# 5. Keys and people

This section says where every key comes from, how keys reach the people
and links that may read a list, who may write what, and how people join,
leave and come back. It is byte-exact wherever there is cryptography: an
implementation that follows it derives the same keys from the same
recovery phrase and opens the same wraps.

The entries these keys travel in (key epochs, grants, owner statements,
invites, moves) are framed and ordered as [4. The log](4-log.md) says.
The ops that name members, links and keys are encoded as
[3. Ops](3-ops.md) says. The relay's side of signing in, pairing, help
requests and invites is in [6. The relay](6-relay.md).

## 5.1 Primitives

| Purpose | Primitive |
|---|---|
| Signatures | Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) |
| Key agreement | X25519 ([RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)) |
| Post-quantum key encapsulation | ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) |
| Key derivation | HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) |
| Tags | HMAC-SHA256 ([RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)) |
| Hashes | SHA-256 |
| Encryption | XChaCha20-Poly1305 ([draft-irtf-cfrg-xchacha](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/)): 32-byte key, 24-byte nonce, 16-byte tag appended to the ciphertext |
| Text encoding of links | base64url without padding ([RFC 4648 §5](https://www.rfc-editor.org/rfc/rfc4648#section-5)), canonical: a decoder MUST refuse non-zero trailing bits |

Notation used below:

- `HKDF(ikm, salt, info)` is HKDF-SHA256, extract then expand, with an
  output of 32 bytes unless a length is given, as in `HKDF(…)[0..64]`.
  `salt = ∅` means no salt, which RFC 5869 defines as 32 zero bytes.
  Where `info` is written `a ‖ b`, the parts are concatenated.
- Labels are ASCII, written in quotes, with no terminator unless `\0` is
  shown.
- `list_id`, `link_id` and other UUIDs are their 16 raw bytes. A
  `user_id` is 32 bytes. `epoch` is a `u32`, big-endian.
- `random(n)` is `n` bytes from the operating system's CSPRNG. Every
  nonce and ephemeral key in this section is fresh random bytes.

**Keys from bytes.** An Ed25519 signing key is made from a 32-byte seed
as in RFC 8032 §5.1.5. An X25519 secret is 32 bytes, clamped as RFC 7748
says when used; its public key is `X25519(secret, 9)`. An ML-KEM-768 key
pair is made from 64 bytes `d ‖ z` with `ML-KEM.KeyGen_internal(d, z)`
(FIPS 203, Algorithm 16): the encapsulation key `ek` is 1184 bytes, a
ciphertext 1088 bytes, a shared secret 32 bytes.

**Checking keys and signatures.** These rules hold everywhere below.

- **Decoding an Ed25519 point** (a public key, or a signature's `R`) is
  done as ed25519-dalek's `decompress` does it, which is laxer than
  RFC 8032 §5.1.3. The low 255 bits, little-endian, are `y`, taken
  modulo `p = 2²⁵⁵ − 19`: a `y` of `p` or more is accepted. The top bit
  picks the sign of `x`; `x = 0` with that bit set decodes as `x = 0`.
  Bytes whose `y` gives no point are refused. A reader MUST decode this
  way: an RFC 8032 decoder refuses keys Todomu accepts.
- A signature MUST be verified strictly, as ed25519-dalek's
  `verify_strict` does:
  1. `S` (the last 32 bytes, little-endian) MUST be less than the group
     order `ℓ`.
  2. `R` (the first 32 bytes) and the public key `A` MUST decode as
     points, and neither may be of small order.
  3. `k = SHA-512(R ‖ A ‖ message)` mod `ℓ`, hashed over the 32 bytes of
     `R` and `A` as given.
  4. The signature verifies only if the canonical encoding of
     `[S]B − [k]A` equals the 32 bytes of `R` as given. The check is
     cofactorless.

  So a signature whose `R` isn't canonically encoded never verifies,
  while a key that isn't canonically encoded may. A lax verifier would
  accept signatures Todomu refuses, and the two would judge the same
  log differently.
- An Ed25519 public key in a member record, link record, contact link or
  statement MUST decode as a point (as above) and MUST NOT be of small
  order. Both points with `x = 0` are of small order, so a "negative
  zero" never passes; a `y` of `p` or more may.
- An X25519 public key there MUST give a contributory shared secret:
  `X25519(s, pk)` for a fixed scalar is not all zeros. "Statement"
  here is a move (§5.12), whose two identities are checked whole. The
  signer's keys in a key epoch, a grant or an owner statement are not
  checked this way: only their Ed25519 key is, by the signature, and
  the pair must give the signer's user id ([4.4.3](4-log.md)). Every X25519
  agreement below refuses an all-zero shared secret: sealing fails, and
  opening fails as if the AEAD had.
- An ML-KEM-768 encapsulation key MUST pass FIPS 203's input check
  (every coefficient reduced modulo `q`).
- A version byte that a reader doesn't know is refused, with the whole
  thing it starts. Nothing in this section has an extension point
  inside it.

**Signature domains.** Every signed message starts with its own prefix,
and none is a prefix of another, so no signature can be replayed for
another purpose:

| Prefix | Signs | Where |
|---|---|---|
| `"todomu/v1/auth\0"` | a sign-in challenge | §5.2 |
| `"todomu/v1/kem-key\0"` | a member's ML-KEM key | §5.2 |
| `"todomu/v1/key-announcement\0"` | a key announcement | §5.4 |
| `"todomu/v1/key-grant\0"` | a key grant | §5.4 |
| `"todomu/v1/owners\0"` | an owner statement | §5.4 |
| `"todomu/v1/guest-cert\0"` | a guest's key, by a link | §5.6 |
| `"todomu/v1/invite\0"` | a sealed invite's contents | §5.8 |
| `"todomu/v1/recovery-pin\0"` | a recovery pin | §5.12 |
| `"todomu/v1/moved\0"` | a move to a new identity | §5.12 |
| `"todomu/v1/op\0"` | an op | [4. The log](4-log.md) |
| `"todomu/v1/snapshot\0"` | a snapshot head | [4. The log](4-log.md) |

## 5.2 The identity

A person is one **identity**: a 32-byte random **seed** from which every
key is derived. There are no accounts and no passwords. All of a
person's devices hold the same seed (§5.3).

### The recovery phrase

The phrase is 24 words from the
[BIP39 English word list](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt)
(2048 words; a word's index is its line number, from 0). It spells 33
bytes: 32 bytes of data and one checksum byte.

```text
checksum = SHA-256(domain ‖ data)[0]
bits     = data(32) ‖ checksum(1)                  (264 bits)
word i   = list[bits[11·i .. 11·i + 11]]            (i = 0..23, most significant bit first)
```

There are two kinds of phrase, told apart by the checksum's domain:

| Kind | `domain` | `data` |
|---|---|---|
| Recovery phrase | `"todomu/v1/recovery-phrase\0"` | the **recovery secret** |
| Seed phrase (identities made before recovery phrases) | `"todomu/v1/seed-phrase\0"` | the seed itself |

A new identity starts from a recovery secret, and the seed is derived
from it one way:

```text
recovery secret = random(32), drawn again while
                  SHA-256("todomu/v1/recovery-phrase\0" ‖ s)[0] = SHA-256("todomu/v1/seed-phrase\0" ‖ s)[0]
seed            = HKDF(ikm = recovery secret, salt = ∅, info = "todomu/v1/identity-from-recovery")
```

- A new recovery secret MUST be drawn so that its phrase fails the seed
  phrase's checksum. A phrase then never reads as both kinds.
- An identity without a recovery secret shows its seed phrase, unless the
  seed's two checksums are equal (1 in 256): such a seed has no phrase.
- Without the recovery secret, the seed can't make a recovery key
  (§5.12) or helpers (§5.13).

**Reading a phrase as typed.** A reader MUST accept what Todomu accepts:

1. Split the text at every character that isn't an ASCII letter, drop
   empty pieces, and lowercase each piece. There MUST be 24.
2. Each piece is a word of the list, or, if it has 4 or more letters, the
   start of exactly one word of the list. Anything else refuses the
   phrase; an implementation SHOULD tell the user the position of the
   first unknown word.
3. Spell the 33 bytes back. If the last byte is the seed phrase's
   checksum, the data is a seed. Else if it is the recovery phrase's, the
   data is a recovery secret. Else the phrase is refused.

The fixtures in `crypto/src/tests.rs` (`kat_recovery_phrase`,
`kat_seed_phrase`) give one phrase of each kind with the bytes it spells.

### Keys from the seed

| Key | Derivation |
|---|---|
| Ed25519 signing key (`sign`) | seed `HKDF(ikm = seed, salt = ∅, info = "todomu/v1/identity/sign")` |
| X25519 secret (`agree`) | `HKDF(ikm = seed, salt = ∅, info = "todomu/v1/identity/agree")` |
| ML-KEM-768 key pair (`kem`) | `KeyGen_internal(d = k[0..32], z = k[32..64])`, `k = HKDF(ikm = seed, salt = ∅, info = "todomu/v1/identity/kem")[0..64]` |
| My Inbox | below |

The **public identity** (`PublicIdentity`) is the two 32-byte public keys
`sign ‖ agree`. The **user id** binds both:

```text
user_id = SHA-256("todomu/v1/user-id" ‖ sign(32) ‖ agree(32))
```

The ML-KEM key is not part of the user id, so it could be added to
identities that existed before it. It is published in each list a member
is in (§5.5) as a **signed ML-KEM key** (`SignedKemKey`):

```text
body      = 0x01 ‖ sign(32) ‖ agree(32) ‖ ek(1184)
signature = Ed25519(sign, "todomu/v1/kem-key\0" ‖ body)
wire      = body ‖ signature(64)                               (1313 bytes)
```

A reader accepts one only if it is exactly 1313 bytes, the version is
`0x01`, `ek` passes the FIPS 203 check and the signature verifies by
`sign`. Its user id is the one `sign ‖ agree` gives. Ed25519 signatures
are deterministic, so an identity's statement is always the same bytes.

### Signing in

The relay has no passwords. It issues a challenge and the device signs
it with `sign` (a guest signs with its link's auth key, §5.6):

```text
"todomu/v1/auth\0" ‖ 0x01 ‖ purpose(1) ‖ issued_at_ms(u64) ‖ nonce(32)
  ‖ origin_len(u16) ‖ origin (UTF-8)
```

Purposes: `1` register an identity, `2` sign in, `3` a guest proving it
holds a share link. The relay checks that `origin` is its own, that the
challenge is fresh and that the nonce is used once. The exchange is in
[6. The relay](6-relay.md).

### My Inbox

Every identity has one private list, its Inbox. Its id and its epoch-0
key come from the seed, so two devices of mine that make it before they
sync, or a device restored from the phrase, make the same list:

```text
inbox_id  = UUIDv4(HKDF(ikm = seed, salt = ∅, info = "todomu/v1/inbox/id")[0..16])
inbox_key = HKDF(ikm = seed, salt = ∅, info = "todomu/v1/inbox/key")       (the key of epoch 0)
```

`UUIDv4(b)` sets the version and variant bits of `b` as for any random
id: `b[6] = (b[6] & 0x0F) | 0x40`, `b[8] = (b[8] & 0x3F) | 0x80`. Later
epochs of the Inbox are random, like every other list's. When two devices
each made it, the log keeps the start that arrived first and refuses the
other device's genesis and create op as it would any second one
([4. The log](4-log.md)); both devices' ops, sealed under the same key,
count. The apps don't share, rename, leave or delete the Inbox.

## 5.3 Devices

All my devices hold the same seed. To the relay and to other people they
are one person. Each has its own device id (the one in its clocks,
[2. IDs, clocks and merging](2-merge.md)).

### Pairing a second device

1. **The new device** makes a one-time X25519 secret `s` and a 16-byte
   random `channel`, and shows a link (and its QR code):

   ```text
   <base>/pair#base64url(channel(16) ‖ X25519(s, 9)(32))        (64 characters after the #)
   ```

   `<base>` is a scheme and host, with no path and no `/` at the end.
   It doesn't name the relay; only the person's apps read it. Todomu's
   apps write `https://todomu.app`, Todomu's site, whose `/pair` page
   and app links open Todomu when the link is tapped. A Todomu device
   that holds the identity takes a link on any base pasted into its
   "add a device" screen, but sees a link scanned or opened anywhere
   else as a pairing link only on `https://todomu.app` (the host's case
   ignored). So a new device SHOULD write `https://todomu.app`; a link
   on another base works only when pasted.

   A reader reads a pairing link this way:

   1. Trim white space (Unicode `White_Space`) from both ends of the
      text, and split it at the first `#`. Without a `#` it is refused:
      the fragment alone isn't read.
   2. What is before the `#`, with every trailing `/` removed, MUST end
      in `/pair`. Nothing else is checked there: not the host, and not a
      query, so `…/pair?x=1#…` is refused while `…/pair/#…` is read.
   3. The fragment, everything after that `#`, MUST be exactly 64
      characters and decode to 48 bytes, and the key MUST be
      contributory.
2. **A device that holds the identity** opens the link, asks the person
   to confirm, and seals the payload to the link's key:

   ```text
   payload = seed(32) ‖ n(1) ‖ recovery secret(n) ‖ server origin (UTF-8)     (n is 0 or 32)
   shared  = X25519(eph, device_pk)                                         (eph = random(32))
   key     = HKDF(ikm = shared, salt = eph_pk ‖ device_pk, info = "todomu/v1/pairing" ‖ channel)
   blob    = 0x01 ‖ eph_pk(32) ‖ nonce(24)
             ‖ XChaCha20-Poly1305(key, nonce, aad = 0x01 ‖ channel, payload)
   ```

   The payload MUST NOT be longer than 2048 bytes. It is not padded. The
   recovery secret goes along when the identity has one, so every device
   can show the phrase. The server origin is the relay this device
   syncs with, as it calls it: a scheme and host, no `/` at the end
   ([6. The relay](6-relay.md)). The blob goes to that relay's mailbox
   under the channel id.
3. **The new device** fetches the blob, opens it with `s`, and reads the
   payload. The link doesn't say which relay holds the blob, so the new
   device asks the relay it is set to use (Todomu's apps: the one in
   their settings, `https://sync.todomu.app` by default), and pairing
   works only when that is the relay the other device syncs with. It
   refuses the payload if it is shorter than `33 + n` bytes, if `n` is
   neither 0 nor 32, or if the origin isn't valid UTF-8. It checks
   nothing else: the origin may be empty, and a payload over 2048 bytes
   is read (the limit binds the sealer). Then it becomes the identity,
   and from then on syncs with the payload's origin, not the relay it
   asked; from a Todomu device the two are the same relay. A new device
   SHOULD do the same, and SHOULD use the relay it asked when the origin
   is empty. Todomu's Android and web apps do; its Apple app takes an
   empty origin as no relay and doesn't sync (see
   [Known issues](README.md#known-issues)). An origin the new device
   can't use doesn't undo the pairing: the blob is gone from the relay
   by then. The reference keeps the identity and the origin as given,
   and its next sync round refuses an origin that, once trailing `/`
   are removed, isn't `https://` or `http://` followed by a host (no
   `/`, `?`, `#` or space); it then doesn't sync until the person sets
   a relay. A new device SHOULD keep the identity in the same way.

   It keeps the recovery secret without checking that it makes the
   seed beside it. Every use checks that first: showing the phrase falls
   back to the seed phrase (§5.2), and pinning the recovery key or making
   a move (§5.12), or making helpers (§5.13), is refused.

### The personal list

Each identity has a **personal list**: an ordinary list, created by me,
whose `Personal` field is true, with me as its only member. Todomu
writes `Personal(true)` in its create op. `Personal` is a plain
register: an owner may write it in any later op too, in any list
(§5.7). What it holds and how its fields merge is in
[1. The data model](1-model.md).
The parts this section relies on:

- **Which lists count.** Only lists that are marked personal **and**
  whose creator is me count, the creator taken after any moves
  (§5.12). Anyone can mark a list personal and add me to it.
- **Several.** Two devices can each make one before they sync. They are
  read as one; new writes go to the one with the smallest list id.
- **Fields used here:** `Followed` and `Declined` (§5.8, §5.11),
  `ContactLink` (§5.8), `Person` and `Forgotten` (§5.9), `RecoveryPin`
  (§5.12) and `DeviceWraps` (§5.5).

A new device of mine finds the lists I created through the relay's
index, and follows them. It follows a list someone else created only
when my personal list names it in `Followed { list, creator }`, with the
creator from that record. It never takes a list someone else created, or
its creator, from the relay alone.

## 5.4 List keys and epochs

Each list has a 32-byte random **list key** per **epoch**. Epochs count
from 0 and go up by one. A member keeps every epoch they were given, so
they can read the whole history. What is sealed under which key, and
which epoch an op MUST use, is in [4. The log](4-log.md).

A keyring holds at most one key per epoch. A second, different key
offered for an epoch already held MUST be refused. A rotation past epoch
`2³² - 1` is refused.

### Key announcements

A key wrap is anonymous: anyone who knows a member's public key could
wrap a key of their choosing to them. So every key is introduced by a
**key announcement**, signed by a key owner, that commits to it:

```text
commitment = HKDF(ikm = key, salt = list_id(16), info = "todomu/v1/key-commitment" ‖ epoch(4))
body       = 0x01 ‖ list_id(16) ‖ epoch(4) ‖ commitment(32) ‖ reason(1)
             ‖ signer.sign(32) ‖ signer.agree(32)
             ‖ n(u32) ‖ n × recipient user_id(32)
             ‖ m(u32) ‖ m × link_id(16)
signature  = Ed25519(signer, "todomu/v1/key-announcement\0" ‖ body)
wire       = body ‖ signature(64)                          (126 + 32·n + 16·m + 64 bytes)
```

| `reason` | Meaning |
|---|---|
| 1 | list created: required for the genesis; for a rotation the reason isn't checked, and any of 1–4 is accepted |
| 2 | a member was removed |
| 3 | a link was revoked |
| 4 | scheduled (the hybrid switch, §5.5) |

- Recipients and links MUST be sorted ascending by their bytes, without
  duplicates. An announcement that isn't is refused, signature or not.
- Any other `reason` is refused. Trailing bytes are refused.
- The recipients are everyone the key was wrapped to when it was
  announced, so every member can check that a removed person got
  nothing.

### Member wraps (version `0x01`)

A list key is wrapped to a member's X25519 key, ECIES style. The epoch is
not in the wrap: it travels beside it, and is bound through the KDF, so a
wrap read at the wrong epoch fails.

```text
shared = X25519(eph, recipient.agree)                    (eph = random(32))
kek    = HKDF(ikm = shared, salt = eph_pk(32) ‖ recipient.agree(32),
              info = "todomu/v1/member-wrap" ‖ list_id(16) ‖ epoch(4))
wrap   = 0x01 ‖ eph_pk(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(kek, nonce, aad = 0x01, key(32))
```

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | version `0x01` |
| 1 | 32 | ephemeral X25519 public key |
| 33 | 24 | nonce |
| 57 | 48 | encrypted key ‖ tag |

A `0x01` wrap is exactly 105 bytes. The hybrid wrap, `0x02`, is §5.5. A
reader looks at the first byte and refuses every other version.

### Taking a key

A key counts only if it matches the commitment of an **accepted**
announcement for its epoch. A device unwraps every wrap addressed to it
(in key epochs, grants and the snapshot it starts at,
[4. The log](4-log.md)) and keeps each key as a candidate. Then, judging
the log in order, it takes a candidate into its keyring once an accepted
announcement commits to it. A relay can neither swap a key under a real
announcement nor sign one of its own.

### Key epochs, judged in log order

A key epoch entry carries the signed announcement and the new key
wrapped for each recipient and link. A device judges it against the
state built from the entries before it:

- **Genesis.** The list's first entry, at position 0, MUST be an
  announcement of epoch 0 with reason 1. Its signer is the list's
  **creator**. When a device follows a list with a creator it was given
  (by an invitation, an invitation link or my personal list), a genesis
  signed by anyone else is refused, and so is the whole log after it.
- **Later epochs.** Accepted only if the epoch is exactly the number of
  epochs accepted so far, and the signer is a key owner at that point.
  Of two concurrent rotations, the one the log has first wins; the other
  is refused, and its device works out again what the list needs.
- An announcement for another list, or one that doesn't verify, is
  refused.

**Who holds an epoch.** An epoch is held by the recipients and links its
announcement names, and by everyone a later accepted grant gives it to.
Key upkeep below decides from this who still needs what.

### Key owners

Roles live in encrypted ops, which the relay can't read. So the set of
**key owners**, who may rotate keys, grant history and change this set,
is built in log order from framing the relay reads too. The relay and
every device apply the same rules to the same log, so they agree.

| Entry (accepted) | Effect |
|---|---|
| genesis | the creator is the only key owner |
| a later key epoch | key owners it gave no key stop being key owners; if that leaves none, its signer stays |
| owner statement | replaces the set |
| move (§5.12) | the new identity replaces the old one, if the old one was a key owner |

An **owner statement** (`SignedOwners`):

```text
body      = 0x01 ‖ list_id(16) ‖ number(u32) ‖ signer.sign(32) ‖ signer.agree(32)
            ‖ n(u32) ‖ n × owner user_id(32)
signature = Ed25519(signer, "todomu/v1/owners\0" ‖ body)
wire      = body ‖ signature(64)                                (153 + 32·n bytes)
```

- The owners MUST be non-empty, sorted ascending, without duplicates.
- A statement counts only if its signer is a key owner, its list is this
  list, and its number is exactly one more than the last accepted
  statement's (the first is 1). A replayed statement, or the loser of two
  concurrent ones, is refused.

### Key grants

Someone added later needs the epochs from before. A key owner wraps every
past epoch to them and signs a **key grant**:

```text
target    = 0x01 ‖ user_id(32)          (a member)
          | 0x02 ‖ link_id(16)          (a share link)
signature = Ed25519(signer, "todomu/v1/key-grant\0" ‖ 0x01 ‖ list_id(16) ‖ target
                    ‖ n(u32) ‖ n × (epoch(u32) ‖ wrap_len(u32) ‖ wrap))
```

- The grant entry carries the target, the wraps with their epochs, the
  signer's public identity and the signature ([4. The log](4-log.md)).
- A grant counts only if the signature verifies and the signer is a key
  owner. Each wrap still has to match its epoch's commitment to be used.
  A wrap for an epoch the log hasn't accepted changes nothing.
- A grant SHOULD hold at most 32 epochs; a longer history goes out as
  several grants. A hybrid wrap is 1193 bytes, so 32 epochs are about
  38 KB: within the 64 KiB per entry that relays from before ADR 0030
  still enforce ([4.3.9 Sizes](4-log.md#439-sizes)).

### Key upkeep

Every key owner's device does this after a sync round that read the
whole log of the list ([4. The log](4-log.md)), and only then. It does
nothing while one of its own key entries for the list is still on its
way, or while it can't read the whole log or doesn't hold the current
key. Every rule is worked out again from the log, so lost uploads,
concurrent owners and owners who were offline converge.

1. **Rotate** if anyone holding the current epoch is no longer a member,
   or any link holding it is no longer live (§5.6). The reason is 2 if a
   person is among them, else 3. The new key goes to every current member
   (with a hybrid wrap where §5.5 says) and every live link, and to
   nobody else. The rotating device keeps sealing with the old key until
   the log accepts its announcement.
2. **Else switch to hybrid** if §5.5 says so (reason 4).
3. **Else grant** the full history to every member, and every live link,
   missing any epoch.
4. **And** if the members with the owner role (at least one) aren't the
   key owners, publish an owner statement naming them, numbered one past
   the last.

A removed member keeps the epochs they had. That can't be undone. They
get nothing from the next epoch on.

## 5.5 Hybrid wraps (version `0x02`)

A recording of the relay's wraps could one day be opened by a quantum
computer. A hybrid wrap stays safe as long as **either** X25519 or
ML-KEM-768 holds:

```text
ss_x         = X25519(eph, recipient.agree)                          (eph = random(32))
(ct_m, ss_m) = ML-KEM-768.Encaps_internal(recipient.ek, m)           (m = random(32))
kek  = HKDF(ikm  = ss_m(32) ‖ ss_x(32),
            salt = eph_pk(32) ‖ recipient.agree(32) ‖ ct_m(1088) ‖ recipient.ek(1184),
            info = "todomu/v1/member-wrap-hybrid" ‖ list_id(16) ‖ epoch(4))
wrap = 0x02 ‖ eph_pk(32) ‖ ct_m(1088) ‖ nonce(24)
       ‖ XChaCha20-Poly1305(kek, nonce, aad = 0x02, key(32))
```

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | version `0x02` |
| 1 | 32 | ephemeral X25519 public key |
| 33 | 1088 | ML-KEM-768 ciphertext |
| 1121 | 24 | nonce |
| 1145 | 48 | encrypted key ‖ tag |

A `0x02` wrap is exactly 1193 bytes. The recipient decapsulates with the
ML-KEM key from their seed (§5.2). ML-KEM's implicit rejection turns a
tampered ciphertext into a random secret, which then fails the AEAD like
any other tampering.

### Who gets a hybrid wrap

- **Publishing my key.** My ML-KEM key goes into a list as the member
  field `KemKey(SignedKemKey)` ([3. Ops](3-ops.md)), alone in its op in
  `0x01` ([Fields written alone](3-ops.md#fields-written-alone)). Only
  that member may write it (§5.7), and the first valid one in a
  list's log counts.
- **When my devices publish it.** A `0x02` wrap must never reach a
  device that can't read it. So each device of mine writes
  `DeviceWraps { device, 2 }` into my personal list once it reads `0x02`
  (only into a personal list I have already). My key goes into every list
  I'm a member of once this device, and every device that signed an op
  as me in any list this device follows within the last 720 hours (30
  days), has written it. Precisely:
  - A device is the `device` of an op's clock. It signed as me if the op
    opened with me as its author, whether or not the op was then
    accepted. Its **last hour** is the newest receive hour
    ([4. The log](4-log.md)) of such an op, over every list this device
    follows.
  - The **current hour** is this device's own clock, in milliseconds
    since 1970, divided by 3 600 000 and rounded down.
  - A device counts while `last hour ≥ current hour − 720`, so one last
    seen exactly 720 hours ago still counts. (If the current hour is
    below 720, every device counts.)
- **What owners send.** A key owner's device wraps with `0x02` to a
  member whose key is in the list's log, and with `0x01` to everyone
  else. This holds for rotations, grants and a new list's first key: the
  genesis wrap to myself is `0x02` once my devices are ready as above.
  A device that doesn't know `0x02` sends `0x01` to everyone, which is
  always safe.
- **The switch.** An epoch is **classic** if any wrap of its key, in its
  key epoch or in any grant, isn't `0x02`. When the current epoch is
  classic, every member has published a key and no link is live, a key
  owner's device rotates with reason 4, to members only, all in `0x02`.
  A key that already went out classic stays exposed in a recording; only
  a new key helps.
- **Snapshots.** A snapshot wraps the current key for each member as a
  grant would: hybrid if they published an ML-KEM key here
  ([4.8.1](4-log.md#481-the-snapshot-entry)). It never carries a
  classic wrap of a key that isn't classic already. A classic wrap in a
  snapshot (as every snapshot had before 2026-12) makes its epoch
  classic, like one in a grant, so the key is replaced as above.

**Links.** A link wrap has a `0x02` form too (§5.6), and guests MUST read
it. Members send links only `0x01` for now: nothing tells a member that
a guest's app reads `0x02`. So a list with a live link stays classic.

## 5.6 Share links

A share link lets anyone holding its URL into a list as a browser
**guest**. Its secret is 32 random bytes and appears only in the URL's
fragment, which browsers never send to a server.

```text
<base>/l/<link_id as 32 lowercase hex digits>#base64url(secret(32) ‖ list_id(16) ‖ creator(32))
```

The fragment is 107 characters. List and creator travel with the secret,
so a guest takes neither from the relay. A reader:

- splits the text at the first `#`, and MUST require the fragment after
  it: exactly 107 characters, decoding to 80 bytes. The text isn't
  trimmed;
- takes the link id from what is before the `#`: cut at the first `?`
  (a query string is ignored), with one trailing `/` removed, it is the
  part after the last `/l/`. More path after it (another `/`) is
  refused. The host isn't checked, and nothing is percent-decoded;
- reads the link id as a UUID in one of these forms (those of the
  `uuid` crate's `try_parse`), and refuses anything else:

  | Form | Length | Text |
  |---|---|---|
  | simple | 32 | 32 hex digits |
  | hyphenated | 36 | hex digits in groups of 8, 4, 4, 4 and 12, joined by `-` |
  | braced | 38 | `{`, the hyphenated form, `}` |
  | URN | 45 | `urn:uuid:` in lower case, then the hyphenated form |

  Hex digits may be upper or lower case in every form. Writers MUST use
  the simple form in lower case, as in the template above.

### Link keys

Whoever holds the secret derives the link's keys. The list stores only
their public halves, so guests, who can read the list, never learn
another link's secret.

| Key | Derivation |
|---|---|
| Ed25519 auth key | seed `HKDF(ikm = secret, salt = link_id(16), info = "todomu/v1/link-auth")` |
| X25519 agreement key | `HKDF(ikm = secret, salt = link_id(16), info = "todomu/v1/link-agree")` |
| ML-KEM-768 key pair | `KeyGen_internal(k[0..32], k[32..64])`, `k = HKDF(ikm = secret, salt = link_id(16), info = "todomu/v1/link-kem")[0..64]` |

The link's record in the list (`ShareLink`, [1. The data model](1-model.md))
holds its id, its creator, a label, `revoked`, and the auth and agreement
public keys. The relay gets the auth public key too, so a guest can sign
in (purpose 3) without the relay learning the secret.

### Link wraps

The same constructions as §5.4 and §5.5, to the link's keys, with the
link id bound in:

| Version | Length | `info` |
|---|---|---|
| `0x01` | 105 | `"todomu/v1/link-wrap" ‖ link_id(16) ‖ list_id(16) ‖ epoch(4)` |
| `0x02` | 1193 | `"todomu/v1/link-wrap-hybrid" ‖ link_id(16) ‖ list_id(16) ‖ epoch(4)` |

`salt`, AAD and layout are those of the member wrap of the same version,
with the link's agreement key (and ML-KEM key) for the recipient's.
Members wrap to a link knowing only its public keys.

### Guests

Each browser makes its own Ed25519 **guest key** (`random(32)` as a seed)
and has it certified by the link's auth key:

```text
guest_cert_sig = Ed25519(link auth key, "todomu/v1/guest-cert\0" ‖ list_id(16) ‖ link_id(16) ‖ guest_key(32))
```

Guests sign their ops with the guest key; the envelope that carries key
and certificate is in [4. The log](4-log.md). So a guest's edits are
"this browser, through link X".

**A link is live** while it isn't revoked **and** its creator is a
current member. Both are judged in log order. Ops from a link that isn't
live are refused. Revoking a link, or its creator leaving, makes owner
devices rotate the key (§5.4). A revoked link stays revoked.

## 5.7 Members and roles

A member is a record in the list's ops (`Member`,
[1. The data model](1-model.md)): user id, public keys, role, display
name. A device MUST refuse a member record whose user id isn't the one
its keys give (§5.2), or whose keys aren't valid (§5.1). List keys are
wrapped to the keys in this record, and ops are checked against them.

| Role | In ops ([3. Ops](3-ops.md)) | In invites (§5.8) | May |
|---|---|---|---|
| owner | 0 | 1 | change everything, manage members and links, hold keys |
| editor | 1 | 2 | change the list and what it holds |
| viewer | 2 | 3 | read, leave, and write only their own profile and keys |

Plus **guests**, who aren't members: they act through a live link.

**Roles and key owners** are two things. Roles govern ops and are judged
from the encrypted membership. Key owners govern key entries and are
judged from framing (§5.4). Key upkeep makes the key owners follow the
owner role, one sync of a key owner's device later.

### Who may write what

Each op is judged at its log position against the membership built from
the entries before it, in log order, not by clock. The author's role is
their member record's. Before the list's create op is applied, the
creator acts as owner. An op whose author has no role (not a member, a
link that isn't live) is refused. An op that writes several fields is
allowed only if every one of them is.

| Change | Owner | Editor | Viewer | Guest |
|---|:-:|:-:|:-:|:-:|
| create the list (once; only the creator, naming themselves owner; the only op that may set `Kind`) | creator | – | – | – |
| tasks: create, edit, complete, delete | ✓ | ✓ | – | ✓ |
| a new comment, as its author, on a task that exists | ✓ | ✓ | – | ✓ |
| edit a comment | author | author | – | author |
| delete a comment | ✓ | author | – | author |
| documents (vaults only) | ✓ | ✓ | – | – |
| records | ✓ | ✓ | – | – |
| name, sort key, archived, icon, colour | ✓ | ✓ | – | – |
| a task's extension fields, task fields this app doesn't know | ✓ | ✓ | – | ✓ |
| a list's extension fields, list fields this app doesn't know | ✓ | ✓ | – | – |
| delete the list | ✓ | – | – | – |
| add, change or remove a member | ✓ | – | – | – |
| remove themselves (leave) | ✓ | ✓ | ✓ | – |
| share links | ✓ | – | – | – |
| their own profile, ML-KEM key, recovery pin, ops version | ✓ | ✓ | ✓ | – |
| the personal list's own fields | ✓ | – | – | – |
| a recovery helper's part (helper lists only, their own) | ✓ | – | – | – |
| "I sent my part" (helper lists only, for themselves) | ✓ | ✓ | ✓ | – |

And for the framing entries ([4. The log](4-log.md)):

| Entry | Who |
|---|---|
| key epoch | the creator (epoch 0); then a key owner |
| key grant | a key owner |
| owner statement | a key owner |
| snapshot | a key owner |
| invite | a key owner, to a current recipient of the key; the relay enforces it and devices judging the log skip it |
| move | appended by the relay; devices check it against the pinned recovery key (§5.12) |

More rules, all judged at the op's position:

- **A list always keeps an owner.** An op whose member changes, applied
  in order, would leave no member with the owner role is refused.
- **Member records** MUST name the user id they are keyed by, and its
  keys MUST give that id and be valid. An identity that moved away
  (§5.12) is never added back.
- **"Their own"** means the field names the op's author: `Profile` and
  `OpsVersion` by their user, `KemKey` and `RecoveryPin` by the identity
  inside the signed statement, which MUST also verify.
- **Share links.** A new link's creator MUST be the op's author. An
  existing link's creator and keys never change; its label may, and
  `revoked` only turns on. Its keys MUST be valid. Vaults and helper
  lists have no share links.
- **What a list holds** is set by `Kind` in its create op and never
  again. On top of the role rules above, an op is refused for what it
  writes in a list of that kind:

  | Change | List of tasks (0) | Vault (1) | Helper list (2) |
  |---|:-:|:-:|:-:|
  | tasks, and comments on them | ✓ | – | – |
  | documents | – | ✓ | – |
  | records | ✓ | ✓ | – |
  | share links | ✓ | – | – |
  | `HelperPart`, `HelpSent` | – | – | ✓ |
  | anything else (list fields, members, members' own fields) | ✓ | ✓ | ✓ |

  A list of a kind this table doesn't name is judged like a list of
  tasks, except that it holds no documents, `HelperPart` or `HelpSent`.
  So a helper list holds no tasks, documents, records or share links,
  but its members, their own fields and the list's fields are judged by
  role as in any list (§5.13).

How comments, documents, extension fields and saved views are limited
beyond role is in [1. The data model](1-model.md) and
[3. Ops](3-ops.md).

## 5.8 Invitations

Someone with the app is added through their **contact link**, and learns
of it from a sealed **invite** in the list's log. The list's creator
always comes from the inviter, never from the relay: otherwise the relay
could hand over a list of its own.

### Contact links

A contact link is made for one person and carries its own secret:

```text
<base>/contact#base64url(sign(32) ‖ agree(32) ‖ secret(16))        (107 characters after the #)
link id = HMAC-SHA256(key = secret, "todomu/v1/contact-link-id")[0..16]
```

- `secret` is `random(16)`. A reader takes what follows the last `#`, or
  the whole text if it has none, and trims white space (Unicode
  `White_Space`) from both ends of that. Nothing before the `#` is
  checked: not the host, not the path. What is left MUST be 107
  characters and decode to 80 bytes, and the keys MUST be valid.
- My devices share my links through my personal list, as
  `ContactLink { secret, name, made, stopped }`. The name never leaves
  my devices. `stopped` only ever turns on. The **link id** names a link
  without giving its secret (shown as 32 lowercase hex digits).
- Whoever adds me through a link proves it with a **tag**. It names the
  list and all three people, so it fits nowhere else. The relay and my
  fellow members know my keys but not the secret, so they can't make
  one:

  ```text
  tag = HMAC-SHA256(key = secret, "todomu/v1/invite" ‖ list_id(16) ‖ creator(32) ‖ inviter(32) ‖ invitee(32))
  ```

  `creator`, `inviter` and `invitee` are user ids. A tag MUST be compared
  in constant time.

### The invitation link

The older way still works: an owner gives the new member a link naming
the list and its creator, and their device follows it.

```text
<base>/join#base64url(list_id(16) ‖ creator(32))                 (64 characters after the #)
```

It carries only public values. A reader reads it as a contact link
(above): what follows the last `#`, or the whole text, trimmed of white
space, with nothing before the `#` checked. That MUST decode to exactly
48 bytes (so it is 64 characters). Then the device follows the list,
with the creator the link names.

### The sealed invite

Adding someone writes their member record (§5.7). The inviter's device
also writes an invite entry for them ([4. The log](4-log.md)): the
invitee's user id, beside this blob, sealed to the invitee's agreement
key and signed inside by the inviter.

```text
payload = list_id(16) ‖ creator(32) ‖ inviter.sign(32) ‖ inviter.agree(32)
          ‖ invitee user_id(32) ‖ role(1) ‖ tag(32)
          ‖ name_len(u16) ‖ list name (UTF-8)
          ‖ profile
          [‖ kind(1)]
profile = 0x00
        | 0x01 ‖ len(1) ‖ name ‖ len(1) ‖ avatar ‖ len(1) ‖ colour       (UTF-8 each; an empty avatar is none)
signed  = payload ‖ Ed25519(inviter, "todomu/v1/invite\0" ‖ payload)
shared  = X25519(eph, invitee.agree)                                     (eph = random(32))
key     = HKDF(ikm = shared, salt = eph_pk(32) ‖ invitee.agree(32), info = "todomu/v1/invite" ‖ list_id(16))
sealed  = 0x01 ‖ eph_pk(32) ‖ nonce(24)
          ‖ XChaCha20-Poly1305(key, nonce, aad = 0x01 ‖ list_id(16), pad(signed))
```

- `role` is 1 owner, 2 editor, 3 viewer.
- `kind` is the list's kind ([1. The data model](1-model.md)): present
  for a vault (`1`) or a helper list (`2`), absent for a list of tasks.
- `pad` is the padding of sealed blobs: `0x80`, then zeros, up to at
  least 256 bytes and then the Padmé length ([4. The log](4-log.md)).
- A **control character** here is one of Unicode general category `Cc`:
  U+0000 to U+001F and U+007F to U+009F (Rust's `char::is_control`).
  Format characters (`Cf`, such as U+200B or U+FEFF) and the line and
  paragraph separators U+2028 and U+2029 are not control characters.
- A sealed invite is at most 4096 bytes. The sealer makes it fit: it
  turns control characters in the list name into spaces, cuts a name over
  1024 bytes at a character, drops the avatar if the profile isn't valid,
  and drops the profile if it still isn't valid
  ([1. The data model](1-model.md)).
- **Invite id**, which names one sealed invite wherever it turns up (not
  secret): `SHA-256("todomu/v1/invite-id\0" ‖ sealed)[0..16]`.

**Opening.** The invitee opens a sealed invite found in a list's log only
if all of these hold, and treats every failure the same:

- the version is `0x01`, the length is at most 4096 bytes, and the X25519
  agreement is contributory;
- it decrypts with `aad = 0x01 ‖ list_id` of the log it came from, and
  unpads;
- it parses with nothing left over; the role is 1, 2 or 3; the list name
  is valid UTF-8, at most 1024 bytes, with no control characters; a
  profile is valid; a `kind`, if present, is 1 or 2;
- the inviter's keys are valid and the signature verifies by them;
- the list id inside is the log's list, and the invitee is me.

### When an invite goes out, and which ones show

- **The inviter's device** holds the invite until the log shows the
  invitee is a member holding the current epoch, and this device's
  identity is a key owner (the relay accepts no other,
  [6. The relay](6-relay.md)). One invite per person: a newer one
  replaces an unsent one. An invite for someone who is no longer a
  member is dropped. A guest writes none, and nobody invites themselves.
- **The invitee's devices** learn from the relay's list index which lists
  hold an invite for me, and where. They fetch each such entry once,
  whether or not it will match, so the relay can't tell which did. They
  skip lists already followed and invites at or before a position I
  declined.
- **The trust rule.** An invite that opens is shown as an invitation if
  its inviter isn't me and either its tag matches one of my live
  (not stopped) contact links, which then names the link it came
  through, or its inviter is someone I know and haven't forgotten
  (§5.9). Anything else is ignored, silently. A device MAY keep up to 32
  ignored invites that opened, to check again when a contact link arrives
  from another device of mine.

### Accepting and declining

- **Accept** follows the list with the creator the invite names, and
  records `Followed { list, creator }` in my personal list, so my other
  devices follow it too. Opening an invitation link counts as accepting.
- **Decline** records `Declined { list, creator, invite position }` in my
  personal list. Then one of my devices follows the list just long
  enough to leave it (§5.11): the inviter sees me gone, and the keys
  rotate away from me. If the list can't be left (its genesis isn't the
  creator the invite named, or its current key doesn't open for me), it
  is let go after one read of its log. A later invite, past the declined
  position, is a new invitation.
- Of `Followed` and `Declined` for one list, the newer one counts, on all
  my devices.

## 5.9 People I know

**People I know** are everyone who is or was a member of a list I follow,
other than me. Guests aren't people. As far as keys go:

- My devices remember each one in my personal list as
  `Person { user, keys, profile }`, written when a device sees someone it
  has no record of, or whose keys or profile changed. Their public keys
  are enough to add them to another list.
- `Forgotten { user, forgotten }` hides someone. Adding them through
  their contact link again writes `forgotten = false`.
- **Inviting someone I know** writes the same sealed invite (§5.8), with
  a tag made from a fresh `random(16)` secret. It matches none of their
  links; their device shows it because it knows me.
- So anyone on a list I'm on can invite me to another list without a
  link, until I forget them.

## 5.10 Removing people and rotating the key

An owner removes a member by writing their member record as removed. In
the same op the owner's device revokes every live share link the removed
member created, since they know those secrets. The link would die anyway
once its creator isn't a member (§5.6).

Then key upkeep (§5.4) rotates: the new epoch goes to the remaining
members and live links only, with reason 2 (or 3 for a link). Until an
owner device rotates, ops sealed under the old key stay readable by the
removed member. After the rotation, an op sealed under the old epoch is
refused, and its author's device seals it again under the new one
([4. The log](4-log.md)).

A removed person's devices learn it from the log. When someone other than
me removed me from a list someone else created, and the removal is newer
than my latest `Followed` for it, a device of mine records
`Followed { list, None }` at the end of a sync round that downloaded
every list. A removal I wrote myself is a leave or a decline, recorded
with it.

## 5.11 Leaving a list

Any member may leave: they write their own member record as removed
(§5.7). The rest follows from the rules above: links they created die,
and owner devices rotate the key away from them.

- **An owner** SHOULD leave only once another member with the owner role
  is a key owner and holds every epoch so far. The log doesn't check
  this, but a device that skips it can leave a list nobody can manage.
  The last owner can't leave at all: the log refuses it (§5.7).
- **Recording it.** A leave also writes `Followed { list, None }` to my
  personal list, **whoever created the list**, me included. A device
  stops following a list my personal list says I don't follow, once
  nothing of mine for it is waiting to upload. So the list goes from
  every device of mine.
- **The creator leaving.** Once another owner holds the keys, the
  creator may leave their own list, as an owner or after making
  themselves a viewer. Discovery MUST NOT follow a list my personal list
  says I left, even one I created (or one an identity that moved to mine
  created). A new device of mine doesn't bring it back.
- **Coming back** is by invitation, as for anyone's list. Accepting it,
  or opening its invitation link, writes `Followed { list, creator }`,
  newer than the leave, so my other devices follow it again. A list I
  created and never left has no `Followed` entry: discovery finds it.
- Devices that recorded who follows what at the end of a sync round never
  write `Followed` for a list someone else created that my personal list
  already names: an old device can't undo a leave written on another.

## 5.12 Replacing an identity

A lost phone holds the seed, and so is me. The way out is a new
identity, which the old one's **recovery key** authorises. Only the
recovery secret (the phrase) makes that key, not the seed.

```text
recovery key = Ed25519 signing key from seed HKDF(ikm = recovery secret, salt = ∅, info = "todomu/v1/recovery-authority")
```

### Pinning the recovery key

Its public half has to be known before a device is lost, from a place a
thief can't rewrite. A **recovery pin** binds an identity to it, signed
by both:

```text
body = 0x01 ‖ sign(32) ‖ agree(32) ‖ recovery(32)
m    = "todomu/v1/recovery-pin\0" ‖ body
pin  = body ‖ Ed25519(identity, m) ‖ Ed25519(recovery key, m)          (225 bytes)
```

- A pin verifies only if the identity's keys are valid and both
  signatures verify.
- It goes into each list as the member's own field `RecoveryPin(pin)`.
  The first pin for an identity in a list's log counts, and never
  changes. A pin written by anyone but the identity it names is refused
  (§5.7).
- My personal list holds my pin too, so any device of mine can pin it in
  each list I'm in, and at the relay, without the secret. The relay keeps
  the first pin per identity as well ([6. The relay](6-relay.md)).

### The move

```text
body  = 0x01 ‖ old.sign(32) ‖ old.agree(32) ‖ new.sign(32) ‖ new.agree(32) ‖ new_recovery(32)
m     = "todomu/v1/moved\0" ‖ body
moved = body ‖ Ed25519(old recovery key, m) ‖ Ed25519(new identity, m)    (289 bytes)
```

Before it sends one, the moving device SHOULD make sure no list is left
without a key owner who holds its keys:

1. In every list where I have the owner role, add the new identity as an
   owner, so it gets every epoch through the usual grants.
2. Wait until nothing is waiting to upload, my recovery key is pinned in
   every list I'm a member of, and in every list where I'm a key owner
   the new identity is a member holding every epoch.

The relay checks the move against the pin it holds, refuses the old
identity from then on, and appends the move to the log of every list
where the old identity is a current member. Only the first move of an
identity counts ([6. The relay](6-relay.md)).

### Judging a move

A device judges a move entry in log order. It is refused if it doesn't
parse; if the old identity already moved in this log; if this log pinned
no recovery key for the old identity; or unless it verifies against
**that pinned key**, never one the relay supplies. Verifying means: both
identities' keys are valid, the new identity isn't the old one, the
first signature verifies by the pinned recovery key and the second by
the new identity's `sign`.

- "Isn't the old one" compares user ids (§5.2). A move that keeps
  `sign` and changes `agree` names another identity, and counts.
- `new_recovery` isn't checked: not that it decodes as a point, nor its
  order. A key that doesn't decode, or is of small order, is pinned all
  the same (below), and then no later move of the new identity verifies
  in that list (see [Known issues](README.md#known-issues)). A reader
  MUST NOT refuse the move for it.

At an accepted move:

- if the old identity is a member, the new one takes its record and role,
  unless the new one is a member already (then its own record stays);
- the old identity stops being a member, without a removal record;
- if the old identity had been removed or had left before, the new one
  counts as removed the same way, unless it is a member in its own right;
- share links the old identity created stay live, now as the new one's;
- the new identity's recovery key is pinned from the move, unless one is
  pinned already;
- the new identity replaces the old one among the key owners (§5.4).

Key upkeep then does the rest: the old identity holds the current epoch
but isn't a member, so owner devices rotate (reason 2), and they grant
the new identity whatever it lacks.

**Lists the old identity created** become the new one's. The new
identity's devices fetch the moves that name it from the relay, check
only the new identity's signature on each (only it could have made it),
and treat lists the old identity created as their own, the personal list
included (§5.3).

## 5.13 Recovery helpers

The recovery secret (§5.2) can be split among 2 to 5 people I know, any
`k` of whom can give it back to a new device.

### Parts

Shamir's scheme over GF(2⁸) with the AES polynomial
`x⁸ + x⁴ + x³ + x + 1` (`0x11B`), byte by byte:

```text
k        = 2 for n ∈ {2, 3};  3 for n ∈ {4, 5}
y_x[i]   = secret[i] ⊕ c_1[i]·x ⊕ … ⊕ c_(k-1)[i]·x^(k-1)        (c random; x = 1..n; i = 0..31)
part     = 0x01 ‖ split_id(16) ‖ owner user_id(32) ‖ k(1) ‖ n(1) ‖ x(1) ‖ y(32)      (84 bytes)
```

- Each split has a `random(16)` split id. `owner` is the user id the
  secret makes (§5.2).
- A part is refused unless it is 84 bytes, version `0x01`, `k` is the
  threshold for `n`, and `1 ≤ x ≤ n`.
- **Combining:** all parts MUST have the same split id, owner, `k` and
  `n`, no `x` twice, and at least `k` of them. Take the **first** `k` of
  them, in the order given, and interpolate at 0 (Lagrange). The result
  MUST make the owner's user id; otherwise the parts are refused. Other
  choices of `k` parts aren't tried. Parts of different splits never
  combine.
- **Recovering** from the parts that came to a help request, a new
  device does this:
  1. It takes the blobs in the order the relay returns them
     ([6. The relay](6-relay.md)), skips those that don't open, and
     keeps a part only once if it comes again byte for byte.
  2. If the parts name more than one owner, it recovers nothing:
     someone else sent parts to the request.
  3. It sorts the parts into splits (same split id, owner, `k` and `n`),
     in the order of each split's first part. In a split, a number `x`
     with two different parts is dropped, every part of it; the others
     keep their order.
  4. It combines each split in that order, as above, and takes the first
     that combines. All of one owner's splits give the same secret. A
     split that doesn't combine gives nothing.

### The helper list

For each helper my device makes a **helper list**: a list whose create
op holds `Kind(2)`, with an empty name, me as owner and the helper as a
**viewer**, invited as someone I know (§5.9). It holds:

- `HelperPart(part)`: written by an owner, and only a part whose `owner`
  is that owner's own user id. The newest write counts.
- `HelpSent { user, at }`: written by any member for themselves, viewers
  too: they sent their part at `at` (ms since 1970, their clock).

A helper list holds no tasks, documents, records or share links; its
members, their own fields and the list's fields are judged by role as
in any list (§5.7). The apps show it only in their recovery-helper
settings. Changing helpers
splits again, under a new split id, into every helper list that stays;
the list of a helper who is dropped, left or declined is deleted. After a
move (§5.12) the parts rebuild the old secret until the person splits
again.

### Asking for help

The new device makes a request: a `random(16)` request id and a one-time
X25519 secret `s`.

```text
link  = <base>/help#base64url(request_id(16) ‖ X25519(s, 9)(32))         (64 characters after the #)
h     = SHA-256("todomu/v1/help-words" ‖ request_id(16) ‖ public key(32))
words = the first 55 bits of h, most significant first, as five 11-bit indexes into the BIP39 English list
```

Both devices show the five words, so the helper can check on a call that
the link is mine. A reader of the link trims white space (Unicode
`White_Space`) from both ends of the text and splits it at the first
`#`. Without a `#`, the whole text is the fragment. With one, what is
before it MUST be empty or, with every trailing `/` removed, end in
`/help` (a query there is refused, the host isn't checked), and the
fragment is everything after it. The fragment MUST be 64 characters and
decode to 48 bytes, and the key MUST be contributory.

A helper who says yes seals their part to the request:

```text
shared = X25519(eph, request_pk)                                         (eph = random(32))
key    = HKDF(ikm = shared, salt = eph_pk(32) ‖ request_pk(32), info = "todomu/v1/help" ‖ request_id(16))
aad    = "todomu/v1/help\0" ‖ 0x01 ‖ request_id(16)
blob   = 0x01 ‖ eph_pk(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(key, nonce, aad, part(84))    (157 bytes)
```

The blob goes to the relay's help mailbox under the request id
([6. The relay](6-relay.md)), and the helper's device writes `HelpSent`
in the helper list. A blob that isn't exactly 157 bytes is refused. With
`k` parts of one split, the new device combines them, derives the
identity (§5.2) and restores as with the phrase.

## Reasons

- [ADR 0002](../adr/README.md): the primitives, signed
  announcements, signature domains, link keys, guest certificates.
- [ADR 0007](../adr/README.md): judging in
  log order, the permission rules, key upkeep, removing people.
- [ADR 0012](../adr/README.md): key owners
  and owner statements.
- [ADR 0017](../adr/README.md): pairing, the personal list,
  and a creator leaving their own list.
- [ADR 0018](../adr/README.md): the recovery phrase and the
  recovery secret.
- [ADR 0022](../adr/README.md): contact links, the tag,
  sealed invites, decline as leave.
- [ADR 0025](../adr/README.md): the recovery key,
  pins and moves.
- [ADR 0027](../adr/README.md): the Inbox's derived id and key.
- [ADR 0030](../adr/README.md): ML-KEM-768, hybrid wraps
  and when lists switch.
- [ADR 0036](../adr/README.md): people I know and their
  invitations.
- [ADR 0053](../adr/README.md): viewers and
  recovery helpers.

## Checked against

| Rule | Tests |
|---|---|
| Keys and user id from the seed (§5.2) | `crypto/src/tests.rs` `tests::kat_identity_derivation`; `crypto/tests/e2e.rs` `same_seed_same_identity` |
| ML-KEM key from the seed; the signed statement | `crypto/src/tests.rs` `tests::kat_identity_kem_key`; `crypto/tests/e2e.rs` `kem_key_comes_from_the_seed`, `signed_kem_key_checks` |
| The recovery phrase: word list, bits, checksum, seed from the secret | `crypto/src/tests.rs` `tests::kat_recovery_phrase` |
| The seed phrase, and seeds that have none | `crypto/src/tests.rs` `tests::kat_seed_phrase`; `crypto/src/recovery.rs` `tests::older_identities_get_their_seed_back` |
| Reading a phrase as typed (case, numbering, four letters) | `crypto/src/recovery.rs` `tests::a_recovery_phrase_brings_back_the_identity` |
| Wrong count, unknown word, swapped words refused | `crypto/src/recovery.rs` `tests::mistakes_are_caught` |
| A new secret's phrase never reads as a seed phrase | *untested* |
| Signature domains don't overlap | `crypto/tests/signed.rs` `signature_domains_are_distinct` |
| Ed25519 points decode as dalek's `decompress`: `y` taken mod `p`, a non-canonical key accepted, `x = −0` of small order | vector `a-non-canonical-ed25519-key-is-accepted`, `a-negative-zero-ed25519-key-is-refused` |
| Strict verification: `S < ℓ`, `k` over `R` and `A` as given, `R` compared by its bytes | *untested* |
| Invalid and low-order keys refused | `crypto/tests/signed.rs` `bad_public_keys_are_rejected`; `crypto/src/tests.rs` `tests::low_order_recipient_key_is_rejected`, `tests::low_order_ephemeral_key_is_rejected`; `sync/tests/sharing.rs` `bad_member_keys_are_refused` |
| The sign-in challenge | `crypto/src/tests.rs` `tests::kat_auth`; `crypto/tests/e2e.rs` `auth_challenge_round_trip_and_rejections` |
| The Inbox's id and key | `crypto/src/tests.rs` `tests::kat_inbox_derivation`; `client/tests/inbox.rs` `two_devices_that_made_it_apart_end_with_one_inbox`, `a_restore_from_the_phrase_brings_the_same_inbox` |
| The pairing link and blob | `crypto/src/tests.rs` `tests::kat_pairing`; `crypto/src/pairing.rs` `tests::round_trip_and_tampering`, `tests::links_that_arent` |
| Reading a pairing link: trimmed, the first `#`, trailing `/`s, no query, no fragment alone | vector `a-pairing-link-on-another-path-is-refused`, `a-pairing-link-with-a-query-is-refused`, `a-pairing-link-with-slashes-and-white-space`, `a-pairing-fragment-alone-is-refused` |
| The pairing payload (`seed ‖ n ‖ secret ‖ origin`); what the new device checks | vector `pairing-with-a-recovery-secret`, `pairing-without-a-recovery-secret`, `a-pairing-payload-with-a-bad-length-is-refused`, `a-pairing-payload-with-an-empty-origin`, `a-pairing-payload-whose-secret-doesnt-make-the-seed` |
| A scanned or opened link is a pairing link only on the apps' host (`https://todomu.app`, case ignored) | `client/tests/links.rs` `the_kinds_on_the_apps_host`, `a_real_link_of_each_kind`, `anything_else_is_no_todomu_link`, `the_base_decides_the_host` |
| The payload's origin is the sealer's relay; the new device syncs with it, or the relay it asked when it is empty | *untested* |
| A paired recovery secret is checked where it is used | `sync/tests/helpers.rs` `helpers_are_two_to_five_people_i_know_and_need_my_secret` (helpers); the phrase, the pin and a move *untested* |
| A new device follows others' lists through the personal list alone | `sync/tests/invitations.rs` `a_new_device_follows_a_shared_list_through_the_personal_list_alone` |
| Several personal lists read as one; writes to the smallest id | *untested* |
| Announcement layout and commitment | `crypto/src/tests.rs` `tests::kat_signed_formats`; `crypto/tests/signed.rs` `announcements_round_trip_and_reject_any_tampering` |
| A key counts only under an accepted announcement's commitment | `crypto/tests/signed.rs` `a_member_accepts_a_rotated_key_from_the_owner`, `a_relay_cannot_inject_a_key_of_its_choosing`; `sync/tests/sharing.rs` `the_server_cannot_inject_a_key` |
| Member wrap `0x01` | `crypto/src/tests.rs` `tests::kat_member_wrap`; `crypto/tests/e2e.rs` `member_wrap_round_trip_and_tamper`, `member_wrap_unknown_versions` |
| One key per epoch; rotation keeps old epochs | `crypto/tests/e2e.rs` `keyring_rotation_keeps_old_epochs`, `keyring_rejects_conflicting_epoch_and_exhaustion`, `failed_rotation_leaves_keyring_untouched` |
| Genesis signed by the creator the invitation names | `sync/tests/sharing.rs` `the_server_cannot_substitute_a_list_for_an_invitee`; `sync/tests/invitations.rs` `the_relay_cannot_swap_the_creator` |
| The next epoch only; concurrent rotations | `sync/tests/sharing.rs` `concurrent_rotations_settle_on_one_key` |
| Key owners and owner statements | `crypto/src/tests.rs` `tests::kat_owners`; `crypto/src/owners.rs` `tests::round_trips_and_verifies`, `tests::tampering_and_junk_are_refused`; `sync/tests/sharing.rs` `key_owners_follow_roles_and_statements_cant_be_replayed` |
| Key grants: signature, history checked per epoch | `crypto/src/tests.rs` `tests::kat_key_grant`; `crypto/tests/signed.rs` `key_grants_are_signed_by_their_issuer`, `a_new_member_gets_the_history_and_checks_every_epoch`; `sync/tests/sharing.rs` `an_invited_member_reads_the_history_and_edits` |
| Grants of at most 32 epochs | `sync/tests/hybrid.rs` `long_histories_are_granted_in_pieces` |
| Rotation on removal and revocation | `crypto/tests/e2e.rs` `removed_member_and_revoked_link_lose_access_to_new_epoch`; `sync/tests/sharing.rs` `a_removed_member_cannot_read_or_write_afterwards`, `offline_edits_made_before_a_rotation_are_resealed_not_leaked` |
| Hybrid wrap `0x02` | `crypto/src/tests.rs` `tests::kat_member_wrap_hybrid`; `crypto/tests/e2e.rs` `hybrid_member_wrap_round_trip_and_tamper`, `hybrid_member_wrap_needs_both_halves` |
| Who gets `0x02`; publishing my key; the switch | `sync/tests/hybrid.rs` `a_list_switches_once_everyone_reads_hybrid_wraps`, `a_new_list_starts_hybrid_once_im_ready`, `a_member_who_never_published_a_key_gets_classic_wraps`, `nobody_publishes_a_key_for_someone_else`, `no_personal_list_no_switch` |
| My devices in use, 30 days | `sync/tests/hybrid.rs` `my_old_device_holds_my_key_back_until_it_updates_or_goes_quiet`, `a_device_quiet_for_thirty_days_no_longer_holds_the_switch` |
| A device last seen exactly 720 hours ago still counts | *untested* |
| Members wrap to links with `0x01`; a list with a live link stays classic | *untested* |
| Snapshot wraps follow the grant rule and never carry a classic wrap of a hybrid key | `sync/tests/hybrid.rs` `a_snapshot_of_a_hybrid_key_wraps_it_hybrid` |
| Link keys and link wraps | `crypto/src/tests.rs` `tests::kat_link_wrap`, `tests::kat_link_wrap_hybrid`; `crypto/tests/e2e.rs` `link_wrap_round_trip_tamper_and_binding`, `hybrid_link_wrap_round_trip_tamper_and_binding` |
| The share URL | `crypto/tests/e2e.rs` `share_url_round_trip_and_rejection`, `fragment_round_trip`, `fragment_rejects_garbage` |
| The link id's UUID forms; one trailing `/`; nothing percent-decoded | vector `a-share-url-hyphenated-with-a-query-and-a-slash`, `a-share-url-with-a-braced-upper-case-id`, `a-share-url-with-a-urn-id`, `a-share-url-with-an-upper-case-urn-prefix-is-refused`, `a-share-url-with-a-percent-encoded-brace-is-refused`, `a-share-url-with-two-trailing-slashes-is-refused` |
| Lists hold no link secrets | `sync/tests/sharing.rs` `lists_never_hold_link_secrets` |
| A link dies with its creator's membership | `sync/tests/sharing.rs` `links_die_with_their_creators_membership` |
| Guest certificates; guests lose access on revocation | `crypto/src/tests.rs` `tests::kat_guest_certificate`; `crypto/tests/signed.rs` `guest_ops_are_attributed_to_their_link_and_rejected_after_revocation`, `a_guest_proves_link_possession_without_revealing_the_secret`; `sync/tests/sharing.rs` `guests_join_by_link_edit_tasks_and_lose_access_on_revocation` |
| Roles judged at log position, not by clock | `sync/tests/sharing.rs` `membership_follows_log_order_not_timestamps`, `an_editor_cannot_manage_members_even_by_forging`, `a_member_cannot_impersonate_another` |
| Viewers | `sync/tests/viewers.rs` `a_viewer_reads_the_history_and_holds_every_key`, `a_viewers_forged_changes_are_refused_at_their_log_position_on_every_device`, `a_viewer_writes_their_own_profile_and_keys_and_can_leave`, `an_editor_made_a_viewer_keeps_what_they_did_and_is_refused_after`; `client/tests/viewers.rs` `every_change_of_a_viewer_is_read_only_with_nothing_queued` |
| Task extension and unknown fields: whoever may edit tasks, guests too; list ones: owners and editors | *untested* |
| Comments by role | `sync/tests/comments.rs` `the_log_refuses_an_edit_by_anyone_but_the_author`, `authors_delete_their_own_and_owners_anyones`, `guests_comment_as_their_link` |
| A list keeps an owner | `sync/tests/sharing.rs` `the_last_owner_cannot_leave` |
| An owner leaves only once another owner holds the keys | `sync/tests/sharing.rs` `an_owner_can_leave_only_once_another_owner_has_the_keys`; `client/tests/sharing.rs` `an_owner_cant_strand_a_list` |
| Editors may leave | `sync/tests/sharing.rs` `editors_can_leave` |
| Contact links, link id and tag | `crypto/src/tests.rs` `tests::kat_contact_link_id`, `tests::kat_invite_tag`; `crypto/src/contact.rs` `tests::link_round_trip`, `tests::links_that_arent`, `tests::the_tag_names_everything` |
| Reading a contact link: after the last `#`, trimmed, nothing before it checked | vector `a-contact-link-is-read-after-its-last-hash-and-trimmed` |
| The sealed invite | `crypto/src/tests.rs` `tests::kat_sealed_invite`; `crypto/src/invite.rs` `tests::round_trip`, `tests::a_tampered_blob_doesnt_open`, `tests::only_the_invitee_opens_it_and_only_for_its_list`, `tests::the_inside_must_be_signed_by_the_inviter_it_names`, `tests::an_invite_for_someone_else_or_another_list_is_refused`, `tests::unusable_invitee_keys_are_refused` |
| The invite's kind byte | `crypto/src/invite.rs` `tests::the_kind_of_list_goes_along` |
| Control characters are `Cc` only | vector `the-sealer-turns-control-characters-into-spaces`, `the-sealer-turns-only-cc-into-spaces` |
| What doesn't fit is left out; list name rules | `crypto/src/invite.rs` `tests::what_doesnt_fit_is_left_out`, `tests::a_list_name_that_breaks_the_rule_doesnt_open`, `tests::the_sealer_cleans_the_list_name`, `tests::short_invites_share_one_size` |
| Invite id | `crypto/src/invite.rs` `tests::an_invite_id_names_one_sealed_invite` |
| Which invites show (tag or someone I know) | `sync/tests/invitations.rs` `an_invitation_names_the_list_the_inviter_and_the_link`, `an_invite_with_the_wrong_secret_is_ignored`, `a_stopped_link_never_matches`, `a_stranger_with_only_my_public_keys_is_ignored`, `the_relay_cannot_forge_an_invitation`, `a_link_that_arrives_later_matches_without_another_fetch` |
| Every listed invite is fetched once | `sync/tests/invitations.rs` `every_invite_is_fetched_once_with_or_without_a_live_link` |
| An invite goes out only to a current member | `sync/tests/invitations.rs` `someone_removed_before_the_invite_went_out_gets_none` |
| Devices skip invite entries | `sync/tests/invitations.rs` `an_invite_entry_changes_no_judged_state` |
| Accept and decline; the newer answer wins | `sync/tests/invitations.rs` `accepting_follows_the_list_on_all_my_devices`, `declining_on_one_device_clears_the_other`, `another_device_finishes_a_decline`, `the_later_answer_wins_on_all_my_devices`, `a_declined_invitation_naming_the_wrong_creator_is_let_go`, `a_declined_invitation_whose_key_does_not_open_is_let_go` |
| The invitation link | `sync/tests/invitations.rs` `the_invitation_link_still_works`, `a_declined_list_can_still_be_joined_by_its_link` |
| Reading an invitation link as a contact link is read | *untested* |
| People I know | `sync/tests/invitations.rs` `people_on_a_shared_list_know_each_other_both_ways`, `someone_i_know_invites_me_without_a_link_and_back`, `a_stranger_cannot_invite_me_without_a_tag`, `forgetting_someone_ignores_their_untagged_invitations_on_all_my_devices`, `people_are_remembered_after_we_share_nothing_any_more` |
| A removal by someone else is recorded | `sync/tests/invitations.rs` `a_list_i_was_removed_from_doesnt_come_back_on_a_new_device`, `a_device_that_missed_the_removal_records_it_on_its_next_round`, `joining_again_after_a_removal_is_kept` |
| A leave is recorded and kept | `sync/tests/invitations.rs` `a_list_i_left_doesnt_come_back_on_a_new_device`, `catching_up_doesnt_undo_a_leave_from_another_device` |
| The creator leaving their own list, and coming back | `client/tests/leaving.rs` `the_creator_leaves_as_an_owner`, `the_creator_leaves_as_a_viewer`, `the_creator_left_on_another_device`, `the_creator_added_back_after_leaving_sees_the_list_again` |
| Recovery key, pin and move layouts | `crypto/src/tests.rs` `tests::kat_recovery_key_pin_and_move`; `crypto/src/moved.rs` `tests::a_pin_verifies_and_round_trips`, `tests::a_pin_needs_both_keys`, `tests::a_move_verifies_only_against_the_old_recovery_key`, `tests::an_identity_cant_move_to_itself` |
| Judging a move against the pinned key; first pin, first move | `sync/tests/moves.rs` `a_move_swaps_me_in_everywhere_and_shuts_the_lost_phone_out`, `a_move_not_signed_by_the_pinned_recovery_key_changes_nothing`, `a_pin_is_first_come_in_each_list`, `the_first_move_counts`, `a_move_after_being_removed_leaves_the_new_identity_removed` |
| A move waits until no list is stranded | `sync/tests/moves.rs` `a_move_waits_for_a_list_of_mine_this_device_couldnt_read`; `client/tests/moves.rs` `a_move_through_the_api_shuts_the_lost_phone_out` |
| A moved identity can't add itself back | *untested* |
| A move to itself compares user ids; `new_recovery` isn't checked | `crypto/src/moved.rs` `tests::an_identity_cant_move_to_itself` (the same identity only); otherwise *untested* |
| Combining takes the first `k` parts, and no other choice | vector `more-than-k-parts-the-first-k-count`, `a-wrong-part-among-the-first-k-is-refused` |
| Shamir over GF(2⁸); parts and thresholds | `crypto/src/helpers.rs` `tests::gf_known_answers`, `tests::thresholds`, `tests::split_known_answer`, `tests::every_k_of_n_rebuilds_the_secret_and_fewer_dont`, `tests::splits_dont_mix`, `tests::duplicates_and_bad_numbers_are_refused`, `tests::a_mixed_bag_finds_the_split_that_is_whole` |
| The help link (its reading rule too), the five words, the sealed part | `crypto/src/helpers.rs` `tests::links_that_arent`, `tests::both_sides_show_the_same_words`, `tests::words_known_answer`, `tests::a_part_travels_sealed_to_the_request`, `tests::sealed_known_answer` |
| What each kind of list holds | `sync/tests/vault.rs` `a_vault_holds_documents_and_nothing_else`; `sync/tests/helpers.rs` `a_helper_list_holds_its_part_and_nothing_else`; a list of an unknown kind *untested* |
| Helper lists: one part, own part only, `HelpSent` by a viewer, nothing else | `sync/tests/helpers.rs` `each_helper_list_holds_one_part_and_shows_nowhere`, `a_helper_writes_only_that_they_sent_their_part`, `a_helper_list_holds_its_part_and_nothing_else`, `dropping_a_helper_deletes_their_list_and_splits_again`, `helpers_are_two_to_five_people_i_know_and_need_my_secret` |
| Recovering with helpers; parts of someone else | `client/tests/helpers.rs` `two_helpers_bring_me_back_and_my_old_device_hears_of_it`, `parts_of_someone_else_stop_the_recovery`, `dropping_a_helper_deletes_their_list_and_old_parts_dont_mix_with_new` |

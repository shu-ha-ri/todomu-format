# 4. The log

A list is a log. Every change to it, every key, every invitation and
every snapshot is one entry, appended at the end. The relay keeps the log
and serves it in the same order to everyone. Each device reads it from
the start and judges each entry against what came before it
(ADR 0007). Since everyone judges the same entries in the same order by
the same rules, every device that can read the log reaches the same
verdicts and the same state.

This section says how entries are framed, how ops are sealed and signed,
who the key owners are, how each entry is judged, how devices notice a
relay that shows different logs to different people, and how snapshots
let a log start part-way through.

What goes inside an op is in [3. Ops](3-ops.md). How keys are made,
wrapped and announced, and who may write what, is in
[5. Keys and people](5-keys.md). How the relay takes and serves entries
is in [6. The relay](6-relay.md).

## 4.1 Overview

- **Positions.** Each entry has a position: 0 for the first entry ever
  appended, then one more each time. Positions never change. When the
  relay drops old entries (4.8), the ones it keeps keep their positions.
- **Three layers.** The relay stores each entry with a receive stamp
  (4.2). Inside the stamp is the log entry, a small framing the relay can
  read (4.3). Inside an op entry is the sealed envelope, which only
  people with the list's key can open (4.4).
- **Verdicts.** Judging an entry gives one of:
  - **accepted**: it changes the judged state;
  - **refused**, with a reason (4.6.9): it changes nothing;
  - **skipped**: the reader can't judge it yet, because it lacks a key.
    It is judged once the key arrives (4.6.8);
  - **ignored**: an invite (4.3.6), which isn't for the list.
- **The judged state** is everything a reader knows after judging the
  log up to a position: the key epochs and who holds them, the key
  owners, the membership, and the tasks and other records.

Names: the log entry is `LogEntry` and the stamped entry `Received`
(`todomu_sync::log`). Judging is `ListState` (`todomu_sync::list_state`).
A refusal is a `Rejection` with a `RejectReason`.

## 4.2 Stored entries and receive stamps

The relay stores each entry as it was uploaded, prefixed with the hour it
arrived (ADR 0012). It serves it exactly so.

| offset | length | field |
|---|---|---|
| 0 | 1 | stamp version = `0x01` (`RECEIVED_V1`) |
| 1 | 4 | `hour`: hours since the Unix epoch by the relay's clock, `u32` big-endian (`floor(ms / 3 600 000)`) |
| 5 | rest | the log entry (4.3), as uploaded |

- A reader MUST refuse to read a stored entry that is empty
  (`Malformed`), whose first byte isn't `0x01` (`UnsupportedVersion`),
  or that is shorter than 5 bytes (`Malformed`). It checks in that
  order: `02 00` is `UnsupportedVersion(2)`. See 4.3.8 for what happens
  then.
- **The cap.** Before judging an op, a reader MUST cap its clock:

  ```text
  latest_ms   = (hour + 1) × 3 600 000 + 600 000
  hlc.wall_ms = min(hlc.wall_ms, latest_ms)
  ```

  That is the end of the hour it arrived plus 10 minutes
  (`PIN_GRACE_MS`). The capped clock is the op's clock from then on, for
  merging and for everything else ([2. IDs, clocks and
  merging](2-merge.md)). So a clock set far ahead wins for at most about
  70 minutes after the relay received the op.
- The stamp is not signed. The relay can make an op older, never newer.
  It could do as much by holding the op back.
- The stamp is part of the bytes the log's chain covers (4.7.1).

## 4.3 Log entries

A log entry is the framing the relay reads. It is:

```text
entry = 0x01 ‖ postcard(kind)
```

`0x01` is `ENTRY_ENCODING_V1`. The rest is
[postcard](https://postcard.jamesmunns.com/wire-format) 1.x, a
compact serde format.

### 4.3.1 Postcard in brief

The entry is postcard, as in the README's [Postcard](README.md#conventions)
convention, varints included. On top of that:

- `UserId` is a fixed-size array: its 32 bytes, no length.
  `ShareLinkId` and `DeviceId` are UUIDs: `0x10 ‖ 16 bytes`.
- A reader MUST ignore bytes after the end of the entry. Fields added
  later are appended at the end, so an older reader reads past them.
- Because of those bytes, and of longer varints, a reader can't
  re-encode what it decoded and get the same bytes.
  Where bytes matter (the chain, 4.7.1), it MUST keep the bytes as
  served.

### 4.3.2 Kinds of entry

| tag | kind | holds | judged in |
|---|---|---|---|
| 0 | `Op` | a sealed op envelope | 4.6.7 |
| 0 + `0xFE` | `Snapshot` | a snapshot (an `Op` whose blob starts with `0xFE`) | 4.8 |
| 1 | `KeyEpoch` | a key announcement and the new key, wrapped | 4.6.3 |
| 2 | `KeyGrant` | older keys for someone added later | 4.6.4 |
| 3 | `Owners` | an owner statement | 4.6.5 |
| 4 | `Invite` | an invitation sealed to one person | 4.6.6 |
| 5 | `Moved` | a move to a new identity | 4.6.6 |

Tags never move. A new kind of entry gets the next tag.

### 4.3.3 Op (tag 0)

```text
entry = 0x01 ‖ 0x00 ‖ varint(len) ‖ blob
```

`blob` is a sealed op envelope (4.4). Its first byte is the sealed blob's
version, `0x01`.

**Snapshots ride as ops.** A snapshot entry is an `Op` whose blob starts
with `0xFE` (`SNAPSHOT_MARK`):

```text
entry = 0x01 ‖ 0x00 ‖ varint(1 + len) ‖ 0xFE ‖ snapshot
```

A reader MUST read an `Op` whose blob starts with `0xFE` as a snapshot
(4.8), never as an op. No sealed blob starts with `0xFE`: their versions
count up from `0x01`. An app from before snapshots reads one as an op
with a sealed-blob version it doesn't know, and refuses it, which changes
nothing.

Example: a snapshot of the three bytes `07 07 07` is the entry
`01 00 04 fe 07 07 07`.

### 4.3.4 KeyEpoch (tag 1)

| field | type |
|---|---|
| `announcement` | bytes: a signed key announcement ([5. Keys and people](5-keys.md)) |
| `member_wraps` | sequence of (`UserId`, bytes): the new key wrapped for each member |
| `link_wraps` | sequence of (`ShareLinkId`, bytes): the new key wrapped for each live share link |

The wraps are member or link wraps ([5. Keys and people](5-keys.md)).
They are not part of what is signed: a wrap only counts if the key in it
matches the announcement's commitment (4.6.2).

### 4.3.5 KeyGrant (tag 2)

| field | type |
|---|---|
| `to` | enum: tag 0 ‖ `UserId` (a member), or tag 1 ‖ `ShareLinkId` (a link) |
| `wraps` | sequence of (varint `u32` epoch, bytes wrap) |
| `signer_sign` | `[u8; 32]`: the signer's Ed25519 key |
| `signer_agree` | `[u8; 32]`: the signer's X25519 key |
| `signature` | bytes, exactly 64 long |

A `signature` of any other length makes the entry undecodable (4.3.8).
What the signature covers is in [5. Keys and people](5-keys.md)
(`todomu/v1/key-grant\0`). The signer is the user whose `UserId` the two
keys give.

### 4.3.6 Owners, Invite and Moved (tags 3, 4, 5)

| tag | fields |
|---|---|
| 3 `Owners` | bytes: a signed owner statement (4.5.2) |
| 4 `Invite` | `to`: `UserId`; `sealed`: bytes, an invitation sealed to `to` ([5. Keys and people](5-keys.md), ADR 0022) |
| 5 `Moved` | bytes: a signed move ([5. Keys and people](5-keys.md), ADR 0025) |

An invite is for one person's devices before they follow the list.
Devices judging the log ignore it. Only the relay appends a `Moved`
entry, after checking it; it puts one in every list the old identity can
still read.

### 4.3.7 Who writes which entry

| entry | written by | the relay takes it |
|---|---|---|
| `Op` | members and guests on a live link; roles say which changes ([5. Keys and people](5-keys.md)) | from anyone with access |
| `KeyEpoch` | a key owner; the genesis by the list's creator | from anyone with access; it counts only a key owner's own, next epoch |
| `KeyGrant`, `Owners` | a key owner | the same |
| `Invite` | a key owner, for a member who holds the current key | only so |
| `Moved` | the relay only | never from a device |
| `Snapshot` | a key owner's device (4.8.3) | only from that key owner, alone, at the log's end |

The relay's side is in [6. The relay](6-relay.md).

### 4.3.8 Entries a reader can't decode

If a stored entry's stamp version isn't `0x01`, its entry version isn't
`0x01`, its tag is one the reader doesn't know, or its fields don't
decode, the reader MUST NOT read that entry or anything after it in that
list. It MUST NOT skip it either: every later verdict depends on it. It
reports the problem for that list (`ListProblem::Malformed { position }`)
and goes on with its other lists.

The core drops the whole page of entries the relay served with it, so it
also doesn't read entries before it in that page. It stays at the start
of the page until an update lets it decode the entry.

### 4.3.9 Sizes

- **What the relay takes.** An entry of up to 256 KiB as uploaded; a
  lone snapshot up to 16 MiB (4.8.3). A larger entry is refused with
  `TooLarge`, and with it the whole append
  ([6.11 Limits](6-relay.md#611-limits)). Relays from before ADR 0030
  took 64 KiB.
- **What a writer uploads.** A writer SHOULD keep every `Op` and
  `KeyGrant` entry within 64 KiB, so that older relays take it too. It
  MUST NOT upload an entry over 256 KiB, or a snapshot over 16 MiB.
- **Where the reference keeps to 64 KiB.** Only where it sizes things
  itself. An attachment's limits ([1.10](1-model.md)) are chosen so the
  largest attachment op, written by a guest, fits 64 KiB. A key grant
  holds at most 32 epochs, about 38 KB in hybrid wraps
  ([5.4](5-keys.md)). A key epoch entry holds a wrap for every member
  and link, about 1.2 KB each in hybrid wraps, so 256 KiB is a rotation
  for about 210 of them. The core doesn't check any other op's size: a
  long title or long notes make a larger entry.
- **A larger entry.** The core doesn't check an entry's size before it
  writes it. If the relay refuses the append with `TooLarge`, the core
  keeps the entries, reports the list (`ListProblem::Refused`), and
  sends the same append again next round. Until it goes in, nothing
  later of that list goes up; the other lists sync on.

## 4.4 The sealed envelope

An op is signed by its author, then sealed under the list's key. The
signature sits inside the encryption: members can tell who wrote each op,
and the relay can't.

```text
blob  = seal(list key, list_id, "todomu/v1/list-log-op", inner)
inner = 0x01 ‖ author ‖ signature(64) ‖ payload
```

`payload` is the op, in one of the encodings of [3. Ops](3-ops.md), with
the author's head (4.7.2).

### 4.4.1 The sealed blob

XChaCha20-Poly1305 with a fresh random 24-byte nonce for each blob.

| offset | length | field |
|---|---|---|
| 0 | 1 | version = `0x01` (`SEALED_V1`) |
| 1 | 4 | key epoch, `u32` big-endian |
| 5 | 24 | nonce |
| 29 | p + 16 | ciphertext of the padded plaintext (p bytes) ‖ Poly1305 tag |

The associated data is not stored:

```text
AAD = "todomu/v1/item" ‖ 0x01 ‖ list_id(16) ‖ epoch(4, big-endian) ‖ context
```

`list_id` is the list's 16 UUID bytes. Everything before `context` has a
fixed length, so the AAD is unambiguous. `context` is:

| what | `context` |
|---|---|
| an op in a list's log | `"todomu/v1/list-log-op"` (`OP_CONTEXT`) |
| a snapshot's sealed state (4.8.2) | `"todomu/v1/list-snapshot"` (`SNAPSHOT_CONTEXT`) |

So a blob can't be moved to another list, another epoch or another use.

**Opening.** A reader:

1. MUST refuse an empty blob (`Malformed`), one whose first byte isn't
   `0x01` (`UnsupportedVersion`), and one shorter than 5 bytes
   (`Malformed`). Bytes 1–4 are the epoch. They aren't authenticated
   until the blob is opened.
2. MUST refuse a blob shorter than 45 bytes (`Malformed`).
3. Takes the key for that epoch (`UnknownEpoch` if it has none).
4. Opens the ciphertext with that key, the nonce and the AAD. Any
   failure is `DecryptionFailed`, and says nothing about why.
5. Strips the padding (4.4.2).

### 4.4.2 Padding

Before sealing, the plaintext is padded so that sizes say little about
what's inside (ISO/IEC 7816-4, to a Padmé length):

```text
padded = plaintext ‖ 0x80 ‖ 0x00 × (L − len(plaintext) − 1)
L      = padded_len(len(plaintext) + 1)

padded_len(n) = 256                           if n ≤ 256
              = (n + mask) & ~mask            otherwise, where
                  e    = floor(log2(n))
                  s    = floor(log2(e)) + 1
                  mask = 2^(e − s) − 1
```

Examples: `padded_len(257) = 272`, `padded_len(513) = 544`,
`padded_len(1000) = 1024`. Every plaintext up to 255 bytes pads to 256,
so most ops are exactly 29 + 256 + 16 = 301 bytes.

To strip it, a reader finds the last byte that isn't `0x00`. It MUST be
`0x80` (else `Malformed`, also when every byte is `0x00`); the plaintext
is everything before it. A reader MUST NOT check that the padded length
is the one `padded_len` gives.

### 4.4.3 The signed inner envelope

| offset | length | field |
|---|---|---|
| 0 | 1 | envelope version = `0x01` (`ENVELOPE_V1`) |
| 1 | 33 or 113 | `author` |
| … | 64 | Ed25519 `signature` |
| … | rest | `payload` |

`author` is one of:

| kind | bytes | length |
|---|---|---|
| member | `0x01` ‖ `user_id(32)` | 33 |
| guest | `0x02` ‖ `link_id(16)` ‖ `guest_key(32)` ‖ `guest_cert_sig(64)` | 113 |

The signature is over:

```text
"todomu/v1/op\0" ‖ list_id(16) ‖ epoch(4, BE) ‖ len(context)(4, BE) ‖ context
  ‖ author ‖ payload
```

`epoch` is the epoch in the blob's header. `author` is the bytes above,
exactly. The payload comes last, so the message is unambiguous.

**Who signs.**

- **A member** signs with their identity's Ed25519 key, the `sign` half
  of their `PublicIdentity`. All of one person's devices hold the same
  identity (ADR 0017), so there are no per-device signing keys. The
  device that wrote an op is named only in the op's clock
  ([2. IDs, clocks and merging](2-merge.md)), which the signature covers.
- **A guest** signs with the key their browser made for itself,
  `guest_key`. `guest_cert_sig` certifies it: the share link's auth key
  signed `"todomu/v1/guest-cert\0" ‖ list_id(16) ‖ link_id(16) ‖
  guest_key(32)`. How a link's keys come from its secret is in
  [5. Keys and people](5-keys.md).

Every signature in this section is checked strictly, exactly as
[5.1](5-keys.md#51-primitives) says (ed25519-dalek's `verify_strict`):

- The public key and `R` decode as ed25519-dalek decodes points, which
  is laxer than RFC 8032: `y` is taken modulo `p`, so a key whose `y` is
  `p` or more decodes. Neither may be of small order.
- `S` MUST be below the group order `ℓ`.
- `k` is hashed over the 32 bytes of `R` and of the key as given.
- The canonical encoding of `[S]B − [k]A` MUST equal the 32 bytes of `R`
  as given. So a signature whose `R` isn't canonically encoded never
  verifies, while a key that isn't canonically encoded may.

Anything else is `BadSignature`. A reader MUST decode keys this way,
also where it checks a key on its own, as in a member record
([5.1](5-keys.md#51-primitives)): one that decodes as RFC 8032 does
refuses keys the reference accepts.

Only the signer's Ed25519 key is checked, and only by the signature
check: a key that doesn't decode or is of small order fails it as
`BadSignature`. The signer's X25519 key in an announcement, a grant, an
owner statement or a snapshot head isn't checked at all; it only goes
into the signer's `UserId`. A move checks both keys of both identities
(4.6.9).

**Opening the inner envelope.** After the blob is opened (4.4.1), a
reader, in this order:

1. Refuses an empty plaintext (`Malformed`), and a version other than
   `0x01` (`UnsupportedVersion`).
2. Reads the author kind. Any other than `0x01` or `0x02` is `Malformed`.
   Too few bytes for the author or the signature is `Malformed`.
3. Finds the signer in the list's **signer directory**, built from the
   judged state just before the op:
   - members: every member whose record's keys give their `UserId`.
     Before the list's create op is accepted, the genesis signer is the
     only member;
   - links: every link that isn't revoked and whose creator is still a
     member. Its auth key is the record's `auth_key`.

   A member or link not in the directory is `UnknownSigner`. For a
   member, the reader then checks that the keys the directory gives give
   the author's `UserId`, and refuses the op as `BadSignature` if they
   don't. The directory a judging reader builds never holds such keys,
   so in a judged log an author whose record's keys don't give their
   `UserId` is `UnknownSigner`. The check matters to a reader that
   opens envelopes against a directory given to it (vector
   `envelope-wrong-signer-keys`).
4. For a guest, checks `guest_cert_sig` with the link's auth key
   (`BadSignature`).
5. Checks the signature with the member's `sign` key, or with
   `guest_key` (`BadSignature`).
6. The rest is the payload.

### 4.4.4 Example

The crypto crate's test inputs: identity seed `00 01 … 1f`, list id
`11111111111141119111111111111111`, epoch 7 with the key `22` × 32, nonce
`33` × 24, context `todomu/v1/list-log-op`, payload `"hello"` (not a real
op). These are test values, not anyone's keys. Sealed as a member, the
301-byte blob is:

```text
0100000007333333333333333333333333333333333333333333333333 93fbce
f14726116a2876b170a5cbb71ff015717f3d0852ac930b116ad9abaa42a372b0
fa410addb397a886e7c55fcc6f29334b62891608300511f4f37a85c11e163b5a
eab44eddc43739f73dd51fe15084076a7298fca71fff347cb8cce30afdf46a2c
9d9a70a0510ac876757ec978f8747a536747f084bdd9f87a7b5a4768c3766918
e74cd641349aeae9660db054a707c7330836f0e3cbb86ce3f830de7b28208832
14935bed862ee554457a2f21ca111bcdc3eaf1a1194d3eb9befb8e8d6bf1701a
a2dafdeb5d72f91da422e512327a9f1328ce87e5741b242f6c0f903a302e96f5
257384d2b06825cade68dc857ce20af0e4af04cd287d55f6d5385edd622b7c01
8c321217330dad97f8fdba33aa
```

It opens to the member
`ea9c82e274ec886eb8dbfb2d1c38dd75707660f60c1d9fdaff6db72b342b542a`,
epoch 7, payload `68656c6c6f`. Opened with any other context, it fails.

## 4.5 Key owners

Roles live inside encrypted ops, which the relay can't read. So **key
owners**, who may rotate keys, grant history, change the key owners and
write snapshots, are tracked from framing the relay can read (ADR 0012).
The relay and every device build the set the same way, in log order:

| accepted entry | key owners after it |
|---|---|
| the genesis | the creator alone |
| a rotation (a later `KeyEpoch`) by a key owner | the key owners it names as recipients; if that leaves none, its signer alone |
| an owner statement by a key owner, the next number | exactly the owners it names |
| a move of a key owner from `old` to `new` | `old` replaced by `new` |
| anything else | unchanged |

An entry that is refused changes nothing here. "Recipients" are the
`UserId`s the announcement lists, not the wraps.

Devices take key owners only from this table, never from the roles. The
apps keep the two in step: when the members with the owner role differ
from the key owners, a key owner's device writes the next owner statement
([5. Keys and people](5-keys.md)).

The relay counts a key entry only if the account uploading it is its
signer. Devices can't see who uploaded an entry, and don't check that.

### 4.5.1 Statement numbers

Owner statements are numbered. The first is 1. Each one accepted MUST be
exactly one more than the last accepted one (the count wraps at
2³²). A replayed statement, or the loser of two written at once, is
refused.

### 4.5.2 The owner statement

| offset | length | field |
|---|---|---|
| 0 | 1 | version = `0x01` (`OWNERS_V1`) |
| 1 | 16 | `list_id` |
| 17 | 4 | `version`: the statement's number, `u32` big-endian |
| 21 | 32 | signer's `sign` key |
| 53 | 32 | signer's `agree` key |
| 85 | 4 | `n`, `u32` big-endian |
| 89 | 32·n | the owners' `UserId`s |
| 89 + 32·n | 64 | signature over `"todomu/v1/owners\0"` ‖ bytes 0 to 89 + 32·n |

A reader MUST refuse a statement (`BadOwners`) whose version byte isn't
`0x01`, that is too short, that has bytes after the signature, whose `n`
is more than its length divided by 32, whose owners are empty or not in
strictly ascending byte order, or whose signature doesn't check out.

## 4.6 Judging the log

### 4.6.1 What a reader starts with

- **The list id.**
- **The expected creator**: the `UserId` that the invitation, the share
  link or the reader's own personal list names as the list's creator.
  For a list the reader finds in the relay's listing
  ([6.5](6-relay.md#listing-my-lists)) and follows without any of
  those, it is the creator the listing gives, and the reader MUST follow
  it only if that is me, or an identity that moved to me (a move
  statement from `GET /v1/moved` that names me as the new identity and
  that my identity signed, [5.12](5-keys.md)). A reader MUST know the
  expected creator before it judges anything. A log whose genesis
  someone else signed is refused, so the relay can't pass off a list of
  its own.
- **Who it is**: a member's identity, or a guest's link secret and
  guest key. That decides which wraps it can open.
- **Where its log starts**: position 0, or a snapshot (4.8.5). A device
  may also start at a checkpoint of its own (4.8.7).

It then judges every entry from there, in order.

### 4.6.2 Keys

A reader collects every key addressed to it anywhere in the log it has,
before judging:

- from each `KeyEpoch` whose announcement parses, verifies and names this
  list: its own wrap, unwrapped for that announcement's epoch, kept only
  if it matches the announcement's commitment;
- from each `KeyGrant` to it: each wrap, unwrapped for the epoch beside
  it;
- from the snapshot its log starts at: its own wrap, for the snapshot's
  epoch;
- from a snapshot's sealed state, once opened: every epoch's key.

These are candidates. A candidate becomes the key of epoch `e` only once
epoch `e`'s announcement is accepted (4.6.3) and commits to it. A reader
MUST NOT use any other key. It doesn't matter whether the grant that
carried a key was accepted: the commitment decides.

Because keys are collected from the whole log first, a key that arrives
later in the log can open an op before it. When a new key arrives later,
the reader judges again (4.6.8). Either way the verdicts are the same as
if every key had been there from the start.

How keys are wrapped, and the commitment, are in
[5. Keys and people](5-keys.md).

### 4.6.3 KeyEpoch

In this order:

1. The announcement MUST parse and its signature MUST check out
   ([5. Keys and people](5-keys.md)). Else `BadAnnouncement`.
2. It MUST name this list. Else `WrongList`.
3. **If no genesis has been accepted yet**, this is the genesis. It MUST
   be at position 0, for epoch 0, with the reason "list created" (`1`),
   signed by the expected creator. Else `BadGenesis`. Once accepted, its
   signer is the genesis signer and the only key owner.
4. **Otherwise** it is a rotation:
   - its epoch MUST be the number of epochs accepted so far (the next
     one). Else `EpochOutOfOrder { expected, got }`. The loser of two
     rotations written at once, and a rotation uploaded twice, end here;
   - its signer MUST be a key owner. Else `UnauthorisedAnnouncement`.

   The key owners change as in 4.5. The reason isn't checked.
5. Accepted: the epoch's holders are the recipients and links the
   announcement names. The highest accepted epoch is the **current
   epoch**.

### 4.6.4 KeyGrant

1. A genesis MUST have been accepted. Else `NoGenesis`.
2. The grant's signature MUST check out ([5. Keys and
   people](5-keys.md)). Else `BadGrant`.
3. Its signer MUST be a key owner. Else `UnauthorisedGrant`.
4. Accepted: for each wrap whose epoch has been accepted, the grantee
   now holds that epoch. Wraps for other epochs are ignored.

The holders are what key upkeep goes by ([5. Keys and
people](5-keys.md)). They don't decide who may write.

### 4.6.5 Owners

1. A genesis MUST have been accepted. Else `NoGenesis`.
2. The statement MUST parse and verify (4.5.2). Else `BadOwners`.
3. It MUST name this list. Else `WrongList`.
4. Its signer MUST be a key owner. Else `UnauthorisedOwners`.
5. Its number MUST be the next one (4.5.1). Else
   `OwnersOutOfOrder { expected, got }`.
6. Accepted: its owners are the key owners.

### 4.6.6 Invite and Moved

**Invite.** Ignored. It changes nothing in the judged state.

**Moved.**

1. A genesis MUST have been accepted. Else `NoGenesis`.
2. The move MUST parse. Else `BadMove`.
3. If the log starts at a snapshot whose state the reader can't open
   yet, the move is skipped (4.6.8): the recovery keys are in that state.
4. The old identity MUST NOT have moved before in this log. Else
   `MovedAlready`: the first move counts.
5. This log MUST hold a recovery key for the old identity. Else
   `UnpinnedMove`.
6. The move MUST check out against that key, in this order: the old
   and the new identity's keys are valid (an Ed25519 key that decodes
   and isn't of small order, an X25519 key that gives a contributory
   shared secret, as in [5.1](5-keys.md#51-primitives)), and the new
   identity isn't the old one, else `BadMove(Malformed)`; then the
   recovery key's signature and the new identity's signature, else
   `BadMove(BadSignature)`.
7. Accepted: the membership moves to the new identity, and so do the key
   owners (4.5).

The move's format, pinned recovery keys and what a move does to the
membership are in [5. Keys and people](5-keys.md).

### 4.6.7 Op

In this order:

1. A genesis MUST have been accepted. Else `NoGenesis`.
2. If the log starts at a snapshot whose state the reader can't open
   yet, the op is skipped (4.6.8): who may write is in that state.
3. Read the blob's version and epoch (4.4.1, step 1). A failure is
   `BadEnvelope`.
4. If the epoch is above the current epoch: `UnknownEpoch`. Its author
   saw a rotation this log doesn't have (4.7.3).
5. If the epoch is below the current epoch: `StaleEpoch { epoch,
   current }`. Whoever the rotation removed could read it. The author's
   device seals it again under the current key and uploads it again.
6. If the reader doesn't hold the current epoch's key: skipped (4.6.8).
7. Open the blob (4.4.1) and the inner envelope (4.4.3) with the signer
   directory. Any failure is `BadEnvelope`, with the reason given there.
8. Decode the payload as an op and its head ([3. Ops](3-ops.md)). A
   failure is `Decode`.
9. Check the head for evidence of a fork (4.7.3). This never changes the
   verdict.
10. Cap the op's clock by its receive stamp (4.2).
11. The author's role MUST allow the change, judged against the state
    just before the op ([5. Keys and people](5-keys.md); what each op
    holds is in [3. Ops](3-ops.md) and [1. The data model](1-model.md)).
    Else `NotPermitted`.
12. Accepted: the op is merged into the state
    ([2. IDs, clocks and merging](2-merge.md)), and the membership is
    updated in log order.

Membership is resolved in log order, not by clock: who may write the
next op depends only on the ops accepted before it.

### 4.6.8 Skipped entries and late keys

An entry is skipped, not refused, when the reader can't judge it for want
of a key: an op under the current epoch whose key it doesn't hold, and an
op or a move after a snapshot it can't open (4.8.5). A skipped entry
changes nothing yet.

When the reader gets a key it didn't have, and it skipped something, it
MUST judge its whole log again, from where its log starts, with every key
it holds. The result is the same as if the key had been there all along.

A reader has **read everything** when a genesis has been accepted (at
position 0, or in the key history of the snapshot its log starts at),
it skipped nothing, and it holds every accepted epoch's key. A reader
with no accepted genesis hasn't, though it skipped nothing.

### 4.6.9 Every reason an entry is refused

A refused entry changes nothing. The reader goes on with the next one.

A reason that carries an error (`BadAnnouncement`, `BadGrant`,
`BadOwners`, `BadEnvelope`, `BadMove`, `Decode`) carries the one parsing
or checking gave: bytes whose first byte isn't `0x01` are
`UnsupportedVersion`, other bytes that don't parse `Malformed`, a
signature that doesn't check out `BadSignature`. `Decode` carries the
op's decoding error ([3. Ops](3-ops.md)): `UnsupportedVersion` for an
op encoding the reader doesn't know, `Critical` for a field it must
know and doesn't, else `Malformed`. A runner of the test vectors
compares that name too, as in `Decode(Malformed)`.

Where a check is about the signer's keys, or a list's order, the error
is:

| what fails | reason |
|---|---|
| an announcement's, a grant's or an owner statement's signer `sign` key doesn't decode or is of small order | `BadAnnouncement(BadSignature)`, `BadGrant(BadSignature)`, `BadOwners(BadSignature)` |
| the same for a snapshot head's writer | `BadSnapshot("bad snapshot signature")` |
| an op author's `sign` key, a guest's `guest_key` or a link's auth key doesn't decode or is of small order | `BadEnvelope(BadSignature)` |
| any signer's X25519 key, other than in a move | nothing: it isn't checked (4.4.3) |
| a move's old or new identity has a key that isn't valid, or the new identity is the old one | `BadMove(Malformed)` |
| an announcement's recipients or links aren't in strictly ascending order | `BadAnnouncement(Malformed)` |
| an owner statement's owners are empty or not in strictly ascending order | `BadOwners(Malformed)` |

| reason | entry | when |
|---|---|---|
| `NoBase` | any but a snapshot | the reader's log starts past position 0 (it has nothing before), with no checkpoint of its own, and this first entry isn't a snapshot (4.8.5) |
| `NoGenesis` | `KeyGrant`, `Owners`, `Moved`, `Op`, a snapshot not at the start | no genesis accepted yet |
| `BadGenesis` | `KeyEpoch` | the first announcement isn't a valid genesis: not at position 0, not epoch 0, not "list created", or not signed by the expected creator |
| `BadAnnouncement(e)` | `KeyEpoch` | the announcement doesn't parse or verify |
| `WrongList` | `KeyEpoch`, `Owners` | it names another list |
| `EpochOutOfOrder { expected, got }` | `KeyEpoch` | not the next epoch |
| `UnauthorisedAnnouncement` | `KeyEpoch` | signer isn't a key owner |
| `BadGrant(e)` | `KeyGrant` | signature doesn't check out |
| `UnauthorisedGrant` | `KeyGrant` | signer isn't a key owner |
| `BadOwners(e)` | `Owners` | statement doesn't parse or verify |
| `UnauthorisedOwners` | `Owners` | signer isn't a key owner |
| `OwnersOutOfOrder { expected, got }` | `Owners` | not the next number |
| `UnknownEpoch(epoch)` | `Op` | sealed under an epoch above the current one |
| `StaleEpoch { epoch, current }` | `Op` | sealed under an epoch below the current one |
| `BadEnvelope(e)` | `Op` | the blob or envelope doesn't open, a signature fails, or the author isn't a member or live link |
| `Decode(e)` | `Op` | the payload isn't an op this reader can decode |
| `NotPermitted` | `Op` | the author's role doesn't allow the change |
| `BadMove(e)` | `Moved` | doesn't parse, or doesn't check out against the pinned key |
| `UnpinnedMove` | `Moved` | no recovery key pinned for the old identity |
| `MovedAlready` | `Moved` | the old identity already moved |
| `BadSnapshot(why)` | snapshot | see 4.8.4 and 4.8.5 |
| `UnauthorisedSnapshot` | snapshot | writer isn't a key owner |

If position 0 isn't a valid genesis, nothing in the log is ever accepted:
a later `KeyEpoch` isn't at position 0, and everything else needs a
genesis. That is meant. The relay can't make up a list's start.

### 4.6.10 Incomplete

A reader is **incomplete** when, since where its log starts, it refused
an op with `Decode`, or with `BadEnvelope(UnsupportedVersion)` (a sealed
blob or envelope of a version it doesn't know), or an op in a snapshot's
state didn't decode (4.8.5). A newer app may have written those: what the
reader judged lacks them.

An incomplete reader MUST NOT write a snapshot, and SHOULD NOT take a
checkpoint, until it judges the log again (after an update) and is no
longer incomplete. Else what it couldn't read would be lost for good.

Because of this, a member can keep a list from compacting by posting ops
nobody can decode. The relay's caps still hold ([6. The relay](6-relay.md)).

## 4.7 Chains and heads

The relay can't read or forge entries, but it chooses which entries each
device is shown. It could roll a log back, show two devices different
logs (a fork), or leave an entry out for one device (also a fork). Devices
notice by hashing their copy of the log into a chain, and by putting
their head into every op they seal (ADR 0028).

### 4.7.1 The chain

```text
chain before position 0 = SHA-256("todomu/v1/log-chain\0" ‖ list_id(16))
chain_n                 = SHA-256("todomu/v1/log-chain\0" ‖ chain_{n-1} ‖ u64be(n) ‖ bytes_n)
```

- `bytes_n` are the stored entry at position `n` exactly as the relay
  served it, stamp included (4.2). A reader MUST keep those bytes, also
  after a restart, where they differ from what it would encode (4.3.1).
- A **head** is `(len, hash)`: `len` entries read, and `hash` =
  `chain_{len-1}`, or the chain before position 0 when `len` is 0
  (`LogHead`).
- Two devices whose heads differ at the same `len` were shown different
  logs.
- A reader whose log starts at a snapshot or a checkpoint at position `p`
  takes the head `(p, chain)` from it and chains on from there.
- The relay neither stores nor serves the chain. A chain from the relay
  would prove nothing.

**Example** (`log::tests::kat_log_chain`). List id
`11111111111141119111111111111111`.

| | bytes | head |
|---|---|---|
| start | | `(0, 4bf327e028f8a0847c7144b89f97cd3df61d07b4f54140b676587502e22623d3)` |
| position 0: hour 0, an `Op` with blob `616263` | `01 00000000 01 00 03 616263` | `(1, 3430cdb431d84398e1fba1595e22441f44e7d9f72622f04818ab6dce838ec759)` |
| position 1: hour 7, `Owners` with bytes `2a09` | `01 00000007 01 03 02 2a09` | `(2, 17b6d0d78bd701a00121494a20560b5ae385bd7cf874a3f69129114a6be90943)` |

### 4.7.2 Heads in ops

Every op a device seals SHOULD carry its head at the time of sealing:
how much of the list's log it had read, and the chain over it. It goes in
the payload, so it is signed and sealed with the op. The relay can't read
it, so it can't tailor what it shows each device to the heads in flight.

| op encoding | the head |
|---|---|
| `0x01` | after the op's postcard: postcard `Option<(u64, [u8; 32])>`, that is `0x00` for none, or `0x01` ‖ varint(`len`) ‖ `hash`(32). A reader MUST ignore a head that doesn't parse: the op still counts |
| `0x02` | key 5 of the op's map: the CBOR array `[len, h'hash']` ([3. Ops](3-ops.md)). A head that doesn't parse makes the op undecodable |

Apps from before heads read `0x01` ops and never look at the bytes after
them.

**Head ops.** When there is no edit to carry a head, a device writes a
**head op**: an `UpdateList` with no fields ([3. Ops](3-ops.md)). It
changes nothing, and anyone in the list may write it, guests and viewers
too. A device SHOULD write one at the end of a pull that read the whole
log:

- when the log holds entries other than head ops since the last head it
  sent, and that was a day (24 hours) ago or more. A device that never
  sent a head counts from its first full pull. So at most one a day per
  device and list, and none in a quiet list;
- right after it found new evidence of a fork (at most once a day per
  list), so the devices shown the other side find out too;
- after it rewound past an entry that differed (4.7.4): carrying the head
  it had before, so the others see what it was shown.

It writes one only while it holds the current key: under an older key
it would be refused.

### 4.7.3 What a device checks

A device SHOULD make these checks. When it does, it MUST make them
exactly so, or it raises false alarms.

**Rollback.** A fetch answered with a log length below what the device
has already read is a rollback (`ListProblem::RolledBack { had, len }`).
The device MUST NOT take itself as caught up. It compares (4.7.4).

**Fork evidence.** Each of these is a fork at position `p`
(`ListProblem::Forked { position: p, len }`), reported once per position:

1. An accepted op at `p` carrying head `(n, h)`, with `n > 0`:
   - `n > p`: its author had read entries that are no longer before it
     (`len` = `n`);
   - `n ≤ p`, the device holds the head at `n`, and its hash isn't `h`:
     its author was shown another log (`len` = `n`).

   A head at `n` before where the device's log starts can't be checked,
   and isn't.
2. An op refused as `StaleEpoch`, if the device holds that epoch's key and
   the author is in the signer directory: opened and verified for its head
   only, which is checked as in 1. The side shown a branch often never
   saw a rotation on the real log, so all it sends is refused that way.
3. An op refused as `BadEnvelope(UnknownSigner)`, if the device holds the
   key: opened for its head only, with the signer directory widened by
   the genesis signer and every member named in a list op accepted since
   the device started judging. A device shown a branch in which it removed
   the others refuses all their ops on the real log.
4. An op refused as `UnknownEpoch`: its author saw a rotation this log
   doesn't have (`len` = `p`).
5. A snapshot not at the start of the device's log, whose signed chain
   isn't the device's chain before it (`len` = `p`, 4.8.4).

Checks 1 to 4 skip the device's own ops: their heads are what it saw,
and its own op under an epoch above the current one is a rotation of its
that the relay lost, which it seals again. **Its own ops** are those this
device uploaded itself: an op whose sealed blob is byte for byte one it
uploaded and hasn't yet seen in the log, and an op at a position where
the log accepted such an op before (when it judges again). Not ops its
identity signed on another device: all of a person's devices share one
identity (4.4.3), and their ops are checked like anyone's. A reader
given only the log, as in the test vectors, uploaded nothing, and checks
every op. Check 5 applies to every snapshot.

Nothing else of an op opened only for its head counts.

**Its last entry, once a day.** At the end of a full pull, at most once a
day per list, the device fetches the last entry it holds again. If the
relay serves other bytes there, that is a fork at that position (`len` =
what the device had read). This catches a fork that ended with both sides
quiet, where no head would ever cross.

The device reports each problem for that list (`SyncReport::list_problems`)
and keeps syncing. An honest relay restored from a backup trips the same
checks, and a list that stopped for that would be dead for everyone.

### 4.7.4 Compare, rewind, send again

A device compares its copy of a list's log with the relay's after a
rollback, after its last entry changed, after new fork evidence (at most
once a day per list), and after a full pull that found something of its
own missing that the relay had acknowledged.

- **Compare.** It fetches the log again from where its own copy starts
  and compares each served entry, byte for byte, with what it holds, up to
  the shorter of the two.
- **A difference is a fork.** The first position `q` that differs is
  reported as `Forked { position: q, len }`, whatever made the device
  compare. `len` is the number of entries the device had read before it
  rewound, as for its last entry (4.7.3).
- **Rewind** at `q`, or, if everything matches but the relay has fewer
  entries, at the relay's length. The device drops its log from there
  and judges what's left again. Keys it held become candidates again;
  only those whose epoch is still in the log count. Its key entries in
  flight are forgotten (key upkeep works out again what the log needs).
  Its own ops from the dropped part go back to unconfirmed, as the bytes
  it uploaded.
- **Send again.** It downloads on from there. Its ops that show up are
  confirmed. Those that don't, after a pull that read the whole log, go
  up again as the same bytes. One that lands under a key that is no
  longer current is refused, and sealed again under the current key. An
  op applied twice changes nothing.
- **Before the log's start.** When the difference lies before where its
  copy starts (a checkpoint or a snapshot), the device holds nothing
  there to compare. It reads the list again from position 0, or from the
  relay's base, and sends the head it had in a head op.

### 4.7.5 Limits

- A partition kept for ever can't be caught in band: a relay that never
  shows one side anything from the other passes every check.
- Detection takes a day or so of activity.
- Members and guests can raise false alarms with a forged head in their
  own ops.
- Compaction (4.8.6) can hide a fork, and so can a device's own
  checkpoint past where the two sides parted.

ADR 0028 lists these and the rest in full.

## 4.8 Snapshots and compaction

A log grows for ever. A **snapshot** is an entry, written by a key
owner's device, that holds the list's judged state at its position.
A device behind can start there, and the relay may drop every entry
before it (ADR 0029).

### 4.8.1 The snapshot entry

A snapshot entry is an `Op` whose blob is `0xFE ‖ snapshot` (4.3.3):

```text
snapshot = head(217) ‖ body
```

**The head** is readable by the relay:

| offset | length | field |
|---|---|---|
| 0 | 1 | version = `0x01` (`SNAPSHOT_V1`) |
| 1 | 16 | `list_id` |
| 17 | 8 | `position`: the snapshot's own position, `u64` big-endian. It covers every entry before it |
| 25 | 32 | `chain`: the log's chain after entry `position − 1` (4.7.1) |
| 57 | 32 | `body`: SHA-256 of the body |
| 89 | 32 | the writer's `sign` key |
| 121 | 32 | the writer's `agree` key |
| 153 | 64 | signature over `"todomu/v1/snapshot\0"` ‖ bytes 0–152 |

The writer is the user whose `UserId` the two keys give.

**The body** is postcard (4.3.1), everything after the head:

| field | type |
|---|---|
| `framing` | sequence of key history items (below) |
| `epoch` | varint `u32`: the current epoch |
| `member_wraps` | sequence of (`UserId`, bytes): the current key wrapped for each member who holds it |
| `link_wraps` | sequence of (`ShareLinkId`, bytes): the same for each link |
| `sealed` | bytes: the judged state, sealed (4.8.2) |

A reader MUST ignore bytes after `sealed`, as after an entry (4.3.1).
They are still part of the body its head's `body` hashes.

Each member's wrap is the one a grant would get
([5. Keys and people](5-keys.md#55-hybrid-wraps-version-0x02)): hybrid
(`0x02`) if the member has published an ML-KEM key in this log, classic
(`0x01`) otherwise. Link wraps are classic. A writer MUST NOT put a
classic wrap of the current key in a snapshot unless that epoch is
already classic; if one would be needed, it writes no snapshot until key
upkeep has caught up. A reader MUST accept wraps of either version.

A reader counts a snapshot's wraps as it counts a grant's: when it
accepts a snapshot (or starts from one), a classic wrap in it makes the
snapshot's epoch classic (`epoch_classic`, 4.8.2), and key upkeep then
replaces that key ([5.5](5-keys.md#55-hybrid-wraps-version-0x02)).
Snapshots written before 2026-12 wrapped every key classic; this is what
replaces those keys.

**The key history** is every accepted `KeyEpoch`, `Owners` and `Moved`
entry before the snapshot, in log order, as an enum:

| tag | item | fields |
|---|---|---|
| 0 | `Epoch` | `position` varint `u64`; `announcement` bytes |
| 1 | `Owners` | `position` varint `u64`; `statement` bytes |
| 2 | `Moved` | `position` varint `u64`; `statement` bytes; `pin` `Option<bytes>`: the signed recovery pin the move was checked against, or none when an earlier move in this history gave the old identity its recovery key |

The bytes are exactly those of the entries (and of the pin, as the op
that pinned it carried it).

**Example** (`crypto/src/tests.rs` `tests::kat_snapshot_head`). The test
identity (seed `00 01 … 1f`), list `11111111111141119111111111111111`,
position `0x0102`, chain `c0` × 32, body hash `b0` × 32:

```text
01 11111111111141119111111111111111 0000000000000102
c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0
b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0
9166a2dc6bfb589b6afd80bb128d0e8b1c7eb0878510efe138f8cd3b04f95958
3f4490a2fa7b66e1ee4bc6b7c105bb1dd9b4be80909a3ae518536554a595f92a
0f077d7d2a79ed9ed5666f9fe2879b6bd3f1984735f21a6c6c9a6d5deaa9ca0c
014db3363fecfa15c86f4979ff7e739b41d2a634bdbe2e6e3c2d27ae84d39604
```

### 4.8.2 The sealed state

`sealed` is a sealed blob (4.4.1) under the current epoch's key, with the
context `"todomu/v1/list-snapshot"`. Its plaintext is:

```text
state = 0x01 ‖ postcard(StateWire)
```

| field | type | holds |
|---|---|---|
| `keys` | sequence of (varint `u32`, `[u8; 32]`) | every epoch's key. Whoever holds the current key is owed the older ones anyway |
| `epoch_users` | sequence of sequence of `UserId` | per epoch, the members who hold it |
| `epoch_links` | sequence of sequence of `ShareLinkId` | per epoch, the links who hold it |
| `epoch_classic` | sequence of `bool` | per epoch, whether its key ever went out in a classic wrap ([5. Keys and people](5-keys.md), ADR 0030) |
| `writers` | sequence of (`UserId`, sequence of (`DeviceId`, varint `u32` hour)) | per member, the devices that signed ops, and the hour the newest arrived (ADR 0030) |
| `admin` | `AdminWire`, below | the membership |
| `ops` | sequence of bytes | the replica as ops, each in an op encoding ([3. Ops](3-ops.md)) with no head |

`AdminWire`:

| field | type |
|---|---|
| `created` | `bool`: the list's create op was accepted |
| `members` | sequence of `Member`: `user` `UserId` ‖ `sign` `[u8; 32]` ‖ `agree` `[u8; 32]` ‖ `role` varint (0 owner, 1 editor, 2 viewer) ‖ `display_name` `Option<String>` |
| `links` | sequence of `ShareLink`: `id` `ShareLinkId` ‖ `created_by` `UserId` ‖ `label` `Option<String>` ‖ `revoked` `bool` ‖ `auth_key` `[u8; 32]` ‖ `agree_key` `[u8; 32]` |
| `removals` | sequence of (`UserId` removed, `Option<UserId>` by whom, `Hlc` when) |
| `recovery` | sequence of (`UserId`, `[u8; 32]` recovery key, `Option<bytes>` the signed pin if a pin gave it) |
| `moves` | sequence of (`UserId` old, `UserId` new) |
| `kem_keys` | sequence of (`UserId`, bytes): each member's ML-KEM-768 key |

An `Hlc` is `wall_ms` varint `u64` ‖ `counter` varint `u32` ‖ `device`
`DeviceId` ([2. IDs, clocks and merging](2-merge.md)).

This is the only layout of version `0x01`: `epoch_classic`, `writers`
and `kem_keys` (ADR 0030) were all there when snapshots first reached
the reference's main branch (2026-11-16, #65). Any change to
`StateWire` or `AdminWire` MUST come with a new version byte, and a
reader MUST treat a version it doesn't know as a state it can't open.
A reader MUST ignore bytes after `ops`, as after an entry (4.3.1); a
writer puts none there.

The ops are, per record, one op per clock that wrote a field still
standing, carrying exactly those fields, with each field's clock already
capped (4.2) (`Replica::to_ops`). Applied to an empty replica, they give
the same replica, and later ops merge with it as with the original. They
are in `0x02` once the list's ops are, or when they hold what `0x01`
can't carry.

How each kind of field goes in:

- **A register** (a single value: a name, a title, a flag, a state and
  the like): the standing value, at the clock that wrote it.
- **A per-id field** (a member, a share link, an attachment, a tag, a
  Today place, a view, a person, an extension field, a kept field and
  the like): one entry per id, each at the clock that wrote it. A tag
  holds its name as written and whether it is on.
- **The create op**: a record with a create clock gets a create op
  (`CreateList`, `CreateTask` with its parent, `CreateDocument`, or a
  record's create kind) at that clock, holding the fields written at
  that clock. Every other clock gets an update op. A record with no
  create clock and nothing written gets one empty update op at the zero
  clock (`wall_ms` 0, counter 0, device all zeros), so it still exists.
- **Comments** ([2.4.4](2-merge.md)): per comment, the newest write at
  its clock; the same text again at the first write's clock, when that
  clock is another, so that "written" stays the first write's; and the
  delete (a comment of none) at its clock, if it was deleted.
- **What each member's and device's apps read** (`OpsVersion`,
  `DeviceOps`): these merge by the highest version, not by clock. They
  go together in one `UpdateList` op of their own at the list's create
  clock (the zero clock if it has none), so an app that doesn't know
  them drops only that op.
- **Which of my devices read hybrid wraps** (`DeviceWraps`): merged by
  the highest version too. They ride on the list's create op, or, with
  no create op, in an `UpdateList` op of their own at the zero clock.
- **Recovery pins and ML-KEM keys** (`RecoveryPin`, `KemKey`): not in
  the ops. The replica doesn't hold them; `admin`'s `recovery` and
  `kem_keys` do.

Two ops of one record may share a clock (the create op and the op of
`OpsVersion` and `DeviceOps`). A reader applies the state's ops to the
replica as they are: they were judged before the snapshot was written,
and aren't judged again.

### 4.8.3 Writing one

A device SHOULD write a snapshot of a list only when all of these hold:

- its identity is a key owner;
- the list's create op was accepted;
- it has read everything (4.6.8) and isn't incomplete (4.6.10);
- it has no key entries in flight, and no key upkeep is due;
- the log grew by 50,000 entries, or 16 MiB as the relay stores them
  (4.2), since the latest accepted snapshot or the genesis;
- the relay says where its logs start (it compacts,
  [6. The relay](6-relay.md)). A relay from before would keep snapshots
  as ops nobody can open;
- its state's ops don't need a newer op encoding than the list's ops use
  ([3. Ops](3-ops.md)).

It writes the snapshot at its cursor: `position` is the number of entries
it has read, `chain` its chain there. It uploads it alone. The relay
takes it only at the log's end, from the key owner who signed it; if
another entry came first it refuses (`Conflict`) and the writer tries
again at the next round. A snapshot entry is at most 16 MiB
(`MAX_SNAPSHOT_ENTRY`). A list whose state is larger can't be
snapshotted. After a refusal, a device SHOULD wait until the log grew by
a tenth of the entries that make one due.

### 4.8.4 Checking a snapshot in a log read from before

A snapshot that isn't where the reader's log starts only repeats what the
reader judged itself. The reader checks it, and takes nothing from it.

First, for every snapshot, wherever it sits (`Snapshot::parse`):

| check | `BadSnapshot(why)` |
|---|---|
| the head parses (version `0x01`, at least 217 bytes) | `"unreadable snapshot head"` |
| the head's signature checks out | `"bad snapshot signature"` |
| `list_id` is this list | `"snapshot of another list"` |
| `position` is where the entry sits | `"snapshot out of place"` |
| SHA-256 of the body is `body` | `"snapshot body doesn't match its head"` |
| the body decodes | `"unreadable snapshot body"` |

Then, for a snapshot in a log read from before:

1. A genesis MUST have been accepted. Else `NoGenesis`.
2. The writer MUST be a key owner at that position. Else
   `UnauthorisedSnapshot`.
3. Its key history MUST be equal, item by item and byte by byte, to the
   one the reader built. Else `BadSnapshot("key history differs")`.
4. Its `chain` MUST be the reader's chain before that position. Else
   `BadSnapshot("log differs")`, and it is fork evidence (4.7.3).
   The reader's chain then differs from the relay's, so the head in the
   next op that carries one shows the fork again (`Forked` at that
   op's position).

Accepted, it changes nothing in the judged state. It restarts the count
of entries and bytes towards the next snapshot.

A reader that read the log doesn't open the state to compare it.

### 4.8.5 Starting from a snapshot

A reader starts its log at a snapshot only when the relay no longer has
the log before it: the relay answers a fetch from before its **base**
with that base ([6. The relay](6-relay.md)). The entry at the base is a
snapshot. The reader then judges from there:

1. The checks of 4.8.4's first table.
2. It judges the key history again, from the genesis, by the rules of
   4.6.3, 4.6.5 and 4.6.6 (`judge_framing`). It takes the items in
   order, and stops at the first failure, which is `BadSnapshot` with
   the rule's name below. For each item, in this order:

   | item | rule | `BadSnapshot(why)` |
   |---|---|---|
   | any | its position is above the one before it and below the snapshot's | `"key history out of order"` |
   | any | if no genesis is taken yet, it is an `Epoch` | `"key history without a genesis"` |
   | `Epoch` | the announcement parses and verifies | `"bad announcement"` |
   | `Epoch` | it names this list (the genesis and every later epoch) | `"announcement of another list"` |
   | the first `Epoch` | position 0, epoch 0, "list created", signed by the expected creator | `"bad genesis"` |
   | a later `Epoch` | the next epoch, signed by a key owner | `"announcement not allowed"` |
   | `Owners` | the statement parses and verifies (4.5.2) | `"bad owner statement"` |
   | `Owners` | it names this list, and its signer is a key owner | `"owner statement not allowed"` |
   | `Owners` | the next number (4.5.1) | `"owner statement out of order"` |
   | `Moved` | the move parses | `"bad move"` |
   | `Moved` | the old identity hasn't moved before in this history | `"moved twice"` |
   | `Moved` with a `pin` | the pin parses and verifies ([5. Keys and people](5-keys.md)) | `"bad pin"` |
   | `Moved` with a `pin` | the pin is the old identity's | `"pin of another identity"` |
   | `Moved` with no `pin` | an earlier move in this history gave the old identity its recovery key | `"move without its pin"` |
   | `Moved` | the move checks out against that recovery key (4.6.6, step 6) | `"bad move"` |

   An empty history is `"key history without a genesis"`. Each item
   accepted changes the key owners as in 4.5; a move gives the new
   identity the recovery key it names, unless the history gave it one
   before.
3. The writer MUST be a key owner at the end of that history. Else
   `UnauthorisedSnapshot`.
4. `epoch` MUST be the last epoch of that history. Else
   `BadSnapshot("not the current key")`.

So the relay can't write a snapshot of its own, nor pass one off for
another list.

Once these pass, the reader takes from the history the genesis signer,
the key owners, the epochs (each held, for now, by the recipients and
links its announcement names) and the history itself. Its chain starts at
`(position, chain)` from the head. Its wrap in `member_wraps` or
`link_wraps`, if any, gives it a candidate for `epoch` (4.6.2).

**If it holds the current key**, it opens `sealed` and decodes the state.
It takes:

- every key in `keys` as a candidate (4.6.2);
- the holders of each epoch, if `epoch_users` and `epoch_links` have one
  entry per epoch; the classic flags, if `epoch_classic` has one per
  epoch;
- `writers`, and the membership from `admin`;
- the replica, by applying each op in `ops` to an empty replica. An op
  that doesn't decode is left out, and the reader is incomplete (4.6.10).

The state itself it takes on the word of the key owner who wrote it. A
key owner can already do anything (ADR 0012).

**If it can't open it** (no wrap for it, or the state doesn't open or
decode), it still judges the key entries after the snapshot: the history
says who may write them. Ops and moves are skipped (4.6.8). Once a grant
brings the key, it judges again from the snapshot. A member added after
the snapshot is in that position until key upkeep grants them the
history.

A reader that started at the relay's base and is then served nothing from
it, not even the snapshot, was cut off by a rotation before the base. It
takes itself as removed. So does a reader that can't open the snapshot,
is refused by the relay, and whom the snapshot's key history doesn't name
as holding the current epoch.

**`NoBase`.** If the reader's log starts past position 0, it has no
checkpoint there, and the first entry isn't a snapshot, that entry is
refused (`NoBase`). Nothing after it can be accepted.

**A start snapshot refused** (`UnauthorisedSnapshot`, any
`BadSnapshot`) gives the reader no genesis, so every entry after it is
refused with `NoGenesis`.

### 4.8.6 Compaction

The relay keeps a list's log from its **base**: 0, or a snapshot. When
the log passes half its caps and a snapshot newer than the base exists,
the base moves to the latest snapshot and the entries before it go.
Positions never change. Invites someone still has are kept. The relay's
side is in [6. The relay](6-relay.md).

A device that starts again at the base sends again its ops the relay
acknowledged but it hadn't yet seen in the log: they may be among what's
gone. It drops its key entries waiting to go up: key upkeep works them
out again from the snapshot. It sends the head it had in a head op, so
the others can compare it with theirs (4.7.4).

### 4.8.7 Checkpoints

A device MAY keep a **checkpoint** of its own: the judged state at a
position, stored on the device, so it can drop the log before it and
replay less at launch. It isn't part of the format: nobody else reads it
(ADR 0010). A device using one MUST judge every later entry exactly as if
it had read the whole log. It SHOULD take one only when it has read
everything and isn't incomplete. Todomu's apps take one every 5,000
entries.

A device's log that starts at its own checkpoint holds the chain only
from there. Heads from before it can't be checked (4.7.3).

## Reasons

- [ADR 0002](../adr/README.md): the primitives, signed key
  announcements and signed op envelopes.
- [ADR 0007](../adr/README.md): one log per
  list, judged in order; genesis, epochs, current-epoch ops, late keys,
  lost entries sent again (#60).
- [ADR 0009](../adr/README.md): the relay, which stores and serves
  the log.
- [ADR 0010](../adr/README.md): devices store their logs as
  received; checkpoints stay on the device.
- [ADR 0012](../adr/README.md): key owners
  from framing the relay reads; owner statements; receive stamps and the
  clock cap.
- [ADR 0017](../adr/README.md): one identity on all of a
  person's devices, so ops are signed by the identity.
- [ADR 0022](../adr/README.md): invite entries, which
  judging ignores.
- [ADR 0025](../adr/README.md): move entries and
  pinned recovery keys.
- [ADR 0028](../adr/README.md): chains, heads in
  ops, head ops, fork and rollback checks, compare and rewind.
- [ADR 0029](../adr/README.md): snapshot entries,
  starting from one, compaction, checkpoints, incomplete readers.
- [ADR 0030](../adr/README.md): what snapshots carry for
  hybrid wraps.
- [ADR 0046](../adr/README.md): the `0x02` op
  encoding, where heads are key 5.

## Checked against

Tests are named by path under `core/crates/` (and `server/` for the
relay), then the function.

| rule | test |
|---|---|
| Receive stamp layout, hour, cap at end of hour + 10 min (4.2) | `sync/src/log.rs` `tests::stamped_entries_round_trip`; `relay/tests/relay.rs` `entries_come_back_stamped_with_the_hour_they_arrived` |
| A stored entry: empty, then version, then length (4.2) | vectors `stamp-empty`, `stamp-short-of-unknown-version`, `stamp-of-unknown-version`, `stamp-too-short` |
| A far-future clock is capped by its stamp (4.2) | `sync/tests/sharing.rs` `a_far_future_clock_cant_pin_a_field` |
| Log entry encoding round-trips, every kind (4.3) | `sync/src/log.rs` `tests::entries_round_trip` |
| Kind tags never move (4.3.2) | `sync/src/log.rs` `tests::variants_keep_their_tags` |
| A snapshot is an `Op` with `0xFE`; old readers refuse it (4.3.3) | `sync/src/log.rs` `tests::a_snapshot_is_an_op_to_older_apps` |
| The largest attachment op fits 64 KiB (4.3.9) | `sync/tests/attachments.rs` `the_largest_attachment_fits_one_log_entry` |
| Grants of at most 32 epochs (4.3.9) | `sync/tests/hybrid.rs` `long_histories_are_granted_in_pieces` |
| An append refused as `TooLarge` is kept and sent again; other lists sync on (4.3.9) | *untested* |
| Unknown entry version, empty or junk entry is refused (4.3.8) | `sync/src/log.rs` `tests::junk_is_refused` |
| An undecodable entry stops its list only; nothing of it is read (4.3.8) | `sync/tests/relay_faults.rs` `a_bad_entry_stops_its_list_only` |
| Trailing bytes and long varints are read; chain over served bytes (4.3.1, 4.7.1) | *untested* |
| Stored length is the stamped bytes (4.8.3) | `sync/src/snapshot.rs` `tests::stored_lengths_are_the_stamped_bytes` |
| Sealed blob layout and AAD (4.4.1) | `crypto/src/tests.rs` `tests::kat_sealed_blob` |
| Blob bound to list, context and epoch (4.4.1) | `crypto/tests/e2e.rs` `seal_binds_list_context_and_epoch` |
| Any tampered byte fails (4.4.1) | `crypto/tests/e2e.rs` `seal_open_tamper_any_byte` |
| Overhead is 45 bytes (4.4.1) | `crypto/src/tests.rs` `tests::documented_lengths` |
| Padding: 256 minimum, Padmé above (4.4.2) | `crypto/src/padding.rs` `tests::small_plaintexts_share_one_size`, `tests::padme_values`, `tests::round_trip_and_bounded_overhead` |
| Padded length not checked on open (4.4.2) | *untested* |
| Inner envelope layout and signature, member and guest (4.4.3) | `crypto/src/tests.rs` `tests::kat_op_envelopes` |
| A directory's keys that don't give the member's `UserId` are `BadSignature`; a judging reader's directory leaves such members out (4.4.3) | vectors `envelope-wrong-signer-keys`, `envelope-signer-not-in-directory`; the judging reader's directory *untested* |
| Log op context `todomu/v1/list-log-op` (4.4.4) | `sync/tests/known_answer.rs` `kat_list_log_op` |
| Ops are attributed to their member (4.4.3) | `crypto/tests/signed.rs` `member_ops_are_attributed` |
| A member can't sign as another (4.4.3) | `crypto/tests/signed.rs` `a_member_cannot_sign_as_another_member`; `sync/tests/sharing.rs` `a_member_cannot_impersonate_another` |
| Guest ops: certificate, link; refused after revocation (4.4.3) | `crypto/tests/signed.rs` `guest_ops_are_attributed_to_their_link_and_rejected_after_revocation`; `crypto/src/tests.rs` `tests::kat_guest_certificate` |
| Signature domains are distinct (4.4.3) | `crypto/tests/signed.rs` `signature_domains_are_distinct` |
| Strict verification, bad keys refused (4.4.3) | `crypto/tests/signed.rs` `bad_public_keys_are_rejected` |
| Keys decode as 5.1 says (`y` of `p` or more accepted); a non-canonical `R` never verifies (4.4.3) | *untested* here (see [5. Keys and people](5-keys.md)) |
| A signer's bad keys: `BadSignature`, its X25519 key unchecked; a move's `Malformed`, also for a move to itself (4.4.3, 4.6.6, 4.6.9) | `crypto/src/moved.rs` `tests::an_identity_cant_move_to_itself`; the rest *untested* |
| Key owners: any key owner's rotation counts, editors' don't (4.5) | `relay/tests/relay.rs` `any_owners_rotation_takes_access_away_and_editors_count_for_nothing`, `a_demoted_creator_cant_take_access_away` |
| Owner statements follow roles; replays refused (4.5.1, 4.6.5) | `sync/tests/sharing.rs` `key_owners_follow_roles_and_statements_cant_be_replayed` |
| Owner statement layout and checks (4.5.2) | `crypto/src/tests.rs` `tests::kat_owners`; `crypto/src/owners.rs` `tests::round_trips_and_verifies`, `tests::tampering_and_junk_are_refused` |
| Relay counts key entries only from their signer (4.5) | *untested* |
| Lists from the listing: followed only if created by me or an identity that moved to me (4.6.1) | `sync/tests/moves.rs` `a_move_swaps_me_in_everywhere_and_shuts_the_lost_phone_out`; `relay/tests/relay.rs` `a_second_device_finds_its_lists` |
| Genesis by the expected creator only (4.6.3) | `sync/tests/sharing.rs` `the_server_cannot_substitute_a_list_for_an_invitee` |
| A key is used only if it matches an accepted announcement (4.6.2) | `crypto/tests/signed.rs` `a_relay_cannot_inject_a_key_of_its_choosing` |
| Rotation by a non-key-owner refused (4.6.3) | `sync/tests/sharing.rs` `the_server_cannot_inject_a_key` |
| Not the next epoch refused (4.6.3) | `sync/tests/sharing.rs` `concurrent_rotations_settle_on_one_key`; `sync/tests/relay_faults.rs` `a_lost_rotation_that_turns_up_late_loses_to_the_new_one` |
| Grant signature and issuer (4.6.4) | `crypto/tests/signed.rs` `key_grants_are_signed_by_their_issuer` |
| Grant by a non-key-owner refused (`UnauthorisedGrant`) (4.6.4) | vector `key-entries-refused` |
| `WrongList`, `NoGenesis` (4.6.3–4.6.7) | vectors `key-entries-refused`, `no-genesis-at-position-0`, `genesis-by-someone-else` |
| Invite changes no judged state (4.6.6) | `sync/tests/invitations.rs` `an_invite_entry_changes_no_judged_state` |
| A move checks out against the pinned key, else changes nothing (4.6.6) | `sync/tests/moves.rs` `a_move_not_signed_by_the_pinned_recovery_key_changes_nothing` |
| The first move counts (4.6.6) | `sync/tests/moves.rs` `the_first_move_counts` |
| `UnpinnedMove` (4.6.6) | vector `moves` |
| Stale epoch refused, resealed by its author (4.6.7) | `sync/tests/sharing.rs` `offline_edits_made_before_a_rotation_are_resealed_not_leaked`, `a_removed_member_cannot_read_or_write_afterwards` |
| `UnknownEpoch` for an op above the current epoch (4.6.7) | vector `unknown-epoch` |
| Tampered op refused, the rest survives (4.6.7) | `sync/tests/sharing.rs` `tampered_entries_are_dropped_and_everything_else_survives` |
| Role checks (`NotPermitted`) (4.6.7) | `sync/tests/sharing.rs` `an_editor_cannot_manage_members_even_by_forging` |
| Membership by log order, not clock (4.6.7) | `sync/tests/sharing.rs` `membership_follows_log_order_not_timestamps` |
| Late keys: judged again, same result (4.6.8) | `sync/tests/snapshots.rs` `a_member_added_after_the_snapshot_reads_it_once_granted`; `sync/tests/sharing.rs` `an_invited_member_reads_the_history_and_edits` |
| Read everything only once a genesis is accepted (4.6.8) | vectors `genesis-by-someone-else`, `no-genesis-at-position-0`, `skipped-without-the-key`, `genuine-log` |
| `Decode` carries the op's error (4.6.9) | vectors `ops-that-dont-decode-or-open`, `heads-that-dont-parse` |
| Incomplete: no snapshot or checkpoint (4.6.10) | *untested* |
| Chain formula and label (4.7.1) | `sync/src/log.rs` `tests::kat_log_chain` |
| Devices agree on the chain over served bytes, after a restart too (4.7.1) | `sync/tests/relay_faults.rs` `devices_agree_on_the_chain_and_keep_it_over_a_restart` |
| Head after a `0x01` op; old readers skip it; a bad head is no head (4.7.2) | `sync/src/op.rs` `tests::a_head_rides_after_the_op_and_old_readers_skip_it` |
| A bad head in `0x02` refuses the op (4.7.2) | vector `heads-that-dont-parse` |
| Head ops: when written (4.7.2) | *untested* (`a_fork_is_caught_on_both_sides_and_heals` relies on them) |
| Rollback reported; lost entries go up again (4.7.3, 4.7.4) | `sync/tests/relay_faults.rs` `a_rollback_is_reported_and_what_it_lost_goes_up_again`, `a_relay_that_cuts_one_device_short_makes_it_rewind_without_duplicates`, `lost_ops_go_up_again`, `a_lost_list_is_created_again` |
| Fork caught by heads on both sides, healed (4.7.3, 4.7.4) | `sync/tests/relay_faults.rs` `a_fork_is_caught_on_both_sides_and_heals` |
| Head in a stale op is still evidence (4.7.3) | `sync/tests/relay_faults.rs` `a_head_in_an_op_refused_for_a_stale_key_still_shows_a_fork` |
| Head in an op of a former member is still evidence (4.7.3) | `sync/tests/relay_faults.rs` `a_head_in_an_op_of_someone_no_longer_a_member_still_shows_a_fork` |
| A difference found while comparing is a fork (4.7.4) | `sync/tests/relay_faults.rs` `a_device_that_finds_its_log_differs_while_comparing_reports_the_fork` |
| A fork found by comparing has `len` = what the device had read (4.7.4) | vector `compare-finds-a-difference` |
| `UnknownEpoch` op is fork evidence (4.7.3) | vector `unknown-epoch` |
| Last entry looked at once a day (4.7.3) | *untested* |
| Heads in this device's own uploads aren't checked; its identity's ops from other devices are (4.7.3) | vectors `snapshot-key-history-differs`, `snapshot-log-differs` (other devices); own uploads *untested* |
| A snapshot wraps for each member as a grant would, hybrid on a hybrid key (4.8.1) | `sync/tests/hybrid.rs` `a_snapshot_of_a_hybrid_key_wraps_it_hybrid` |
| No classic wrap of a key that isn't classic goes in a snapshot (4.8.1) | *untested* |
| A snapshot's classic wraps make its epoch classic, and the key is replaced (4.8.1) | `sync/tests/hybrid.rs` `an_old_classic_snapshot_of_a_hybrid_key_gets_the_key_replaced` (feature `forge`) |
| Snapshot head layout and signature (4.8.1) | `crypto/src/tests.rs` `tests::kat_snapshot_head`; `crypto/src/snapshot.rs` `tests::heads_round_trip_and_verify` |
| Starting from a snapshot judges the list the same, guests too (4.8.5) | `sync/tests/snapshots.rs` `a_device_starting_at_a_snapshot_judges_the_list_the_same` |
| Snapshot by a non-key-owner refused; a snapshot of another genesis refused (4.8.4, 4.8.5) | `sync/tests/snapshots.rs` `a_snapshot_by_anyone_but_a_key_owner_is_refused` |
| Snapshot whose chain differs refused by who read the log (4.8.4) | `sync/tests/snapshots.rs` `a_snapshot_of_another_log_is_refused_by_who_read_this_one` |
| `"key history differs"`, `"not the current key"`, `"snapshot out of place"`, body hash (4.8.4, 4.8.5) | vectors `snapshot-key-history-differs`, `snapshot-start-not-the-current-key`, `snapshot-in-a-log-read-from-before`, `snapshot-start-body-tampered` |
| A start snapshot's key history: each rule's name (4.8.5) | vectors `snapshot-start-bad-genesis`, `snapshot-start-empty-key-history`, `snapshot-start-key-history-out-of-order`, `snapshot-start-announcement-not-allowed`; the other names *untested* |
| Bytes after a snapshot body's `sealed` or a state's `ops` are ignored (4.8.1, 4.8.2) | *untested* |
| Who writes a snapshot, and when (4.8.3) | `sync/tests/snapshots.rs` `only_a_key_owner_who_read_it_all_snapshots_and_only_when_due` |
| Relay takes a snapshot only from a key owner at the end (4.8.3) | `relay/tests/compaction.rs` `the_relay_takes_a_snapshot_only_from_a_key_owner_at_the_end` |
| State ops survive a snapshot, extension fields too (4.8.2) | `sync/tests/extension_fields.rs` `extension_fields_come_back_after_a_restart_and_from_a_snapshot` |
| State ops: comments keep their first-write time and their deletes (4.8.2) | `sync/tests/comments.rs` `comments_survive_a_restart_and_a_snapshot` |
| State ops: tags and their removals, Today places, views, documents (4.8.2) | `sync/tests/tags.rs` `a_snapshot_of_the_log_keeps_tags_and_removals`; `sync/tests/today_order.rs` `a_snapshot_of_my_personal_list_keeps_the_places`; `sync/tests/views.rs` `views_come_back_after_a_restart_and_from_a_snapshot`; `sync/tests/vault.rs` `a_vault_comes_back_after_a_restart_and_from_a_snapshot` |
| State ops: `OpsVersion` comes back from a snapshot (4.8.2) | `sync/tests/extension_fields.rs` `extension_fields_come_back_after_a_restart_and_from_a_snapshot` |
| State ops rebuild the same replica, kept fields and records included (4.8.2) | `sync/src/op.rs` `tests::a_field_this_app_doesnt_know_is_kept_as_it_came`, `tests::a_record_of_a_kind_this_app_doesnt_know_is_kept`; `sync/src/views.rs` `tests::views_come_back_from_a_checkpoint_and_need_0x02` |
| State ops: `DeviceOps` and `DeviceWraps` come back from a snapshot (4.8.2) | *untested* |
| Starting again at the base; unseen ops sent again (4.8.6) | `sync/tests/snapshots.rs` `a_restart_before_the_snapshot_comes_starts_at_the_base_again`, `a_device_restarted_at_the_base_sends_its_unseen_ops_again`; `relay/tests/compaction.rs` `a_device_behind_the_base_starts_again_and_keeps_its_changes` |
| Removed behind the base (4.8.5) | *untested* |
| `NoBase` (4.8.5) | vector `snapshot-start-no-base` |
| Checkpoints judge the same, after a restart too (4.8.7) | `sync/tests/snapshots.rs` `checkpoints_let_go_of_the_log_and_restore_the_same_device` |

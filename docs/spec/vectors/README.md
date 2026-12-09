# Test vectors

- **Issue:** #119
- **License:** MIT OR Apache-2.0 (decided in #125), like the reference
  library; the spec itself is CC BY 4.0.

A spec without test data gets read differently by everyone. These files
are what make two implementations agree: each vector is an input and what
a reader of [the spec](../README.md) must make of it.

They are generated from the reference implementation (`core/vectors`)
with fixed seeds, and checked in. The reference's own tests regenerate
them and fail if anything changed, then read every file back and check
each vector against the reference from the JSON alone. So the files and
the reference can't drift apart.

## The files

One file per spec section:

| File | Section |
|---|---|
| [`1-model.json`](1-model.json) | [1. The data model](../1-model.md) |
| [`2-merge.json`](2-merge.json) | [2. IDs, clocks and merging](../2-merge.md) |
| [`3-ops.json`](3-ops.json) | [3. Ops](../3-ops.md) |
| [`4-log.json`](4-log.json) | [4. The log](../4-log.md) |
| [`5-keys.json`](5-keys.json) | [5. Keys and people](../5-keys.md) |
| [`6-relay.json`](6-relay.json) | [6. The relay](../6-relay.md) |

Beside them, [`tz-names.json`](tz-names.json) is not a file of vectors
but the list of time zone names the reference knows
([2.8.5](../2-merge.md#285-times-zones-and-daylight-saving)), for a
reader whose host can't list them exactly (a browser's `Intl`):
`{"release": "2025b", "names": [...]}`, the 597 names in the order of
their bytes. It is generated from `chrono-tz` with the vector files, and
checked the same way.

Each is a JSON object:

```json
{
  "format": 1,
  "section": "3-ops.md",
  "title": "Ops",
  "vectors": [
    {
      "name": "cbor-update-with-head",
      "kind": "op-decode",
      "spec": "3-ops.md#38-examples",
      "description": "What it shows.",
      "input": { "...": "..." },
      "expect": { "...": "..." }
    }
  ]
}
```

- `format` is this file format's version, `1`. A runner MUST refuse a
  file of a format it doesn't know.
- `name` is unique within its file.
- `kind` says what the vector checks, and so what `input` and `expect`
  hold. Each section's kinds are below. A runner SHOULD report the kinds
  it skips rather than pass silently.
- `spec` links the rule it pins: a section file and a heading anchor.
- Byte strings are lower-case hex. Times are milliseconds since the Unix
  epoch unless a field says otherwise. Ids are hex of their 16 bytes.
- Fixed inputs: person *n*'s identity seed is 32 bytes of *n*; device *k*
  of person *n* has the id made from the bytes `n ‖ k ‖ 14 zero bytes`
  with the UUID version and variant bits then set
  ([2.1](../2-merge.md#21-ids)), so its bytes 6 and 8 differ. Vectors
  give every id in full. Where randomness went
  into a vector (a nonce, a new key), its result is in the vector's input,
  so a runner never needs the reference's random stream.

## Random bytes

Some vectors hold bytes made with fresh randomness: sealed blobs, wraps,
invites. The core draws those from the operating system, so a fresh run
gives other bytes. The generators for sections 4 and 5 keep the bytes
already in the file when the vector is otherwise unchanged and still
checks out, so the files stay the same from run to run. A change that
alters a vector's meaning makes it new, with new random bytes.

## Kinds

Each section lists its kinds, with the fields of `input` and `expect`.
A runner implements the kinds for the parts of the format it covers.

### 1-model.json

Two value shapes recur, so long values stay short: **text** is a string or `{"repeat": s, "times": n}`; **bytes** is hex or `{"repeat": hex, "times": n}`.

| kind | input | expect | what a runner does |
|---|---|---|---|
| `tag-name` | `name` (text) | `stored` (string or null), `write_stands` (bool) | Works out the stored form of `name` (null if it isn't a tag name), then writes `Tag { name, on: true }` with `name` exactly as given and reports whether the tag shows. |
| `field-write` | `field`, `value` | `stands` (bool); for `person` also `profile` | Sets up the fixed state for `field`, applies one write of `value` in a later op, and reports whether it reads as written. `field` is one of `list-name`, `task-title`, `task-notes`, `task-attachment`, `document-title`, `file-text`, `all-day-reminder-time`, `my-profile`, `saved-view-name`, `person`. |
| `document-kind` | `number` | `kind` (`"Contract"` … `"Other"`) | Creates a document with that `Kind` number and reports what it reads as. |
| `comment-text` | `text` (text) | `accepted` (bool) | The owner signs one op that changes a task's title and adds a comment with this text; another device reads the log. Accepted: both apply. Refused: neither does. |
| `file-seal` | `key`, `file_id`, `plaintext` | `hashes`, `lengths`, `chunks` (only for files up to 1 KiB) | Seals the file with the chunk cipher (1.10.1) and compares. |
| `file-chunk-open` | `key`, `file_id`, `size`, `hashes`, `index`, `chunk` | `plaintext` (hex, or null when refused) | Opens one chunk against the record: refused if the hash count doesn't fit the size, the hash doesn't match, the version byte isn't `0x01`, the length is wrong, or the AEAD fails. |
| `inbox` | `identity_seed` | `list_id`, `key` (epoch 0) | Derives the Inbox's list id and epoch-0 key. |

### 2-merge.json

Clocks are `{wall_ms, counter, device}` (`device` in hex). Recurrence rules, `When`s and dates use the reference's JSON form of its types, e.g. `{"Weekly": {"interval": 1, "weekdays": ["Mon"]}}`, `{"Zoned": {"at": "2026-03-29T02:30:00", "tz": "Europe/Berlin"}}`, `"2026-11-02"`.

| kind | input | expect | what a runner does |
|---|---|---|---|
| `hlc-order` | `clocks` | `sorted` | Sorts by (`wall_ms`, `counter`, `device` bytes). |
| `hlc-send` | `last` (the stored clock, its device the device's own), `physical_ms` | `hlc` | Issues a clock for a new op (2.2.2). |
| `hlc-receive` | `last`, `remote`, `physical_ms` | `observed` (bool), `last`, `next` | Observes `remote` (2.2.3), then issues one clock at `physical_ms`. |
| `hlc-cap` | `hour`, `hlc` | `hlc` | `wall_ms = min(wall_ms, (hour+1)·3 600 000 + 600 000)`. |
| `merge` | `list`, `ops` (op bytes, log order), optional `hours` (receive hour per op), optional `log_order` | `tasks` (shown tasks sorted by id, each `id` plus the fields the vector pins); optional `list`, `personal`, `ignored_links` | Decodes each op, caps it by its hour, merges, reads the state. Unless `log_order` is true, every order and repeat of the ops must give `expect`. |
| `sort-key-between` | `lower`, `upper` (key or null) | `key`, or `error` (`invalid`, `bounds-not-ordered`, `too-long`) | A key between the two (2.6.1). |
| `sort-key-jittered` | `lower`, `upper`, `entropy` (u16) | `key` or `error` | The jittered form. |
| `sort-key-valid` | `keys` | `valid` (one bool per key) | Validates each key. |
| `recurrence-complete` | `recurrence`, `planned_for`, `occurrence`, `now` (RFC 3339, UTC), `tz` (the device's zone), optional `subtask` {`planned_for`, `done`} | `{"finish": true}`, or `planned_for`, `occurrence`, and with a sub-task `subtask` {`reset`, `planned_for`} | Ticks the task at `now` on a device in `tz` (2.8.3). |
| `when-resolve` | `when`, `tz` (the device's zone) | `utc` (RFC 3339), `local_date` | Turns the time into an instant and a device date (2.8.5). |

Task fields a `merge` vector can pin: `title`, `notes`, `sort_key`, `state` (`"open"`, `{"done": clock}`, `{"let_go": clock}`), `parent`, `via`, `flagged`, `planned_for`, `recurrence`, `occurrence`, `created_at`, `last_touched`, `tags`, `comments`. List fields: `shown`, `name`, `icon`, `color`, `archived`, `kind`, `ops_versions`. Personal fields: `contact_links`, `declined`, `device_ops`.

### 3-ops.json

The list id is never in an op, so a runner may decode with any list id.

| kind | input | expect | what a runner does |
|---|---|---|---|
| `op-encode` | `op` (an op as JSON, below) | `0x02` (hex); `0x01` (hex, or null when `0x01` can't carry the op) | Writes the op in `0x02`, and in `0x01` unless null, compares the bytes, and reads both back to the same op. |
| `op-decode` | `bytes` | `op` (as JSON); `written` (hex) | Reads `bytes` and compares with `op`; writes it again in the same encoding with the head it read, and compares with `written`. |
| `op-refuse` | `bytes` | `error`: `Malformed`, `UnsupportedVersion` (with `version`) or `Critical` (with `key`) | Must refuse the whole op with that error. |
| `extension-names` | `names` | `valid` (one bool per name) | Checks each name against the extension name rule. |
| `extension-arrival` | `before` (op bytes), `op` | `permitted` (bool) | Applies `before` to one list, then judges `op`'s extension writes against the limits; not permitted refuses the whole op. |

An op as JSON: `name` (the reference's name for the kind, for reading only); `hlc` (`{wall_ms, counter, device}`); `kind` (the number); `id` (kinds 2 and up, in CBOR diagnostic notation); `parent` (hex, when there is one); `fields`, a list of `{key, id?, value, field?, kept?}` where `id` and `value` are CBOR diagnostic notation, `field` is the reference's name for a field the reader knows and `kept: true` marks one it keeps without knowing it; `head` (`{len, hash}` or null); and `kept: true` at the top for an op of a record kind the reader doesn't know. The same op read from `0x01` and from `0x02` gives the same JSON.

### 4-log.json

Sealed blobs and wraps hold fresh randomness, so their bytes are inputs; a runner checks them by opening them. A refusal is written as the reason's name from [4.6.9](../4-log.md), with what it carries in brackets: `EpochOutOfOrder(expected=1,got=3)`, `StaleEpoch(epoch=0,current=1)`, `UnknownEpoch(1)`, `BadSnapshot(<the text in 4.8.4 or 4.8.5>)`; a reason that carries an error gives the error's name, as in `BadEnvelope(UnknownSigner)` and `Decode(Malformed)`.

| kind | input | expect | what a runner does |
|---|---|---|---|
| `received` | `bytes` (a stored entry) | `hour`, `latest_ms`, `entry` (as in `log-entry`); or `error` (`UnsupportedVersion(v)`, `Malformed`) | Decodes the receive stamp and the entry (4.2); `latest_ms` is (hour + 1) × 3,600,000 + 600,000. |
| `log-entry` | `bytes` (a log entry) | `entry`: `kind` (`Op`, `Snapshot`, `KeyEpoch`, `KeyGrant`, `Owners`, `Invite`, `Moved`) and its fields; or `error` | Decodes the entry (4.3). Member and link wraps are `[id, wrap]` pairs, grant wraps `[epoch, wrap]`, a grant's `to` is `{member}` or `{link}`. |
| `envelope-open` | `list`, `context`, `keys` [{`epoch`, `key`}], `members` [{`user`, `sign`, `agree`}], `blob` | `author` {`member`}, `epoch`, `payload`; or `error` (`Malformed`, `UnsupportedVersion`, `UnknownEpoch`, `DecryptionFailed`, `UnknownSigner`, `BadSignature`) | Opens the sealed blob and the envelope inside it (4.4.1, 4.4.3); `members` is the signer directory, taken as given; an entry whose keys don't give its `user` fails as `BadSignature` (a judging reader's own directory never holds one, 4.4.3). |
| `log-chain` | `list`, `entries` (stored entries from position 0) | `heads`: the chain before position 0, then after each entry | Computes the chain (4.7.1). |
| `log-judge` | `list`, `creator`, `reader` (an identity seed), `start` (0, or where the log starts at a snapshot), `entries` (stored entries from `start`) | `malformed` (the position of an entry that doesn't decode, else null; if set, nothing is read), `verdicts` (per entry: `accepted`, `ignored`, `skipped` or `refused <reason>`), `problems` (`Forked(position=p,len=n)`, `RolledBack(had=h,len=l)`), `state` {`name`, `titles` (sorted), `members` [{`user`, `role`}], `key_owners`, `owners_version`, `keys`, `read_everything`} | Judges the log as that member's device would (4.6–4.8). An op is `skipped` when it isn't refused and the reader holds no key for its epoch. |
| `log-compare` | as `log-judge` without `start`, plus `served_len` and `served` (the relay's log when asked again) | `problems`, `cursor`, `head` {`len`, `hash`}, `titles` | Reads `entries`, is told the relay has `served_len`, compares from the start and rewinds (4.7.3, 4.7.4). |

### 5-keys.json

Wraps, sealed invites, pairing blobs, helper parts and splits are made with fresh randomness, so their bytes are inputs here and a runner checks them by opening them. A refusal is `{"refused": "<reason, for people>"}`: any refusal matches, whatever its wording. The only other field that must match on a refusal is `first_unknown_word` on `phrase-read`.

| kind | input | expect | what a runner does |
|---|---|---|---|
| `phrase-encode` | `kind` (`recovery`, `seed`), `data` (32) | `phrase` (24 words, or null) | Spells `data` with that kind's checksum domain; a seed whose two checksums are equal has no phrase. |
| `phrase-read` | `text` | `kind`, `data`, `seed`; or `refused`, `first_unknown_word` (1-based or null) | Reads a typed phrase (5.2). |
| `identity-keys` | `seed` | `sign`, `agree`, `user_id`, `kem_ek` (1184), `signed_kem_key` (1313) | Derives the identity's keys. |
| `recovery-secret` | `recovery_secret` | `seed`, `user_id`, `recovery_key` | Derives the seed, its user id and the public recovery key. |
| `signed-kem-key` | `bytes` | `user_id`, or refused | Parses and verifies a signed ML-KEM key. |
| `inbox` | `seed` | `list_id`, `epoch` (0), `key` | Derives the Inbox's id and epoch-0 key. |
| `link-keys` | `secret`, `link_id` | `auth`, `agree`, `kem_ek` | Derives a share link's public keys. |
| `key-commitment` | `list_id`, `epoch`, `key` | `commitment` | The key commitment. |
| `member-wrap-open` | `seed`, `list_id`, `epoch`, `wrap` | `key`, or refused | Opens a `0x01` or `0x02` member wrap. |
| `link-wrap-open` | `secret`, `link_id`, `list_id`, `epoch`, `wrap` | `key`, or refused | Opens a `0x01` or `0x02` link wrap. |
| `share-url-parse` | `url` | `link_id`, `secret`, `list_id`, `creator`, or refused | Parses a share URL; the link id in any of the four UUID forms of 5.6. |
| `key-announcement` | `bytes`, optional `key` | `list_id`, `epoch`, `commitment`, `reason`, `signer_user_id`, `recipients`, `links`, `commits` (with `key`), or refused | Parses and verifies an announcement. |
| `key-grant` | `list_id`, `target` (`{"member": id}` or `{"link": id}`), `wraps` [{`epoch`, `wrap`}], `signer_sign`, `signer_agree`, `signature` | `signer_user_id`, or refused | Verifies a grant's signature. |
| `owners-statement` | `bytes` | `list_id`, `number`, `signer_user_id`, `owners`, or refused | Parses and verifies an owners statement. |
| `pairing-link` | `url` | `channel`, `public`, or refused | Parses a pairing link: trimmed, split at the first `#`, the text before it ending in `/pair` once trailing `/`s are removed. |
| `pairing-open` | `request` (channel ‖ X25519 secret, 48 bytes), `blob` | `seed`, `recovery_secret` (or null), `origin`, or refused | Opens the blob and reads `seed ‖ n ‖ secret ‖ origin`; `n` is 0 or 32, the origin UTF-8 (it may be empty). The secret isn't checked against the seed. |
| `contact-link` | `url` | `sign`, `agree`, `secret`, `link_id`, or refused | Parses a contact link (what follows the last `#`, trimmed) and derives its id. Its keys are checked as 5.1 says, so this kind also pins how an Ed25519 key decodes. |
| `invite-open` | `seed`, `list_id`, `contact_secret`, `sealed` | `creator`, `inviter_user_id`, `role` (1–3), `kind` (0–2), `list_name`, `profile`, `through`, `invite_id`, or refused | Opens a sealed invite; `through` says whether its tag matches `contact_secret`. |
| `recovery-pin` | `bytes` | `user_id`, `recovery`, or refused | Parses a pin and verifies both signatures. |
| `move` | `bytes`, `pinned_recovery` | `old_user_id`, `new_user_id`, `new_recovery`, or refused | Verifies a move against the pinned recovery key. |
| `helper-combine` | `parts` (84 bytes each) | `recovery_secret`, `owner`, or refused | Combines helper parts: all of one split, no `x` twice, at least `k`; interpolates over the first `k` in the order given. |
| `help-open` | `request` (request id ‖ X25519 secret, 48 bytes), `blob` | `part`, or refused | Opens a sealed helper part. |

### 6-relay.json

Answers are given twice: as bytes and as their meaning in JSON (`variant` plus its fields). The `relay-*` kinds are for relays only; a client skips them. Randomness the relay draws itself (the challenge nonce) is left out of the expected answer.

| kind | input | expect | what a runner does |
|---|---|---|---|
| `response-body` | `body`; `get_chunk_status` (only for a chunk download) | `status`, `response`; optionally `older_reader`, `canonical: false` | Decodes the body (for a chunk download with status 200 the body is the raw chunk) and compares the meaning and the HTTP status. Writing it back gives the same bytes, unless `canonical` is false: then the body is your encoding followed by bytes to ignore (after a fetch's answer, what follows the base, or bytes in its place that aren't one). `older_reader` is what a reader that stops after the first value makes of it. `Entries` has `base` (`null` if none was sent); `Compacted` is `Error(NoAccess)` with `base`. |
| `response-unreadable` | `body` | `readable: false` | Refuses the body as an answer and treats it like a network failure. |
| `error-codes` | `bodies` (an `Error` body per code, in index order) | `codes` [{`code`, `status`}] | Decodes each body and checks the code's name and HTTP status. |
| `request-http` | `method`, `path`, `body` | `request` (`route` plus fields, named as in [6.1 Routes](../6-relay.md#routes)), `needs_session`, `canonical` | Parses the request as a relay does. If `canonical`, writing it back gives the same method, path and body. |
| `request-refused` | `method`, `path`, `body` | `error` (`NotFound`, `BadRequest`), `because` (`method`, `route`, `path`, `body`) | A relay refuses it with that error. The vectors send no token: a relay parses a request before it looks at the session (6.2), so the answer is the same with one. |
| `auth-signature` | `challenge` (a `Challenge` body), `signer` (`{person}`, or `{link_secret, link}` for a guest) | `signed_purpose` (1–3), `public_key`, `signature` | Builds the signed message from the challenge and signs it with Ed25519 (deterministic). |
| `auth-verify` | `challenge`, `public_key`, `signature` | `valid` | Verifies the signature over that challenge's message. |
| `pow` | `nonce`, `solution`, `bits` | `valid`, `zero_bits`, `hashed`, `digest` | Hashes `"todomu/v1/pow\0" ‖ nonce ‖ solution(8, BE)`, counts the leading zero bits and compares with `bits`. |
| `pow-solve` | `nonce`, `bits` | `solution` (`null` over the maximum), `max_bits` | Tries 0, 1, 2, … and returns the first answer; refuses more than 32 bits. |
| `client-login` | `origin`, `person` or (`share_url`, `guest_key`), `register_first`, `challenge`, optional `session` | `challenge_request` (`method`, `path`, `body`, `bearer`), `accepted`, `answer` (or `null`); with a session also `session_accepted`, `next_bearer` | Runs a client's login against these answers: checks the origin, the purpose, the 32-bit cap and, for a guest, the session's list. |
| `receive-stamp` | `received_at_ms`, `entry` | `hour`, `served` | Stamps the entry (`01 ‖ hour(4, BE) ‖ entry`) and reads it back. |
| `served-entry-refused` | `served` | `refused` | Refuses the served entry. |
| `limits` | `{}` | the protocol's limits that show in encodings; `relay`: Todomu's relay defaults | Compares with its own constants. Clients must not rely on the defaults. |
| `relay-challenge` | `origin`, `rate_limits: false`, `now_ms`, `purpose`, `open_before` | `status`, `response` (without the nonce) | Relays only: opens `open_before` challenges, then compares the answer to the next. |
| `relay-exchange` | `origin`, `rate_limits: false`, `register_pow_bits: 0`, `now_ms`, `person`, `calls` [{`method`, `path`, `body`}] | `session_expires_in_ms`, `answers` [{`status`, `response`}] | Relays only: registers the person by challenge and register, makes the calls with that session and compares the answers. |

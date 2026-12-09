# 6. The relay

The relay keeps each list's log and passes it between devices. It can't
read what is in it. It decides only who you are, which lists you may use,
when each entry arrived, and how much you may send. Devices still judge
every entry themselves ([4. The log](4-log.md)); the relay is a second
line, never the authority.

This section is the relay's HTTP API as a client sees it. The reference
code is `core/crates/protocol` (wire types and routes), `server/relay`
(the rules) and `server/app` (HTTP). The client side is
`core/crates/sync/src/remote.rs` (`SyncEngine`).

## 6.1 Base URL and transport

- **The origin.** A relay is named by its origin: scheme, host and port,
  with no path and no trailing slash. Todomu's own relay is
  `https://sync.todomu.app`. The relay binds this exact string into every
  login challenge, so a client MUST be configured with it exactly.
- **The prefix.** Every API route is under `/v1`. `GET /health` answers
  `200` with the text `ok`; it is not part of the API.
- **TLS** is terminated in front of the relay. A client SHOULD refuse
  plain `http://` origins other than a local development host.
- **Methods:** `GET`, `POST`, `PUT`, `DELETE`. Any other method is answered
  `NotFound`. Browsers' `OPTIONS` preflights are answered by CORS (below).
- **Requests** send their body as `application/octet-stream` and SHOULD
  send `Content-Length`. Authenticated routes take
  `Authorization: Bearer <token>`, with exactly that prefix.
- **Responses** are `application/octet-stream` with
  `Cache-Control: no-store`. An error that says when to retry also carries
  `Retry-After`, in whole seconds, rounded up.
- **Long polls.** `POST /v1/watch` is held open for up to 25 s. Anything
  between the client and the relay MUST allow at least 30 s.
- **Browsers.** The relay answers CORS only for the web app origins it is
  configured with (`TODOMU_WEB_ORIGINS`). For those it allows
  `GET, POST, PUT, DELETE`, the headers `Authorization, Content-Type,
  Accept`, exposes `Retry-After`, and lets preflights be cached 600 s.
  Other origins get no CORS headers. Native apps send no `Origin` and are
  not affected.

### Paths

| segment | form |
|---|---|
| `{list}`, `{link}` | a list or share link id as a UUID: lowercase, hyphenated, 36 characters |
| `{channel}`, `{request}` | 16 bytes as 32 lowercase hex digits |
| `{hash}` | a SHA-256 as 64 lowercase hex digits |
| `?device=` | 16 bytes as 32 lowercase hex digits |
| `?after=`, `?limit=` | decimal, `u64` and `u32` (see below) |

Every id has exactly one path. Uppercase, braces, wrong lengths or other
digits are `BadRequest`. Only the two `entries` routes read a query: they
refuse any key they don't know (`BadRequest`). Other routes ignore the
query.

Query numbers are the exception to "exactly one spelling". A client MUST
write them as plain decimal digits, without a sign or leading zeros. The
reference relay reads them with Rust's `str::parse`, so it also takes a
leading `+` and leading zeros, and when a key is repeated the last value
wins (`after=x&after=1` reads as `after=1`). A relay MAY refuse those
spellings; a client never sends them.

The relay reads a query as it comes. It splits it at `&` and skips
empty pairs (`?&after=1&&limit=1&` reads as `after=1&limit=1`). It splits
each pair at its first `=`; a pair without `=` (`?after&limit=1`) is
`BadRequest`, whatever its key. Keys match exactly, in lowercase. Neither
the path nor the query is percent-decoded: `after=%31` is not `after=1`,
and is `BadRequest`.

### Routes

Each route has a name, the reference's (its type `Request`), which the
test vectors use. The name is not on the wire: a route is its method and
path, and no body carries a route's index. The fields are named as in the
sections below and in the vectors; a path's fields are its segments, an
`Append`'s `device` and a `Fetch`'s `after` and `limit` are in the query,
the rest is the body. "Session" says whether the route takes one.

| route | method and path | session | fields |
|---|---|---|---|
| `Challenge` | `POST /v1/auth/challenge` | no | `purpose` |
| `Register` | `POST /v1/auth/register` | no | `nonce`, `sign_key`, `agree_key`, `signature`, `pow` |
| `Login` | `POST /v1/auth/login` | no | `nonce`, `user`, `signature` |
| `LinkLogin` | `POST /v1/auth/link` | no | `nonce`, `link`, `signature`, `pow` |
| `Lists` | `GET /v1/lists` | yes | |
| `Append` | `POST /v1/lists/{list}/entries[?device={device}]` | yes | `list`, `device` (optional), `entries` |
| `Fetch` | `GET /v1/lists/{list}/entries?after={after}&limit={limit}` | yes | `list`, `after`, `limit` |
| `PutLink` | `PUT /v1/lists/{list}/links/{link}` | yes | `list`, `link`, `auth_key` |
| `Watch` | `POST /v1/watch` | yes | `lists`, each a `list` and `read` |
| `PutPush` | `PUT /v1/push` | yes | `device`, `service`, `token` |
| `PutPairing` | `PUT /v1/pair/{channel}` | yes | `channel`, `blob` |
| `GetPairing` | `GET /v1/pair/{channel}` | no | `channel` |
| `WebPushKey` | `GET /v1/webpush/key` | no | |
| `PutWebPush` | `PUT /v1/webpush` | yes | `endpoint`, `schedule`, each a `minute` and `payload` |
| `DeleteWebPush` | `DELETE /v1/webpush` | yes | `endpoint` |
| `PutRecoveryPin` | `PUT /v1/recovery-key` | yes | `pin` |
| `PostMoved` | `POST /v1/moved` | no | `statement` |
| `Moves` | `GET /v1/moved` | yes | |
| `PutChunk` | `PUT /v1/lists/{list}/files/{hash}` | yes | `list`, `hash`, `chunk` (the raw body) |
| `GetChunk` | `GET /v1/lists/{list}/files/{hash}` | yes | `list`, `hash` |
| `HaveChunks` | `POST /v1/lists/{list}/files/have` | yes | `list`, `hashes` |
| `WantChunks` | `POST /v1/lists/{list}/files/wanted` | yes | `list`, `hashes` |
| `Wanted` | `POST /v1/files/wanted` | yes | `lists` |
| `PutHelp` | `PUT /v1/help/{request}` | yes | `request`, `blob` |
| `GetHelp` | `GET /v1/help/{request}` | no | `request` |

A method and path that match no row are `NotFound`. One that matches a
row's shape with a malformed segment is `BadRequest`.

## 6.2 Bodies

Every request and response body is

```
0x01 ‖ postcard(value)
```

`0x01` is the body version (`BODY_V1`). [Postcard](https://postcard.jamesmunns.com/wire-format)
is a compact binary serde format. There are two exceptions, both on the
file routes: a chunk upload's body and a chunk download's `200` body are
the raw chunk, with no version byte and no framing.

`GET` routes send no body. The relay ignores one if sent.

### Notation

Bodies are postcard, as in the README's [Postcard](README.md#conventions)
convention, varints included. This section writes postcard values as
fields in order, with these short names:

| type | bytes |
|---|---|
| `u8` | one byte |
| `varint` | an unsigned integer as a varint, `u64` or `u32` (see the widths below) |
| `[N]` | exactly `N` raw bytes, no length (a fixed-size array) |
| `bytes` | a byte string: `varint(n) ‖ n bytes` |
| `str` | a text: `varint(n) ‖ n bytes` of UTF-8 |
| `seq<T>` | `varint(count) ‖ T ‖ T ‖ …` |
| `opt<T>` | an `Option`: `0x00`, or `0x01 ‖ T` |
| `bool` | `0x00` or `0x01` |
| `(T, U)` | `T ‖ U` |
| `enum` | `varint(variant index) ‖ the variant's fields` |
| `id` | a list or share link id, a UUID: `0x10 ‖ [16]` |
| `user` | a user id, `[32]` (`UserId`; [5. Keys and people](5-keys.md)) |

Every `varint` in a body has one width. A `u64` takes up to 10 bytes, a
`u32` up to 5 ([Postcard](README.md#conventions)); a value past its width
doesn't decode, so the relay answers `BadRequest` and a client finds the
answer unreadable.

| `varint` | width |
|---|---|
| `Challenge.issued_at_ms` | `u64` |
| `Session.expires_in_ms` | `u64` |
| `ListInfo.len`, `ListInfo.invite` | `u64` |
| `Appended.len` | `u64` |
| `Entries.len`, and the log base after `Entries` or `Error(NoAccess)` | `u64` |
| `Error.retry_after_ms` | `u64` |
| `pow` in register and in a guest's login | `u64` |
| a watch's `read` | `u64` |
| a web push entry's `minute` | `u32` |
| an `enum`'s variant index | `u32` |
| the count of a `bytes`, `str` or `seq` | the reader's word size, as the README says |

### Responses

Every response carries a `Response` body, errors included. The HTTP
status mirrors it for proxies and logs: `200` for any answer but `Error`,
and the error's status (below) for that. A client reads the body, not the
status. A body that decodes is the answer, whatever status came with it:
a `200` carrying an `Error` is that error. A body that doesn't decode
is no answer, whatever its status ([Errors](#errors)). The one place the
status counts is a chunk download, whose `200` body is the raw chunk
([Download a chunk](#download-a-chunk)).

| index | variant | fields |
|---|---|---|
| 0 | `Challenge` | `origin: str`, `purpose: enum Purpose`, `nonce: [32]`, `issued_at_ms: varint`, `pow_bits: u8` |
| 1 | `Session` | `token: str`, `expires_in_ms: varint`, `list: opt<id>` |
| 2 | `Lists` | `seq<ListInfo>` |
| 3 | `Appended` | `len: varint` |
| 4 | `Entries` | `entries: seq<bytes>`, `len: varint` (then the log base, see [Fetching](#fetching)) |
| 5 | `Done` | |
| 6 | `Changed` | `seq<id>` |
| 7 | `Error` | `code: enum ErrorCode`, `retry_after_ms: opt<varint>` |
| 8 | `Pairing` | `bytes` |
| 9 | `WebPushKey` | `bytes` (65) |
| 10 | `Moves` | `seq<bytes>` |
| 11 | `Chunk` | `bytes`; never sent: a chunk download's `200` body is the raw chunk. The reference decoder reads `01 0b ‖ bytes` as a `Chunk`, so a reader SHOULD accept it too |
| 12 | `Have` | `seq<bool>` |
| 13 | `Wanted` | `seq<(id, seq<[32]>)>` |
| 14 | `Help` | `seq<bytes>` |

`ListInfo` is `id: id`, `len: varint`, `creator: user`,
`invite: opt<varint>`. `invite` was added later (ADR 0022), inside the
sequence ([How the API changes](#how-the-api-changes-within-v1)).

Examples:

```
01 05                     Done
01 06 00                  Changed, nothing changed
01 07 04 00               Error(NoAccess)
01 07 09 01 dc 0b         Error(RateLimited, retry after 1500 ms)
```

### Errors

| index | `ErrorCode` | status | meaning |
|---|---|---|---|
| 0 | `BadRequest` | 400 | malformed path, query, body or entry |
| 1 | `Unauthenticated` | 401 | no session, or it expired: log in again |
| 2 | `ChallengeFailed` | 401 | the challenge is unknown, used, expired or for another purpose, or the signature or proof of work doesn't verify |
| 3 | `Unregistered` | 404 | a login for an identity the relay has never seen: register |
| 4 | `NoAccess` | 403 | not a current member of the list, or a link that no longer works; also an unknown list |
| 5 | `NotFound` | 404 | an unknown route, an empty pairing mailbox, a chunk the mailbox doesn't hold, an identity without a recovery pin; also a feature this relay doesn't offer |
| 6 | `Conflict` | 409 | something is already there and differs |
| 7 | `TooLarge` | 413 | an entry, batch, body or list of ids is over its limit |
| 8 | `QuotaExceeded` | 403 | a list, mailbox or plan limit is reached |
| 9 | `RateLimited` | 429 | too many requests; wait `retry_after_ms` |
| 10 | `Internal` | 500 | the relay failed; try again later |
| 11 | `Moved` | 403 | this identity moved to a new one ([5. Keys and people](5-keys.md)) and can't log in any more |

- After `RateLimited`, a client MUST NOT send another call that takes
  from the same bucket ([Rate limits](#rate-limits)) until
  `retry_after_ms` has passed. That is any route that takes from it, not
  only the one refused: a fetch and `GET /v1/lists` share a bucket. A
  client can't always tell which bucket refused it, so the simple way is
  the reference's: a `RateLimited` ends the round, and the next round,
  every route in it, starts no sooner than the wait. The reference goes
  on with the round in a few cases: after `files/wanted` it asks in no
  list until the wait, at least a minute, is over; after a push token it
  goes on; after a web push schedule, a recovery pin, a move or a
  snapshot it tries again next round; after any other file route it
  makes no more file calls that round. Those last two may come back
  before the wait is over (see [Known issues](README.md#known-issues)).
  After a round that ended on an error, the reference's apps wait the
  longer of `retry_after_ms` and a backoff that starts at a second and
  doubles with each failed round, up to a minute.
- The relay answers an unknown list `NoAccess`, never `NotFound`, so it
  doesn't tell who may know a list id that it exists.
- A body that doesn't start with `0x01` or doesn't decode (a proxy's
  HTML error page, say) is not an answer. A client MUST treat it like a
  network failure for that request.

The relay first reads the request, in this order: the method (any other
is `NotFound`), the body's size (`TooLarge`, [Sizes](#sizes)), then the
route, its path, query and body ([Routes](#routes): `NotFound` for no
such route, `BadRequest` for a malformed segment, query or body). Only a
request that parses goes on. So a request that is too large or malformed
is refused before the session is looked at: without a token it is still
`TooLarge` or `BadRequest`, not `Unauthenticated`.

Then, on every authenticated route, the relay checks, in this order: the
session (`Unauthenticated`), whether the identity moved (`Moved`), the
rate limit (`RateLimited`), then the route's own rules. A rate limit is
spent even when the call is then refused. The file routes differ: their
buckets (6.11) come after access and the mailbox's own rules. A chunk upload
checks, in order: the session, a move, the size, access, the disk floor,
the mailbox quota, the upload buckets, then the hash. A download checks
the reads bucket, access, whether the chunk exists, then the download
bucket.

## 6.3 Signing in

There are no passwords. A device proves it holds a key by signing a
challenge from the relay.

### The challenge

`POST /v1/auth/challenge`, no session. Body: `purpose: enum Purpose`.

| index | `Purpose` | for | proof of work |
|---|---|---|---|
| 0 | `Register` | an identity's first contact (`POST /v1/auth/register`) | `TODOMU_REGISTER_POW_BITS`, 20 on Todomu's relay |
| 1 | `Login` | a registered identity (`POST /v1/auth/login`) | none (`pow_bits` 0) |
| 2 | `LinkAccess` | a browser guest holding a share link's secret (`POST /v1/auth/link`) | `TODOMU_LINK_POW_BITS`, 16 on Todomu's relay |

The answer is `Challenge`: the relay's origin, the purpose, a random
32-byte nonce, the relay's clock in Unix milliseconds, and `pow_bits`.

```
→ POST /v1/auth/challenge   01 01
← 200  01 00 17 68747470733a2f2f73796e632e746f646f6d752e617070
         01 <nonce, 32 bytes> 80d095ffbc31 00
```

(origin `https://sync.todomu.app`, purpose `Login`, issued at
1,700,000,000,000 ms, no proof of work.)

- A client MUST check that `origin` is exactly the origin it was
  configured with, and that `purpose` is the one it asked for. Otherwise
  it MUST stop: a hostile service may be relaying another relay's
  challenge.
- A challenge is single use, valid for 2 minutes from `issued_at_ms`, and
  held in the relay's memory (a restart forgets it). The relay takes it
  out on the first answer, right or wrong.
- The relay holds at most 100,000 open challenges. Past that it answers
  `RateLimited` with the challenge lifetime as the wait.
- Errors: `RateLimited` (see [Limits](#611-limits); a challenge refused for
  the limit costs nothing).

### The signature

The client signs, with Ed25519:

```
"todomu/v1/auth\0" ‖ 0x01 ‖ purpose(1) ‖ issued_at_ms(8, BE) ‖ nonce(32)
  ‖ origin_len(2, BE) ‖ origin(UTF-8)
```

Here `purpose` is `1` register, `2` login, `3` link access
(`AuthPurpose`). These numbers are not the wire indexes of `Purpose`
above, which count from 0. A member signs with its identity's signing key;
a guest with its share link's auth key. Both keys, and the user id, are in
[5. Keys and people](5-keys.md). The signature goes on the wire as its
64 raw bytes.

### Proof of work

When `pow_bits > 0`, the client finds a `solution` (`u64`) such that

```
SHA-256("todomu/v1/pow\0" ‖ nonce(32) ‖ solution(8, BE))
```

starts with at least `pow_bits` zero bits, counted from the most
significant bit of the first byte. Each bit doubles the expected work:
20 bits is about a million hashes. Any solution that meets the bound
counts; the reference client tries 0, 1, 2, … in turn. With `pow_bits`
0 every solution counts and the client sends 0.

A client MUST refuse a challenge asking for more than 32 bits
(`pow::MAX_BITS`): such a relay is broken or hostile.

Known answer: for the nonce of 32 bytes `0x2a`, the first solution for 8
bits is 199 (12 zero bits), and for 16 bits 29,698 (17 zero bits).

### Register

`POST /v1/auth/register`, no session. Body:

```
nonce: [32]  sign_key: [32]  agree_key: [32]  signature: [64]  pow: varint
```

`sign_key` and `agree_key` are the identity's public keys
([5. Keys and people](5-keys.md)). The answer is a `Session`: registering
is also the first login. The relay stores the public keys and the day of
registration. Registering an identity it already has is a plain login,
after the proof of work. So a new device of an existing identity MAY
register instead of logging in.

Errors, in the order they are checked: `ChallengeFailed` (the challenge,
its purpose, its age or the proof of work), `BadRequest` (a key that isn't
a valid Ed25519 or X25519 public key), `ChallengeFailed` (the signature),
`Moved`.

### Log in

`POST /v1/auth/login`, no session. Body:

```
nonce: [32]  user: [32]  signature: [64]
```

Errors, in order: `ChallengeFailed` (the challenge), `Unregistered`,
`ChallengeFailed` (the signature), `Moved`. On `Unregistered` the client
registers.

A client SHOULD register right away, without trying a login first, when
it has never had a session from this relay for this identity. That
saves a round trip and a token from the login bucket
([Limits](#611-limits)).

### A guest's login

`POST /v1/auth/link`, no session. Body:

```
nonce: [32]  link: id  signature: [64]  pow: varint
```

The signature is by the link's auth key, which the member who made the
link registered ([Share links](#67-share-links)). The answer is a `Session`
whose `list` is the list the link opens. The session can reach only that
list.

- A client MUST check that `list` is the list its share URL names, and
  stop otherwise ([5. Keys and people](5-keys.md): share links pin their
  list).
- Errors, in order: `ChallengeFailed` (the challenge or proof of work),
  `NoAccess` (an unknown link), `ChallengeFailed` (the signature),
  `NoAccess` (the link was never given a key in its list).
- A link removed by a key rotation still logs in. Its session then reads
  the log up to its removal and nothing after, like a removed member.

### Sessions

```
Session = token: str  expires_in_ms: varint  list: opt<id>
```

- **The token** is opaque. A client MUST NOT read anything into it. It
  sends it as `Authorization: Bearer <token>`. It is a secret: a client
  that keeps it across launches MUST store it sealed.
- **The lifetime** is relative: the session ends `expires_in_ms` after the
  answer, by the client's own clock (24 hours on Todomu's relay). So a
  device whose clock is wrong still knows when to log in again. The
  reference client logs in again 5 minutes before the end.
- Sessions survive a restart of the relay. A relay that loses its session
  key logs everyone out.
- On `Unauthenticated` a client drops its session and logs in again.
- A token belongs to one relay. A client MUST NOT send it to another.

## 6.4 Who may use a list

The relay can't read ops or roles. It decides access from the only
framing it can read: signed key announcements (`KeyEpoch`), key grants
(`KeyGrant`) and owner statements (`Owners`), whose formats are in
[4. The log](4-log.md) and [5. Keys and people](5-keys.md). Whoever
receives a list key may read and append; nobody else may.

The relay keeps, per list: the creator, the current epoch, the **key
owners** (who may rotate keys, grant history and restate the owners), the
owners' statement number, and an access state for each member and link:

- **current:** may read and append, and use the file mailbox;
- **read until `n`:** removed by a rotation at position `n − 1`. May read
  positions `0 … n − 1`, so the rotation that removed them, and nothing
  after. May not append or use files.

It applies each appended entry in log order:

| entry | effect |
|---|---|
| genesis: the first entry of a new list, a `KeyEpoch` for epoch 0, reason `ListCreated`, for this list, signed by the uploader | creates the list. The creator is the only key owner. The creator and every recipient and link in it become current. |
| `KeyEpoch` for the next epoch, for this list, signed by the uploader, who is a key owner | every current member and link drops to *read until here* (this position + 1). Then its recipients and links become current. Key owners it gave no key stop being key owners; if none are left, its signer stays one. Their invites go ([Invitations](#invitations)). |
| `KeyGrant` signed by the uploader, who is a key owner, whose signature verifies | its member or link becomes current |
| `Owners` for this list, signed by the uploader, who is a key owner, with the next statement number | the key owners become exactly its set |
| `Moved`, appended by the relay itself | if the old identity was a key owner, the new one takes its place |
| `Op`, `Invite`, `Snapshot` | nothing |
| anything that fails these checks | stored, but changes nothing (devices reject it too) |

"Signed by the uploader" means by the identity of the session that
appends it. A guest's session is no identity, so a guest's entries never
change access. Epochs are counted the way devices count them: only the
next number, from a key owner, counts. So when two owners rotate at once,
the relay follows the same winner as the devices.

Removing someone takes a rotation that leaves them out. A device the
relay refuses but whose log says it is still a member keeps its changes
and tries again; one whose log shows it was removed drops them.

## 6.5 Lists and logs

### Listing my lists

`GET /v1/lists`, session. Answer: `Lists`.

- **A member** gets every list where it is current, each with
  `len` (entries in the log, counting any the relay compacted away),
  `creator` (who signed the genesis) and `invite` (where the newest
  invite for this member sits in the log, if any).
- **A guest** gets its one list, with the length it may read, and no
  invite.

A new device finds its lists here. It MUST follow on its own only the
lists whose `creator` is its own identity (or one that moved to it,
[Moves](#moves-and-recovery-pins)). Anyone else's list it joins only from
an invitation that names the creator: a relay could otherwise slip in a
list of its own.

### Appending

`POST /v1/lists/{list}/entries[?device={device}]`, session. Body:

```
entries: seq<bytes>
```

Each entry is one log entry as [4. The log](4-log.md) encodes it,
unstamped. The answer is `Appended { len }`, the log's length after the
append.

- **In order, all or nothing.** The entries go in one after another at
  the end of the log, or none does.
- **A new list.** Appending to a list id the relay doesn't know creates
  it, if the session is a member's and the first entry is a valid
  genesis signed by that member (see above). Otherwise `NoAccess`.
- **`device`** is the sender's push device id ([Push](#69-push)): the relay
  doesn't wake that device for this append. Optional.
- **No deduplication.** An append whose answer was lost is sent again
  and lands twice. Readers tolerate that ([4. The log](4-log.md)).
- An empty `entries` answers the current length (the session still needs
  current access).

Errors, in the order they are checked:

| error | when |
|---|---|
| `TooLarge` | more than 500 entries, or an entry over 16 MiB |
| `BadRequest` | an entry that doesn't decode as a log entry |
| `TooLarge` | an entry over 256 KiB that isn't a lone snapshot |
| `BadRequest` | a `Moved` entry (only the relay writes those), or a snapshot that isn't alone in its append |
| `NoAccess` | the list exists and the session isn't current there; or it doesn't, and this isn't a member's valid genesis |
| `QuotaExceeded` | a new list, and its creator already made 1,000 |
| `BadRequest`, `NoAccess`, `Conflict` | a snapshot the relay won't take ([Snapshots](#snapshots-and-compaction)) |
| `QuotaExceeded` | the log would pass 250,000 entries or 64 MiB from its base (a snapshot goes in all the same) |
| `TooLarge` | an invite whose sealed part is over 4,096 bytes |
| `NoAccess` | an invite from someone who isn't a key owner, or for someone who isn't current |

A whole append's body MUST fit 34 MiB. The reference client sends at
most 200 entries and about 4 MiB per append, and an invite alone, so one
refused invite doesn't take others with it.

### Receive stamps

The relay stores and serves each entry as it received it, prefixed with
the hour it arrived:

```
0x01 ‖ hour(4, BE) ‖ entry
```

`hour` is `floor(ms / 3,600,000)` by the relay's clock: hours since the
Unix epoch. `0x01` is the stamp's version (`RECEIVED_V1`). A device keeps
the entry stamped. What the stamp means for clocks is in
[4. The log](4-log.md). The stamp's bytes count towards the list's 64 MiB;
the 256 KiB entry limit is on the entry as uploaded.

### Fetching

`GET /v1/lists/{list}/entries?after={after}&limit={limit}`, session. Both
parameters are required.

Positions count from 0 and never change. `after` is how many entries the
client has read: the cursor. The answer holds the stamped entries at
`after`, `after + 1`, …, at most `limit` of them (the relay caps `limit`
at 1,000), and `len`, how many entries this session may read in all:

```
01 04 seq<bytes> varint(len) varint(base)
```

- `after + n == len` means caught up. Fewer than `limit` entries with
  `after + n < len` doesn't happen.
- For someone who may *read until `n`*, `len` is at most `n`.
- `limit` 0, or `after ≥ len`, gives no entries and the length.
- `len < after` means the log is shorter than what the client read: a
  rollback ([4. The log](4-log.md)).
- `base` is the first position the relay still stores
  ([Snapshots](#snapshots-and-compaction)). It comes after the end of the
  `Entries` value, so a decoder that doesn't know it stops before it.
  Todomu's relay always sends it, `0` for a list never compacted.
- After `Entries` and after `Error(NoAccess)`, on any route, a reader
  that knows the base reads the first value after the end as the base,
  a `u64` varint. Bytes after the base are ignored. If what follows the
  end doesn't read as a `u64` varint (nothing, a varint cut short, or one
  longer than 10 bytes), there is no base, and the answer stands without
  one: `Entries` without a base, or a plain `NoAccess`. It is not
  unreadable.
- A `NoAccess` with a base is `Compacted`, whatever its `retry_after_ms`
  (the relay sends none with it).
- So new data after either of those two MUST come after the base, never
  in its place.
- Errors: `NoAccess` (no access, or an unknown list), `BadRequest`
  (a missing or malformed parameter, an unknown query key).

The reference client fetches 500 at a time, list by list, until each list
is caught up.

### Snapshots and compaction

A relay may drop the part of a log a snapshot stands in for. The snapshot
itself, and what devices do with one, are in [4. The log](4-log.md). The
API's side:

- **Sending one.** A snapshot is appended alone. It is taken only from a
  key owner who signed it, for this list, at exactly the log's current
  end. Its signature, list id or body hash wrong, or signed by someone other
  than the uploader: `BadRequest`. Not a key
  owner: `NoAccess`. Someone appended first: `Conflict` (snapshot again
  from the new end). Up to 16 MiB, and past the list's caps.
- **Compacting.** When an append takes a log past 125,000 entries or
  32 MiB from its base, and a newer snapshot is there, the relay drops
  everything before the latest snapshot. That snapshot's position is the
  new base.
- **A fetch from before the base** is answered `403`:

  ```
  01 07 04 00 varint(base)
  ```

  That is `Error(NoAccess)` with the base after it. A client that knows
  compaction starts again from the snapshot at `base`; one that doesn't
  takes the list as one it can't read, and goes on with the others.
- **One exception:** a member fetching exactly the position of its own
  newest invite gets that one entry, even before the base.
- A client SHOULD send snapshots only to a relay that sent a base: a
  relay from before compaction would keep a snapshot as an entry it can't
  use.

### Invitations

An invitation travels in the list's log as an `Invite` entry
([5. Keys and people](5-keys.md)), sealed to the invitee. The relay can't
open it. It takes one only from a key owner, only for someone who is
current in the list, and only up to 4,096 bytes sealed (checked against
the log up to that entry, so an invite may follow its grant in the same
append).

The relay remembers where each person's newest invite sits, per list. A
newer invite replaces it. It goes when the person loses access. The
invitee learns it three ways:

- `GET /v1/lists` gives the position as `invite`;
- `GET /v1/lists/{list}/entries?after={invite}&limit=1` gives just that
  entry;
- an open watch of the invitee ends at once, naming that list, even if it
  doesn't watch it ([Watching](#66-watching)).

There is no other inbox at the relay. Contacts live in the personal list
([1. The data model](1-model.md)).

## 6.6 Watching

`POST /v1/watch`, session. Body:

```
lists: seq<(list: id, read: varint)>
```

Each pair is a list and how many of its entries the client has read
(`read`, a `u64`). The
answer is `Changed` with the lists that need a round.

- **At once,** if any listed log the session may read is longer than the
  length given.
- **Otherwise the relay waits,** up to 25 s, for one of:
  - an append to one of the listed lists that makes it longer than given;
  - an invite for this member, in any list: the answer names that list,
    which the device may not follow yet;
  - a new request for files in one of the listed lists, or an upload that
    answers one ([Files](#68-files)), if the session may use that list's
    mailbox. The answer names the list, though its log didn't grow.
- **After 25 s** it answers `Changed` with no lists.

Lists the relay doesn't know, or that the session can't read, are left
out without an error. More than 2,000 lists: `TooLarge`. Watches are not
rate limited.

A client runs a round after any `Changed` that names a list, and watches
again after one that names none. An error answer (`Unauthenticated`, say)
also means: run a round, which logs in again.

## 6.7 Share links

`PUT /v1/lists/{list}/links/{link}`, session. Body: `auth_key: [32]`.
Answer: `Done`.

The member who made a share link registers its public auth key, so
guests holding the link's secret can log in ([5. Keys and people](5-keys.md)
derives the key). First write wins.

- Members only, and current in the list: otherwise `NoAccess`.
- The same link, list and key again: `Done`. The link already
  registered with another key or list: `Conflict`.
- Registering a key opens nothing by itself: a guest logs in only once
  its link was also given a key in the list ([Who may use a list](#64-who-may-use-a-list)).

## 6.8 Files

The file mailbox passes encrypted attachment chunks between a list's
devices. It is a post office, not a store: each chunk stays 14 days from
its latest upload, then goes. Devices keep the real copies and upload a
chunk again when someone asks for it. A chunk's format is in
[1.10.1 The file chunk cipher](1-model.md#1101-the-file-chunk-cipher):
`0x01 ‖ ciphertext ‖ tag`, at most 1 MiB of file plus 17 bytes. The relay doesn't read the version
byte. It checks only the size and that the chunk's SHA-256 is its name.

Who may use a list's mailbox, both ways: its current members and its
current links. Someone removed, even one who may still read part of the
log, may not: files have no position in the log to stop at. Otherwise
`NoAccess`.

### Upload a chunk

`PUT /v1/lists/{list}/files/{hash}`, session. The body is the raw chunk,
1 to 1,048,593 bytes. Answer: `Done`.

- `hash` MUST be the SHA-256 of the body: otherwise `BadRequest`. An
  empty body: `BadRequest`. Longer: `TooLarge`.
- The relay keeps the chunk 14 days from this upload. The same chunk
  again restarts the 14 days.
- If a request for this chunk was open, the upload closes it and ends the
  open watches on the list, so the asker fetches it at once. It sends no
  push.
- Errors besides the above: `NoAccess`; `RateLimited` with a wait of one
  hour while the relay's disk is nearly full; `QuotaExceeded` when the
  list's mailbox would pass 1 GB (a chunk it already holds doesn't count
  again); `RateLimited` for the upload limits ([Limits](#611-limits)).

### Download a chunk

`GET /v1/lists/{list}/files/{hash}`, session. A `200` answer's body is
the raw chunk: no version byte, no `Response`. Any other status carries
an encoded `Response` error, as everywhere.

- `NotFound` once the chunk's stay ended, or if the relay never had it.
- A client MUST check the chunk's SHA-256 against `hash` before it uses
  it.
- Errors besides: `NoAccess`, `RateLimited`.

### Which chunks the mailbox holds

`POST /v1/lists/{list}/files/have`, session. Body: `hashes: seq<[32]>`,
at most 1,024. Answer: `Have`, a `bool` per hash in the same order.

Errors: `TooLarge` (more than 1,024), `NoAccess`.

### Asking for chunks

`POST /v1/lists/{list}/files/wanted`, session. Body:
`hashes: seq<[32]>`, at most 1,024. Answer: `Done`.

A device that wants chunks the mailbox no longer has asks the list's
devices to upload them again.

- For each hash the mailbox doesn't hold and nobody asked for yet, the
  relay opens a request for 14 days from now. Asking again while it is
  open changes nothing and costs nothing; it doesn't renew it either.
- **Waking.** New requests wake every device of every current member of
  the list (a push, [Push](#69-push)) and end open watches on the list. At
  most once every 5 minutes per list: requests in between wake the list
  when the 5 minutes are up, if any is still open.
- Errors: `TooLarge` (more than 1,024), `NoAccess`, `QuotaExceeded` (the
  list would have more than 1,024 open requests, or this member or link
  more than 256 in this list), `RateLimited` (new requests, see
  [Limits](#611-limits)).
- The reference client asks once per chunk and asks again only after
  the request has ended (14 days). After `RateLimited` it doesn't ask in
  any list until the wait is over, at least a minute.

### Open requests

`POST /v1/files/wanted`, session. Body: `lists: seq<id>`, at most 2,000.
Answer: `Wanted`, each list with open requests and their hashes.

Lists whose mailbox the session may not use, and lists without open
requests, are left out. A device that holds a wanted chunk of that list
uploads it. Errors: `TooLarge`.

### When the relay drops chunks

- A chunk 14 days after its latest upload; a request 14 days after it
  was opened. From that moment they are out of service; a timer deletes
  them within about 10 minutes.
- A chunk whose file the relay lost: the next download of it answers
  `NotFound` and the relay forgets it, so it can be asked for.
- The relay never deletes a chunk because someone fetched it: it doesn't
  track who fetched what.

## 6.9 Push

### "Sync now" pushes

`PUT /v1/push`, session (members only). Body:

```
device: [16]  token: (service: enum PushService, token: bytes)
```

| index | `PushService` | token bytes |
|---|---|---|
| 0 | `Apns` | the raw APNs device token, production |
| 1 | `ApnsSandbox` | the raw APNs device token, development builds |
| 2 | `Fcm` | the FCM registration token, as UTF-8 |

Answer: `Done`.

- `device` is a random id the app picks each time it starts
  (`PushDevice`). It sends the same id with its appends as `?device=`, so
  the relay doesn't wake the device that made a change. It isn't the user
  id: another device of the same person is woken.
- A token that is empty or over 512 bytes: `BadRequest`. A guest:
  `NoAccess`.
- A relay without that push service set up answers `Done` and keeps
  nothing. A relay from before push answers `NotFound`. Push is a
  nicety: a client MUST go on with its round whatever the answer.
- The relay keeps a token 60 days from its last registration, at most 20
  per person (a new one drops the oldest), and drops it when the push
  service says it is gone. An app SHOULD register its token at every
  start.

**Who is woken.** After an append: every device of every current member
of the list, and of members this append removed (so they learn it), but
not the device named in the append's `?device=` (for a member's append;
a guest's wakes everyone). After new requests for files, and after a
move: every device of every current member. A push carries nothing:
`{"aps":{"content-available":1}}` at priority 5 for APNs, a data message
`{"sync":"1"}` at normal priority for FCM. Pushes are gathered for half a
second, and a device gets at most one every 10 seconds. A device that
gets one runs a round.

### Reminders for a closed web app

A browser may hand the relay its own reminders, each sealed to the
browser's push subscription (RFC 8291, `aes128gcm`), so the relay can send
them at their minute without reading them. What a payload holds is the
web app's business; the relay sees only its size and its minute.

`GET /v1/webpush/key`, no session. Answer: `WebPushKey`, the relay's
VAPID public key, an uncompressed P-256 point of 65 bytes. A browser
subscribes with it as its `applicationServerKey`. `NotFound` when the
relay has no web push set up.

`PUT /v1/webpush`, session (members only). Body:

```
endpoint: str  schedule: seq<(minute: varint, payload: bytes)>
```

`minute` is minutes since the Unix epoch, UTC, a `u32`. Answer: `Done`. It
replaces everything stored for this endpoint.

| rule | refused with |
|---|---|
| web push set up on the relay | `NotFound` |
| a member's session | `NoAccess` |
| `endpoint`: at most 1,024 printable ASCII bytes, `https://` on `fcm.googleapis.com`, `updates.push.services.mozilla.com`, `web.push.apple.com` or a host under `.notify.windows.com`, with a path after the host | `BadRequest` |
| at most 64 entries | `TooLarge` |
| every payload exactly 1,126 bytes (1,024 bytes padded, then sealed) | `BadRequest` |
| every minute after the current one and at most 15 days ahead | `BadRequest` |
| the endpoint belongs to whoever sent it first | `Conflict` |

`DELETE /v1/webpush`, session (members only). Body: `endpoint: str`.
Answer: `Done`. Deletes the subscription and its schedule. One the relay
doesn't know is `Done`; one that belongs to someone else is `NoAccess`;
an endpoint over 1,024 bytes is `BadRequest`. It works with web push off
too.

The relay keeps at most 10 subscriptions per person (a new one drops the
one uploaded longest ago), and deletes one not uploaded for 30 days. At
each entry's minute it sends the payload, unchanged, to the endpoint with
`Content-Encoding: aes128gcm`, `Urgency: high`, a TTL of at most 600 s and
VAPID (RFC 8292). It drops an entry more than 10 minutes late unsent, and
every entry once its minute has passed. A `404` or `410` from the push
service deletes the subscription.

## 6.10 New devices, helpers and moves

These routes carry blobs sealed elsewhere; their formats are in
[5. Keys and people](5-keys.md).

### Pairing

`PUT /v1/pair/{channel}`, session (members only). Body: `blob: bytes`, 1
to 4,096 bytes. Answer: `Done`. An identity sealed for a new device.

- A guest: `NoAccess`. Empty or too long: `TooLarge`. The channel already
  holds a blob: `Conflict`. 10,000 open channels: `RateLimited`.
- The relay holds it in memory for 10 minutes, and forgets it on a
  restart.

`GET /v1/pair/{channel}`, no session: the channel id is the capability.
Answer: `Pairing` with the blob, once; the relay deletes it as it answers.
`NotFound` if there is none (never sent, already taken, or expired).

The pairing link doesn't name a relay. The new device asks the one it is
set to use, so both devices must use the same relay; the blob then names
it as the server origin, and the new device syncs with that one
([5.3](5-keys.md#pairing-a-second-device)).

### Recovery helpers

`PUT /v1/help/{request}`, session (members only). Body: `blob: bytes`,
1 to 256 bytes. Answer: `Done`. One helper's part, sealed to a new
device's help request.

- A guest: `NoAccess`. Empty: `BadRequest`. Over 256 bytes: `TooLarge`.
- The same blob again for the same request: `Done`, stored once.
- `QuotaExceeded` past any of: 8 parts in the request, 20 parts from this
  member in 7 days (counted in memory), 100,000 parts on the relay.
- Each part stays 7 days from when it was posted.

`GET /v1/help/{request}`, no session: the request id is the capability.
Answer: `Help`, every part still kept, oldest first; an empty list if
none. Reading deletes nothing, so the new device can poll.

### Moves and recovery pins

`PUT /v1/recovery-key`, session (members only). Body: `pin: bytes`, a
signed recovery pin. Answer: `Done`. Pins the session's identity to its
recovery key, first come.

- Not a valid, verifying pin: `BadRequest`. A pin for another identity,
  or a guest: `NoAccess`. The same pin again: `Done`. Another one after
  the first: `Conflict`.

`POST /v1/moved`, no session: the signatures are the authority. Body:
`statement: bytes`, a signed move from an old identity to a new one.
Answer: `Done`.

- Not a move: `BadRequest`. The old identity has no pin: `NotFound`. The
  move doesn't verify against that pin: `ChallengeFailed`. The old
  identity already moved: `Done` for the same statement, `Conflict` for
  another. The new identity is pinned to another recovery key, or moved
  away itself: `Conflict`.
- On `Done` the relay appends the statement as a `Moved` entry to every
  list where the old identity is current, past the list's caps if it must,
  and wakes those lists' devices. From then on the old identity is
  refused with `Moved` on every route that takes a session, its old
  sessions included, and on register and login.

`GET /v1/moved`, session (members only). Answer: `Moves`, the move
statements whose new identity is the session's. A device uses them to
know which lists its predecessors created ([Listing my lists](#listing-my-lists)).
It MUST check each statement's signatures itself.

## 6.11 Limits

Clients MUST respect these, and MUST NOT rely on them staying the same:
the relay's answer (`TooLarge`, `QuotaExceeded`, `RateLimited` with its
wait) is the authority. The values are Todomu's relay's defaults.

### Sizes

| what | limit | refused with |
|---|---|---|
| a request body | 34 MiB; on the file routes (`/v1/lists/{list}/files/…`, `/v1/files/…`) 1 MiB + 64 KiB + 17 bytes. A body whose `Content-Length` says more is refused before it is read | `TooLarge` |
| an entry | 256 KiB as uploaded; a lone snapshot 16 MiB | `TooLarge` |
| entries per append | 500 | `TooLarge` |
| entries per fetch | 1,000 (a larger `limit` is cut) | |
| a list's log | 250,000 entries and 64 MiB from its base, stamps included | `QuotaExceeded` |
| lists one member creates | 1,000 | `QuotaExceeded` |
| lists per watch or `files/wanted` | 2,000 | `TooLarge` |
| a sealed invite | 4,096 bytes | `TooLarge` |
| a chunk | 1 to 1,048,593 bytes | `BadRequest`, `TooLarge` |
| hashes per `have` or `wanted` | 1,024 | `TooLarge` |
| a list's mailbox | 1 GB at once | `QuotaExceeded` |
| open requests for chunks | 1,024 per list; 256 per member or link per list | `QuotaExceeded` |
| a push token | 1 to 512 bytes | `BadRequest` |
| a web push schedule | 64 entries of exactly 1,126 bytes, up to 15 days ahead | `TooLarge`, `BadRequest` |
| a pairing blob | 1 to 4,096 bytes | `TooLarge` |
| a helper's part | 1 to 256 bytes | `BadRequest`, `TooLarge` |

### Rate limits

Rate limits are token buckets: each holds `burst` tokens and refills
evenly at its rate. A call that finds too few tokens takes none and gets
`RateLimited` with how long until there are enough. The relay keeps them
in memory only; a restart fills them. A client's network address is a
bucket's key only: an IPv4 address, or an IPv6 address's /64. With
`TODOMU_TRUST_PROXY=1` the relay takes the first address in
`X-Forwarded-For` (the peer's address if that isn't an IP); otherwise
the peer's address.

| bucket | key | burst, refill | taken by |
|---|---|---|---|
| logins | address | 30, 30 a minute | a `Login` challenge (the login itself takes nothing more) |
| registrations | address | 30, 2 a minute | a `Register` or `LinkAccess` challenge; `POST /v1/moved` |
| writes | member or link | 2,000, 600 a minute | one per appended entry (at least one per append), one per hash in `files/wanted` (at least one), one for each share link, push token, pairing, helper part or recovery pin |
| reads | member or link | 600, 300 a minute | `GET /v1/lists`, a fetch, `GET /v1/moved`, `files/have`, `files/wanted` (lists), a chunk download |
| reads | address | 600, 300 a minute | `GET /v1/pair/…`, `GET /v1/help/…`, `GET /v1/webpush/key` |
| web push | member | 60, 30 a minute | each `PUT` or `DELETE /v1/webpush` |
| none | | | register, login and guest login (their challenge paid), watches |

The file mailbox has buckets of its own, per member. A share link gets a
quarter of each.

| bucket | member | taken by |
|---|---|---|
| bytes uploaded | 100 MB an hour and 500 MB a day | each chunk's size |
| chunks uploaded | 60 an hour and 600 a day | one per chunk, sent again or not |
| bytes downloaded | 2 GB an hour | each chunk's size |
| new requests for chunks | 100 an hour | one per request opened (asking again is free) |

A chunk upload takes from its four buckets together or from none.

## 6.12 What the relay can and cannot see

The relay sees, and keeps:

- each identity's public keys, and the day it registered;
- per list: its creator, who holds its key (members and links, with their
  access), the current epoch, the key owners, how many entries it has and
  how large, the entries themselves, and the hour each arrived;
- who has an invitation in which list, and where; not what it says;
- each share link's public auth key and its list;
- push tokens with their person and device id; web push endpoints with
  their person, and when each of their reminders is due, and how many;
- file chunks: their sizes and when they were uploaded, and which chunks
  someone asked for;
- helper parts, pairing blobs (10 minutes, in memory), recovery pins and
  moves.

It sees, and doesn't keep: network addresses (only as rate-limit keys,
in memory), when entries are fetched, who uploads, fetches or asks for a
chunk, and who posted a helper part.

It cannot see: anything inside an op (list names, tasks, roles, members'
names), what an invitation says, the contents, names or types of files,
what a reminder says, share link secrets, or any key that decrypts
anything.

It can: refuse a call, withhold entries, show different people different
logs or roll a log back (devices detect both, [4. The log](4-log.md)),
stamp an entry with an earlier hour than it came (which can only make an
op lose), send a stored reminder at another time, and wake devices for
nothing. It can't forge or change an entry, a file or a reminder
unnoticed.

## 6.13 Versioning

| version | where | read by |
|---|---|---|
| the API | the path prefix `/v1` | relay and clients |
| bodies | the first byte, `0x01`, of every request and response body | relay and clients |
| receive stamps | the first byte, `0x01`, of every entry served | clients |
| log entries | the first byte of every entry ([4.3](4-log.md#43-log-entries)) | relay and clients |
| the sealed blob and the signed envelope inside it | the first byte of the blob in an `Op` entry, and of the envelope inside it ([4.4](4-log.md#44-the-sealed-envelope)) | clients only: the relay never opens a blob |
| ops | the first byte of every op, `0x01` or `0x02` ([3. Ops](3-ops.md)) | clients only: ops are sealed |
| file chunks | the first byte, `0x01`, of every chunk | clients only |
| signed messages | the `todomu/v1/…\0` domains, and the `0x01` after `todomu/v1/auth\0` | relay and clients |

### How the API changes within `/v1`

- **Only appends.** New routes (a new method and path; route names are
  not on the wire, [Routes](#routes)); new variants at the end of
  `Response`, `ErrorCode`, `Purpose` and `PushService`; new fields at the
  end of a body. Anything else needs `/v2`. There is no `/v2` yet.
- **A new request field** reaches only relays that know it. An older
  relay ignores what follows a request body's value
  ([below](#versions-the-relay-doesnt-know)) and answers as if the field
  weren't there.
- **Not inside a sequence.** A field appended to a type that sits inside
  a `seq<…>` makes every item longer. An older reader then reads the
  new field's bytes as the start of the next item, and fails or
  misreads the rest.
  So "fields may only be appended" holds only at the end of a body, not
  inside its sequences. New data per item goes in a sequence of its own
  after the end of the body, one entry per item in the same order.
  `ListInfo.invite` was appended inside `seq<ListInfo>` before this rule
  (#51, 2026-11-10): an app from before it can't read a listing of more
  than one list. It stays where it is; the next per-list field follows
  the rule.
- **New data after the end.** A relay may put more after a response
  body's last value; a client that doesn't know it MUST ignore what
  follows a value it has read. The log base is sent this way, and a
  fetch from before the base looks like `NoAccess` to a client that
  doesn't know it ([Snapshots](#snapshots-and-compaction)).
- **Features a relay may lack.** A relay from before a route answers it
  `NotFound`. A client MUST treat `NotFound` from an optional feature
  (push, web push, files, moves; `BadRequest` too for `GET /v1/moved`)
  as "not offered" and go on with the rest of its round.

### Versions a client doesn't know

- **A body** that doesn't start with `0x01`, or holds a variant or error
  code the client doesn't know: the answer is unreadable. The client
  MUST NOT act on it, MUST NOT guess, and treats it like a network
  failure: end the round, try again later.
- **A served entry** whose stamp version or entry version it doesn't know:
  that list stops at that entry. Its cursor doesn't move past it, and
  the client reports it; its other lists sync on.
- **An op encoding** it doesn't know: as [3. Ops](3-ops.md) says. The
  relay never sees ops, so a new op encoding needs no new relay.
- **A relay** that answers `POST /v1/auth/challenge` with `NotFound`
  doesn't speak `/v1`.

### Versions the relay doesn't know

- A request body that doesn't start with `0x01`, or doesn't decode:
  `BadRequest`.
- Bytes after a request body's value: ignored. The relay reads the value
  and stops, as a client does after a response's
  ([New data after the end](#how-the-api-changes-within-v1)). A chunk
  upload's raw body has no value to end; all of it is the chunk.
- An appended entry it can't decode, a new entry kind or entry version
  among them: `BadRequest`, for the whole append. So a new kind of entry,
  or a new entry version, needs the relay updated before any client
  writes it.
- The relay decodes the entry only, never the sealed blob inside an `Op`
  entry. It looks at the blob's first byte only to tell a snapshot
  (`0xFE`) from an op. So a new sealed-blob or envelope version needs no
  new relay.
- An unknown route or method: `NotFound`.

## Reasons

- [ADR 0009](../adr/README.md): the relay, its routes, login and
  proof of work, access from key entries, abuse limits.
- [ADR 0012](../adr/README.md): key owners
  the relay tracks, receive stamps, relative session lifetimes.
- [ADR 0014](../adr/README.md): `sync.todomu.app`, TLS in front.
- [ADR 0016](../adr/README.md): "sync now" pushes and who is woken.
- [ADR 0017](../adr/README.md): pairing a new device.
- [ADR 0021](../adr/README.md): FCM as a push service.
- [ADR 0022](../adr/README.md): invites in the log,
  their positions in the listing, watches woken by them.
- [ADR 0024](../adr/README.md): web push schedules.
- [ADR 0025](../adr/README.md): recovery pins and
  moves.
- [ADR 0026](../adr/README.md): the file mailbox, its requests
  and limits.
- [ADR 0028](../adr/README.md): what a client does
  about a log that went back or differs.
- [ADR 0029](../adr/README.md): snapshots,
  compaction and the log base.
- [ADR 0030](../adr/README.md): why an entry may be
  256 KiB.
- [ADR 0053](../adr/README.md): the help
  mailbox.

## Checked against

| rule | test |
|---|---|
| every route's path and body round-trip; ids in one canonical form; `/v2` is `NotFound`; junk bodies are `BadRequest` | `core/crates/protocol/src/http.rs` `every_request_round_trips`, `bad_routes_and_ids`, `help_routes` |
| every answer, errors too, carries a body; status mirrors it; `Retry-After`; unknown route `404`; no session `401` | `core/crates/protocol/src/http.rs` `responses_round_trip_with_status`; `server/app/tests/http.rs` `http_errors_carry_protocol_bodies` |
| route names and fields, and which routes take a session | vectors: every `request-http`; `core/crates/protocol/src/http.rs` `every_request_round_trips` |
| a query: empty pairs skipped, a pair without `=` refused, nothing percent-decoded | vectors `request-fetch-empty-pairs`, `refused-fetch-pair-without-value`, `refused-fetch-percent-encoded` |
| every body varint's width: `u64`, but a web push `minute` and enum indexes `u32` | vectors `request-watch-large-count`, `refused-webpush-minute-over-u32`; the other `u64` fields past 2³²−1 *untested* |
| bytes after a request body's value are ignored | vector `request-body-trailing-ignored` |
| a request too large or malformed is refused before the session is looked at | `server/app/tests/http.rs` `an_oversized_chunk_is_refused_without_reading_it` (`TooLarge` without a token); `BadRequest` without a token *untested* (the `request-refused` vectors carry no token, but their check doesn't run a relay) |
| a client acts on a body that decodes, whatever its status | *untested* |
| a non-protocol body ends the round as unexpected | `core/crates/client/tests/sync.rs` `the_first_request_and_failures` |
| `ListInfo.invite` encoding | `core/crates/protocol/src/http.rs` `a_listing_names_the_newest_invite` |
| the log base rides after `Entries`; `Compacted` is `NoAccess` plus the base | `core/crates/protocol/src/lib.rs` `a_log_base_rides_after_the_answer` |
| after the base, bytes are ignored; bytes in its place that aren't a `u64` varint are no base | vectors `response-entries-base-then-more`, `response-entries-cut-short-base`, `response-entries-overlong-base` |
| a `NoAccess` with a `retry_after_ms` and a base is `Compacted` | *untested* |
| after `RateLimited`: the round ends and the next waits; `files/wanted` holds the wait across rounds; web push goes again next round | `core/crates/client/tests/attachments.rs` `asking_too_often_waits_as_the_relay_says_and_holds_nothing_else_up`; `core/crates/sync/tests/web_push.rs` `asked_to_wait_it_goes_out_next_round`; the round ending and the apps' wait *untested* |
| challenges: single use, purpose bound, 2 minutes, proof of work, `Unregistered` | `server/relay/tests/relay.rs` `challenges_are_single_use_and_bound` |
| a client refuses another relay's challenge | `server/relay/tests/relay.rs` `engine_refuses_another_servers_challenge` |
| the signed auth message, byte for byte | `core/crates/crypto/src/tests.rs` `kat_auth` |
| proof of work: layout, known answers | `core/crates/protocol/src/pow.rs` `kat_pow`, `solutions_verify_and_others_mostly_dont` |
| a client refuses more than 32 bits | `core/crates/protocol/src/pow.rs` `solutions_verify_and_others_mostly_dont` (`solve` only) |
| session tokens: expiry, tampering; they survive a restart | `server/relay/src/token.rs` `tokens_verify_until_expiry_and_resist_tampering`; `server/app/tests/http.rs` `a_restart_keeps_logs_and_sessions` |
| sessions: kept, renewed, refused, one per relay and identity | `core/crates/client/tests/session.rs` `a_launch_with_an_unexpired_session_syncs_without_logging_in`, `an_expired_session_logs_in_once`, `a_session_the_relay_refuses_logs_in_once_and_the_new_one_is_kept`, `a_session_for_another_relay_is_not_sent_and_logs_in_once`, `another_identity_never_gets_the_stored_session` |
| register first; registering a known identity is a login | `core/crates/client/tests/session.rs` `a_new_identity_registers_without_trying_a_login_first`, `a_second_device_registers_into_the_identity_it_has` |
| a session's lifetime is 24 hours | vectors: every `relay-exchange`, and `limits` |
| 100,000 open challenges at most, refused with the challenge lifetime as the wait; an answered or expired one makes room; the cost per challenge doesn't grow with how many are open | `server/relay/tests/relay.rs` `open_challenges_are_capped_cheaply` |
| guests log in with their link, only to its list; removed links read up to removal | `server/relay/tests/relay.rs` `guests_come_and_go_with_their_link` |
| a guest's session for another list is refused by the client | vector `client-guest-refuses-other-list` |
| strangers refused; a genesis signed by someone else refused; malformed entries `BadRequest`; no token `Unauthenticated` | `server/relay/tests/relay.rs` `strangers_are_refused` |
| a rotation drops the removed to *read until here*; they learn it and drop their changes | `server/relay/tests/relay.rs` `sharing_then_removal` |
| any key owner's rotation takes access away; editors' entries change nothing | `server/relay/tests/relay.rs` `any_owners_rotation_takes_access_away_and_editors_count_for_nothing`, `a_demoted_creator_cant_take_access_away` |
| a new device follows only lists it created | `server/relay/tests/relay.rs` `a_second_device_finds_its_lists`, `sharing_then_removal` |
| no deduplication: a lost answer means a duplicate | `server/relay/tests/relay.rs` `lost_answers_only_cause_duplicates` |
| appends are all or nothing | vector `relay-appends-all-or-nothing` |
| entries come back stamped with their hour | `server/relay/tests/relay.rs` `entries_come_back_stamped_with_the_hour_they_arrived` |
| 256 KiB per entry, 500 per append, 1,000 per fetch, 34 MiB per body | 500 per append: vector `relay-appends-all-or-nothing`; the rest *untested* |
| 1,000 lists per creator | `server/relay/tests/relay.rs` `quotas_and_rate_limits` |
| a list's caps; a snapshot goes in past them; one full list holds up no other | `server/relay/tests/compaction.rs` `a_list_keeps_taking_changes_past_its_cap`, `a_full_list_holds_up_no_other`, `the_relay_keeps_a_list_going_past_64_mib` |
| snapshots only from a key owner, at the end | `server/relay/tests/compaction.rs` `the_relay_takes_a_snapshot_only_from_a_key_owner_at_the_end` |
| a fetch before the base; starting again from it | `server/relay/tests/compaction.rs` `an_app_from_before_snapshots_is_refused_what_is_gone`, `a_device_behind_the_base_starts_again_and_keeps_its_changes` |
| snapshots only to a relay that sent a base | `server/relay/tests/compaction.rs` `a_relay_from_before_compaction_gets_no_snapshot` |
| a member's own invite is kept, and served, from before the base | `server/app/src/sqlite.rs` `compacting_deletes_what_came_before_but_invites_still_held` (the store keeps it); the fetch that serves it is *untested* |
| nobody uploads a `Moved` entry | `server/relay/tests/relay.rs` `nobody_uploads_a_moved_entry` |
| invites: only from key owners, only for current members, 4 KiB, newest wins, gone with access, listed only to the invitee | `server/relay/tests/relay.rs` `only_a_key_owner_may_invite`, `an_invite_is_only_for_someone_holding_the_current_key`, `an_invite_holds_at_most_4_kib`, `a_newer_invite_takes_the_place_of_an_older_one`, `an_invite_goes_with_the_access`, `an_invitation_reaches_its_invitee_and_nobody_else` |
| a watch answers when a list grows, and only its own list's appends end it | `server/app/tests/http.rs` `watch_answers_when_a_list_changes`, `an_append_ends_only_the_watches_of_its_list`; `core/crates/client/tests/sync.rs` `a_second_device_catches_up_and_watches` |
| an invite ends the invitee's watch | `server/app/tests/http.rs` `an_open_watch_answers_when_its_user_is_invited` |
| a watch is held 25 s; at most 2,000 lists | *untested* |
| share link keys: first write wins, `Conflict` otherwise | vector `relay-share-link-first-write-wins` |
| chunks: up and down, hash and size checked, raw bodies | `server/relay/tests/relay.rs` `a_chunk_goes_up_and_comes_back_down`, `a_chunk_must_match_its_hash_and_fit`; `server/app/tests/http.rs` `chunks_go_through_files_wake_watches_and_are_swept` |
| only current members and live links use a mailbox | `server/relay/tests/relay.rs` `only_current_members_and_live_links_use_a_mailbox`; `core/crates/client/tests/attachments.rs` `a_removed_member_cant_fetch_new_files`, `a_guest_attaches_and_a_member_opens_it` |
| a chunk stays 14 days from its latest upload | `server/relay/tests/relay.rs` `a_chunk_stays_14_days_from_its_latest_upload_then_goes` |
| upload, download and request limits, a guest's quarter | `server/relay/tests/relay.rs` `uploads_are_limited_by_volume_per_hour_and_day`, `uploads_are_limited_by_chunks_per_hour_and_day`, `the_default_upload_limits_and_a_guests_quarter`, `downloads_are_limited_by_volume_per_hour_and_a_guests_quarter`, `new_requests_are_limited_per_hour_and_a_guests_quarter` |
| 1 GB per mailbox; the disk floor answers `RateLimited` for an hour | `server/relay/tests/relay.rs` `a_list_holds_at_most_its_quota_at_once`, `uploads_stop_while_the_disk_is_nearly_full` |
| requests: open until answered, 14 days, 1,024 per list and 256 per asker | `server/relay/tests/relay.rs` `a_wanted_chunk_is_asked_for_until_someone_uploads_it`, `a_request_lasts_14_days_from_when_it_was_first_asked`, `a_list_has_at_most_1024_open_requests_and_one_asker_256` |
| requests wake the list, at most every 5 minutes; an answer ends its watches | `server/relay/tests/relay.rs` `asking_for_a_file_wakes_the_lists_devices`, `a_list_is_woken_for_requests_at_most_every_5_minutes`, `an_upload_that_answers_a_request_ends_the_lists_watches` |
| `files/wanted` leaves out lists the caller can't use; 2,000 lists | `server/relay/tests/relay.rs` `wanted_leaves_out_lists_the_caller_cant_use` |
| a chunk whose file went is `NotFound`, then can be asked for | `server/app/tests/http.rs` `a_chunk_whose_file_went_can_be_asked_for_again`; `core/crates/client/tests/attachments.rs` `a_file_gone_from_the_relay_is_asked_for_and_sent_again` |
| a client waits as told after `RateLimited` on requests | `core/crates/client/tests/attachments.rs` `asking_too_often_waits_as_the_relay_says_and_holds_nothing_else_up` |
| a body over the file routes' limit is refused before it is read | `server/app/tests/http.rs` `an_oversized_chunk_is_refused_without_reading_it` |
| CORS for the web app's origins only | `server/app/tests/http.rs` `browsers_from_the_web_app_may_call` |
| push: who is woken, the sender's device left out, removed members once, gone tokens forgotten | `server/relay/tests/relay.rs` `pushes_wake_every_other_device_on_the_list`; `server/app/tests/http.rs` `appends_push_to_other_members_through_apns` |
| push off: tokens `Done`, not kept; a refusal doesn't stop the round; guests refused | `server/relay/tests/relay.rs` `without_push_set_up_tokens_are_not_kept`, `sync_goes_on_when_the_relay_refuses_push`, `guests_cant_register_push_tokens` |
| push tokens: 60 days, 20 per person, a gone token forgotten | `server/app/src/sqlite.rs` `tokens_move_expire_and_are_capped` |
| push tokens: 1 to 512 bytes | *untested* |
| web push: off without a key, known services only, checked schedules, first sender owns, members only, replace, due once and never late, 30 days, 10 per person, rate limit | `server/relay/tests/relay.rs` `web_push_is_off_without_a_key`, `only_known_push_services_over_https`, `schedules_are_checked`, `an_endpoint_belongs_to_whoever_sent_it_first`, `guests_cant_schedule_web_pushes`, `an_upload_replaces_the_schedule`, `entries_come_due_once_and_never_late`, `a_subscription_not_uploaded_for_30_days_goes`, `ten_subscriptions_per_person_and_the_oldest_makes_room`, `uploads_are_rate_limited_per_member` |
| web push over HTTP: the key, sending, deleting | `server/app/tests/http.rs` `web_push_is_on_with_a_key_in_the_data_directory`, `reminders_go_to_the_push_service_at_their_minute`, `browsers_may_delete_from_the_web_app`; `core/crates/client/tests/web_push.rs` `the_relays_key` |
| a client drops a refused schedule and goes on | `core/crates/sync/tests/web_push.rs` `a_refusal_is_dropped_and_the_round_goes_on`, `asked_to_wait_it_goes_out_next_round` |
| pairing: read once, no session; a full channel refused | `server/relay/tests/relay.rs` `pairing_moves_the_identity_to_a_new_device` |
| a pairing lasts 10 minutes; 4,096 bytes | *untested* |
| helper parts: members only, 256 bytes, 8 per request, 7 days, limits | `server/relay/tests/relay.rs` `posting_a_part_needs_a_members_session`, `a_part_is_at_most_256_bytes_and_a_request_holds_8`, `parts_stay_7_days_then_go`, `help_is_rate_limited_as_writes_and_reads`, `the_relay_keeps_at_most_100_000_help_parts_in_all`, `one_member_posts_at_most_20_help_parts_in_7_days`; `server/app/tests/http.rs` `helper_parts_go_through_the_mailbox_and_survive_a_restart` |
| recovery pins and moves | `server/relay/tests/relay.rs` `a_recovery_pin_is_first_come_and_only_for_yourself`, `a_move_needs_a_pin_and_both_signatures_and_the_first_one_wins`, `a_move_into_an_identity_pinned_to_another_key_changes_nothing`, `a_move_reaches_every_list_the_old_identity_is_in_and_shuts_it_out`, `moves_are_rate_limited_per_address`, `a_new_identity_learns_which_identities_moved_to_it` |
| a moved identity is refused with its old session | `core/crates/client/tests/session.rs` `a_moved_identity_is_refused_with_its_stored_session_and_forgets_it` |
| rate limits: buckets, a challenge charged to what follows, shared between readers and the writer, the defaults | `server/relay/src/limits.rs` `buckets_refill`, `several_buckets_take_together_or_not_at_all`; `server/relay/tests/relay.rs` `quotas_and_rate_limits`, `newcomers_never_use_up_returning_peoples_logins`, `a_relay_sharing_limits_takes_from_the_same_buckets`; `server/app/src/lib.rs` `the_register_limit_is_the_default_unless_set` |
| an entry that doesn't decode stops its list only | `core/crates/sync/tests/relay_faults.rs` `a_bad_entry_stops_its_list_only` |
| a relay refuses an entry kind or version it doesn't know | vector `relay-entry-versions` |
| the relay decodes entries only, never a sealed blob; a new sealed-blob version needs no new relay | vector `relay-entry-versions` |
| a field appended inside a sequence (`ListInfo.invite`) | `core/crates/protocol/src/http.rs` `a_listing_names_the_newest_invite` (one item only; older readers *untested*) |

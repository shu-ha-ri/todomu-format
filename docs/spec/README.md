# The Todomu format

- **Version:** 1
- **Status:** Version 1, 9 December 2026. A second reader was built from
  this spec and its test vectors alone, without the reference's code
  ([`reader/`](../../reader/README.md), #121); everything it found missing
  is in here now, and where the reference looked wrong it is listed under
  [Known issues](#known-issues).
- **License:** [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
  (decided in #125)
- **Issues:** #118 (this spec), #119 (test vectors), #120 (the reference
  library), #121 (an independent reader), #122 (publishing it)

Todomu keeps tasks in lists. Each list is a log of signed and encrypted
changes, kept by the people it is shared with. A relay passes the log
between their devices, but can't read it and can't change it unnoticed.
This spec says what is in a list, how its changes are written, sealed and
merged, how keys and people are managed, and how devices talk to the
relay. It is enough to write another app that reads and writes the same
lists as Todomu's own apps.

It describes what is true of the data, not how Todomu's apps show it.
Where an app's behaviour changes what ends up in the data (a recurring
task's next date, the order of tasks), that behaviour is part of the
format and is in here.

## Contents

| Section | Covers |
|---|---|
| [1. The data model](1-model.md) | Lists, tasks and their fields, sub-tasks, tags, flags, comments, attachments, documents, the personal list and what it holds, saved views; the export file |
| [2. IDs, clocks and merging](2-merge.md) | IDs, the hybrid logical clock, the merge rule for each field, the order of tasks, recurrence |
| [3. Ops](3-ops.md) | The op encodings (`0x01` and CBOR `0x02`), every op kind and field, extension fields |
| [4. The log](4-log.md) | Entries, the sealed envelope and signatures, chains and heads, forks and rollbacks, snapshots, how a log is judged |
| [5. Keys and people](5-keys.md) | The identity from the recovery phrase, devices, list keys and epochs, hybrid wraps, members and roles, invitations, removing people, replacing an identity, recovery helpers |
| [6. The relay](6-relay.md) | The relay's API: signing in, logs, files, push; versioning of the API and the format |

## Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD,
SHOULD NOT, RECOMMENDED, MAY and OPTIONAL are to be read as described in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174), when, and only when,
they appear in capitals.

- **Bytes:** `‖` is concatenation. Lengths are in bytes. `u8`, `u32`,
  `u64` are unsigned integers; a fixed-width integer is big-endian unless
  the section says otherwise. Byte strings in examples are hex.
- **CBOR:** values are written in CBOR diagnostic notation
  ([RFC 8949 §8](https://www.rfc-editor.org/rfc/rfc8949#section-8)).
- **Postcard:** the older op encoding (`0x01`), the log's entries and the
  relay's bodies are in [postcard](https://postcard.jamesmunns.com/wire-format)
  1.x. The reference uses the `postcard` crate, 1.1.
  - A `u8` or `i8` is one byte (`i8` in two's complement). A `bool` is
    `00` or `01`; any other byte is an error.
  - Wider integers are varints: unsigned LEB128, 7 bits a byte, lowest
    first, the high bit set on every byte but the last. A signed one is
    zig-zagged first.
  - A struct or tuple is its fields in order, with no names, lengths or
    anything between. An enum is its variant index (a varint) and then
    that variant's fields.
  - A fixed-size array (`[u8; 32]`) is its items, with no length.
  - A sequence, a byte string or a text is a varint count and then its
    items. A text's bytes MUST be UTF-8, or it is an error.
  - A UUID (a list, task or device id, and the like) is a byte string
    of length 16: `10` and its 16 bytes. Any other length is an error.
    The length is a count like any other, so a reader also reads it in
    a longer form (`90 00`); a writer writes `10`.
  - An `Option` is `00` for none, or `01` and the value. Any other first
    byte is an error.
  - **Varints.** A writer MUST write every varint in its shortest form. A
    reader MUST accept a longer form up to the type's limit, as the
    reference does: 3 bytes for a `u16`, 5 for a `u32` and an enum index,
    10 for a `u64`. A varint longer than its limit, or whose last byte
    holds more bits than the type has, is an error. The reference reads a
    count (of a sequence, a byte string or a text) at the device's word
    size: up to 10 bytes on a 64-bit device, 5 on a 32-bit one (the web
    app). A count in its shortest form is never more than 5 bytes, so
    only a writer that breaks the rule above meets the difference. A
    reader MUST read a count of up to 5 bytes and SHOULD refuse a longer
    one (see [Known issues](#known-issues)). Since
    a value can be written more than one way, a reader can't re-encode
    what it read and expect the same bytes: where bytes matter, it keeps
    the bytes it was given.
  - Postcard can't skip what it doesn't know: an enum index the reader
    doesn't know, or bytes that don't parse, are an error. What then
    happens is up to each section.

  [3. Ops](3-ops.md#35-encoding-0x01-postcard), [4. The log](4-log.md#43-log-entries)
  and [6. The relay](6-relay.md#62-bodies) give each type's fields in
  order, and what is particular to them.
- **Names:** a term in `code` is the name the reference implementation
  (`core/crates/`) uses, so the two can be read side by side. The spec's
  own word for it is used in prose.
- **Reasons:** each section ends with the decisions it rests on, linked
  to the ADRs in [`docs/adr/`](../adr/README.md). The ADRs say why; this
  spec says what. Where they disagree, the spec is right and the ADR
  is out of date.
- **Checked against:** each section ends with a table of its rules and
  the core's tests that prove them. A rule with no test is marked
  *untested*. A test's path is under `core/crates/`, except `sim/…`,
  which is the simulator in `core/sim/`, and `server/…`, the relay. A
  row may also name test vectors, as `vector` and the vector's name in
  that section's file in [`vectors/`](vectors/README.md).

A reader that meets something this spec doesn't cover (an op kind, a
field, a version) MUST follow the section's rule for unknown things. That
is usually: keep it and pass it on, or refuse the whole entry. It MUST
NOT guess.

## Versioning

These carry their own version, and change separately:

- **The op encoding**: the first byte of every op (`0x01`, `0x02`). See
  [3. Ops](3-ops.md).
- **The sealed op**: the sealed blob inside an `Op` entry starts with its
  own version byte, and so does the signed envelope inside that. Only
  members' devices read them: the relay never opens a blob. See
  [4.4 The sealed envelope](4-log.md#44-the-sealed-envelope).
- **The log entry**: the first byte of every entry, the framing around
  the sealed blob. The relay decodes every entry it is given, so a new
  entry version needs the relay updated first. See
  [4.3 Log entries](4-log.md#43-log-entries).
- **The relay's API**: the path prefix (`/v1/`), and the first byte of
  every body and of every stored entry's receive stamp. See
  [6.13 Versioning](6-relay.md#613-versioning).

This spec's version changes when any of them gains a version, or when a
rule changes in a way an existing reader would read differently. Adding
an op field that older readers keep but don't understand
([extension fields](3-ops.md)) does not change it.

## Known issues

Where the reference's behaviour looks wrong, it is listed here, and the
spec still records it, so a reader built from the spec agrees with
Todomu's apps.

- **Long postcard counts** (Conventions above, found by the independent
  reader, #121). The reference reads a count at the device's word size:
  Todomu's native apps read one of 6 to 10 bytes, its web app refuses
  it. No writer that follows this spec writes one, but a broken or
  hostile writer could, and then the web app judges that op or entry
  differently from the native apps. A new reader SHOULD refuse them, as
  the web app does.
- **Each link is read its own way** ([5.3](5-keys.md#pairing-a-second-device),
  [5.6](5-keys.md#56-share-links), [5.8](5-keys.md#contact-links),
  [5.13](5-keys.md#asking-for-help); #121, G5.3). The reference has one
  reader per link, and they differ: a share link isn't trimmed and
  ignores a query, a pairing or help link is trimmed and refuses one; a
  pairing link needs its path, a help link may be its fragment alone,
  and a contact or invitation link checks no path at all and takes what
  follows the last `#`, not the first. Nothing in a log depends on it,
  but the same pasted text opens in one place and not another. 5-keys.md
  records each reader as it is.
- **Only the first `k` helper parts are combined**
  ([5.13](5-keys.md#parts); #121, G5.6). With more than `k` parts of a
  split, the reference interpolates over the first `k` that arrived and
  tries no other choice. So one wrong part among them (only a helper,
  who knows the split id, can make one that falls in the split) stops
  that split from recovering, even when `k` good parts are there. A
  reader that tries other choices recovers where Todomu doesn't;
  nothing else differs.
- **A move's new recovery key isn't checked**
  ([5.12](5-keys.md#judging-a-move); #121, G5.8). A device judging a
  move doesn't check that `new_recovery` is a valid Ed25519 key, and
  pins it. If it isn't, no later move of the new identity verifies in
  that list, and a later recovery pin can't replace it. Only the new
  identity signs it, so it can strand only itself. A reader MUST still
  accept such a move, or it judges the list's membership differently.
- **Calls repeated before a `RateLimited` wait is over**
  ([6.2](6-relay.md#errors); #121, G6.8). A client MUST NOT use a
  bucket that refused it until `retry_after_ms` has passed. The
  reference client keeps that only where a `RateLimited` ends its round.
  After one on a chunk upload or download, `files/have` or
  `POST /v1/files/wanted`, it stops file calls for that round only; its
  next round, which may follow at once while files are still to move, sends
  them again, though the file buckets' waits run to an hour. A web push
  schedule, recovery pin, move or snapshot refused that way goes again
  next round without checking the wait either. The relay refuses each
  early call at no cost in tokens, so nothing is lost but requests. A
  new client SHOULD hold the wait.
- **`0x01` reads what it can't carry**
  ([3.5](3-ops.md#35-encoding-0x01-postcard); #121, G1-3.4). A writer
  MUST NOT put document and record kinds, extension fields, `Kind`, a
  saved view or a kept field in `0x01`, but the reference reads them
  there with postcard's layout of its types, and doesn't check that a
  value meant to be one CBOR item is one. So a kept field from `0x01`
  can carry any key, one the reader knows included, and any bytes; when
  the reference later writes it in `0x02` (a snapshot, a checkpoint),
  the result can fail to read or read as something else. A reader MUST
  read them as 3.5 says to agree with the reference.
- **Date and time text** ([3.3](3-ops.md#dates-and-times); #121,
  G1-3.2). In `0x01` the reference reads dates and times with chrono's
  lenient parser (`2026-1-5`, white space, a sign on any year), where
  `0x02` takes one spelling. In both it reads second `60` as a leap
  second on any day and after any minute, which most time types can't
  hold. A reader MUST accept both to agree with the reference. The
  reference's apps never write either.
- **A share link written as none** ([1.3](1-model.md#13-list-fields);
  #121, G1-3.5). An owner's op that writes none removes the link's
  record in log order. A later write of the same id is then judged as a
  new link, with any keys and not revoked, so a revoked link can come
  back under its old id, against "a revoked link stays revoked"
  ([5.6](5-keys.md#56-share-links)). Only an owner can do it, and an
  owner can make a new link anyway. The reference never writes none.
- **A pairing payload with an empty origin**
  ([5.3](5-keys.md#pairing-a-second-device); #121, G7.4). The new
  device syncs with the relay the payload names. When the origin is
  empty, Todomu's Android and web apps use the relay they fetched the
  blob from, but its Apple app takes it as no relay: it becomes the
  identity and doesn't sync until the person sets a relay. Todomu's apps
  never send an empty origin, so only another sealer meets it. A new
  device SHOULD use the relay it asked.

The four listed in the first draft are settled: tag names (1.7) and
zones a reader doesn't know (2.8.5) were fixed in the reference; the
sealed state's layout (4.8.2) turned out to have only one released
form; and the relay listing's field inside a sequence (6.13) stays, with
a rule for the next one.

## What isn't in here

- How a device stores its own copy (ADR 0010): sealed records in SQLite,
  but nobody else reads them.
- How the apps look and behave, where it leaves no trace in the data.
- Reminders, which each device plans for itself from the data
  (ADR 0011, ADR 0031).
- The info pages and the web app's hosting.

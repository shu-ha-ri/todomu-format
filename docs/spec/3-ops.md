# 3. Ops

An op is one change to one list: a list's fields, a task's, a
document's, or a record of a kind this spec doesn't name yet. An op is
the payload that [4. The log](4-log.md) signs, seals and appends. This
section says how an op is written as bytes, how a reader reads it, and
what it keeps of what it doesn't understand.

The list id is not in the op. The sealed envelope binds it, and the log
the op sits in implies it ([4. The log](4-log.md)).

What each field means and which values are valid is in
[1. The data model](1-model.md). How fields merge is in
[2. IDs, clocks and merging](2-merge.md). Who may write which op is in
[5. Keys and people](5-keys.md).

## 3.1 The version byte

The first byte of every op says how the rest is encoded.

| First byte | Encoding | Name in the core |
|---|---|---|
| `0x01` | `0x01 ‖ postcard(hlc, kind) ‖ postcard(more)` ([3.5](#35-encoding-0x01-postcard)) | `OP_ENCODING_V1` |
| `0x02` | `0x02 ‖ CBOR(op)`, deterministic ([3.3](#33-encoding-0x02-deterministic-cbor)) | `OP_ENCODING_V2` |

- A reader MUST read both. Ops in `0x01` stay in logs for good.
- A reader MUST refuse an op whose first byte is anything else
  (`DecodeError::UnsupportedVersion`), and an op of no bytes
  (`DecodeError::Malformed`).
- An op a reader refuses is refused whole. The entry stays in the log,
  and the reader's copy of the list is incomplete until it's updated
  ([4. The log](4-log.md)).
- A reader decodes each op by its own first byte. The encoding a list
  is on ([3.7](#37-which-encoding-a-writer-uses)) only says what writers
  write.

## 3.2 What an op holds

| Part | Holds | In the core |
|---|---|---|
| HLC | the op's clock: `wall_ms` (u64), `counter` (u32), `device` (16-byte id) | `Op::hlc`, `Hlc` |
| Kind | what the op changes (table below) | `OpKind` |
| Id | the task, document or record it changes; none for a list | `task`, `document`, `id` |
| Parent | for a new task, the task it is born under, if any | `CreateTask::parent` |
| Fields | the field writes, in order | `fields` |
| Head | the sealing device's head of the list's log, `(len, chain hash)` | `LogHead` |

Every field write in an op carries the op's HLC. Two ops never share an
HLC ([2. IDs, clocks and merging](2-merge.md)).

| Kind | Op | Id | Parent | Fields of | `0x01` |
|---|---|---|---|---|---|
| 0 | `CreateList` | — | — | the list | yes |
| 1 | `UpdateList` | — | — | the list | yes |
| 2 | `CreateTask` | task id | optional | a task | yes |
| 3 | `UpdateTask` | task id | — | a task | yes |
| 4 | `CreateDocument` | document id | — | a document | no |
| 5 | `UpdateDocument` | document id | — | a document | no |
| 6 and up | a record kind (`OpKind::Record`): even creates, odd updates | any one CBOR item | — | that record | no |

Kinds 4 and up are record kinds (ADR 0047). Documents are the first;
later kinds need no change to this section. A record kind a reader
doesn't know is kept ([3.6](#36-what-a-reader-keeps)).

The head tells readers which part of the log the writer had read. What
it means and how it is checked is in [4. The log](4-log.md). An op may
have no head (ops in snapshots, and ops from apps before ADR 0028).

## 3.3 Encoding `0x02`: deterministic CBOR

The op is `0x02` followed by exactly one CBOR item
([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949)), a map.

### The deterministic form

Everything after the version byte MUST be in RFC 8949's core
deterministic form (§4.2.1), within what ops use. A reader MUST refuse
the op (`Malformed`) unless all of these hold:

- integers, lengths and map sizes in their shortest form;
- definite lengths only;
- map keys unique, in increasing order of their encoded bytes;
- text is valid UTF-8;
- no tags, no floats, no simple values but `false`, `true` and `null`;
- items nest at most 32 deep: an item sits inside at most 32 arrays and
  maps, the op's own map included;
- exactly one item, with no bytes after it.

An item a reader keeps without reading it (a field it doesn't know, a
record kind's id, an extension value) may hold any integer CBOR has,
−2⁶⁴ to 2⁶⁴−1: the reader keeps it as it is. Only the values below
have a narrower type.

The same op is always the same bytes, so signatures and test vectors
are stable.

### The op map

| Key | Holds | CBOR | When |
|---|---|---|---|
| 0 | HLC | `[wall_ms, counter, device]`: uint, uint, 16-byte bstr | always |
| 1 | kind | uint (at most 2³²−1) | always |
| 2 | id | kinds 2–5: 16-byte bstr; a record kind: any one item | kinds 2 and up; never for 0 and 1 |
| 3 | parent | 16-byte bstr | kind 2 only, when it has one |
| 4 | fields | array of entries | always, even if empty |
| 5 | head | `[len, chain hash]`: uint, 32-byte bstr | when the writer has one |
| 6 | `crit` | array of uints | only when needed; the core never writes it |

```cddl
op = {
  0: hlc,
  1: uint,              ; kind
  ? 2: any,             ; id
  ? 3: bstr .size 16,   ; parent
  4: [* entry],
  ? 5: [uint, bstr .size 32],
  ? 6: [* uint],        ; crit
  * uint => any         ; keys a reader doesn't know: ignored
}
hlc = [wall_ms: uint, counter: uint, device: bstr .size 16]
entry = [key: uint, value: any]            ; a field it has once
      / [key: uint, id: any, value: any]   ; a field it has once per id
```

- A map key must be an unsigned integer. A map key a reader doesn't
  know MUST be ignored. It is not kept: it is gone once the op is
  written again (in a snapshot).
- Kinds 0 and 1 MUST NOT have key 2 or 3. Kinds 3 and up MUST NOT have
  key 3. Kinds 2 and up MUST have key 2. A reader refuses any other
  combination (`Malformed`).
- The writer puts the keys in increasing order, as the deterministic
  form requires: 0, 1, 2, 3, 4, 5, 6.

### Entries

Each item of key 4 is one field write:

- **`[key, value]`** for a field a task, list or document has once
  (Title, Name, Flagged…);
- **`[key, id, value]`** for a field it has once per id (a Tag per name,
  a Member per user, an Attachment per id…).

The key is the field's number (tables in [3.4](#34-op-kinds-and-fields)).
Entries go in the order the writer made them; a later write in one op
wins over an earlier one ([2. IDs, clocks and merging](2-merge.md)).
Several fields of any kind MAY go in one `0x02` op: a reader that
doesn't know one keeps it and reads the rest ([3.6](#36-what-a-reader-keeps)).
In `0x01` some fields MUST go alone
([Fields written alone](#fields-written-alone)).

A reader knows the keys from 0 up to its highest, with no gaps. For a
key it knows:

- the entry MUST have the form the table gives (2 items for a field it
  has once, 3 for a per-id field), or the op is `Malformed`;
- the id and the value MUST read as the table's shape, exactly
  ([strict reading](#strict-reading-one-encoding-per-value)), or the op
  is `Malformed`.

A key above the reader's highest is kept as it came
([3.6](#36-what-a-reader-keeps)). An entry of fewer than 2 or more than
3 items, or whose key isn't an unsigned integer that fits in 32 bits, is
`Malformed`.

### Value shapes

A value is written the way its type in the core is laid out, with no
names:

| Type in the core | CBOR |
|---|---|
| struct, tuple (a record) | array of its fields, in declaration order |
| enum choice that holds nothing | its number, a bare uint |
| enum choice that holds something | `[number, …what it holds]`, in declaration order |
| `Option` | `null` when absent, else the value itself (no wrapper) |
| `bool` | `false` / `true` |
| unsigned and signed integers | major type 0 / 1, shortest form |
| `String` | text |
| `Vec<u8>`, `[u8; N]`, a 16-byte id, a `UserId` | byte string, when it has at least one byte |
| an empty `Vec<u8>` | `[]` (`0x80`), **not** `h''` |
| `Vec<T>` of anything else | array |
| `BTreeMap` | map, keys sorted by their encoded bytes |
| date (`NaiveDate`) | text `"YYYY-MM-DD"`; see [Dates and times](#dates-and-times) |
| date and time (`NaiveDateTime`) | text `"YYYY-MM-DDTHH:MM:SS"`, with a fraction of a second only when it isn't 0, in 3, 6 or 9 digits, the fewest that hold it (half a second is `.500`). Other spellings, such as `.5`, are refused; see [Dates and times](#dates-and-times) |
| weekday | text: `"Mon"`, `"Tue"`, `"Wed"`, `"Thu"`, `"Fri"`, `"Sat"`, `"Sun"` |
| time zone (`Tz`) | text: its IANA name, e.g. `"Europe/Berlin"`, matched exactly ([2.8.5](2-merge.md#285-times-zones-and-daylight-saving)) |
| `FractionalIndex` | text ([2. IDs, clocks and merging](2-merge.md)) |

The rule for bytes is the core's: a run of one or more `u8`s is written
as a byte string, and a run of none as an empty array. Floats are never
written.

The shapes the fields use:

```cddl
id16       = bstr .size 16   ; TaskId, ListId, DeviceId, AttachmentId, CommentId,
                             ; DocumentId, ViewId, ShareLinkId
user       = bstr .size 32   ; UserId
b32        = bstr .size 32
blob       = bstr / []       ; Vec<u8>: [] when empty
date       = tstr            ; "2026-11-28"
datetime   = tstr            ; "2026-11-28T08:00:00"
frac       = tstr            ; a fractional index
weekday    = "Mon" / "Tue" / "Wed" / "Thu" / "Fri" / "Sat" / "Sun"

state      = 0                          ; Open
           / [1, at: hlc]               ; Done
           / [2, at: hlc]               ; LetGo
when       = [0, date]                  ; Date
           / [1, datetime]              ; Floating
           / [2, at: datetime, tz: tstr]; Zoned
recurrence = [rule, start: date, anchor: 0 / 1, on_missed: 0, ends]
rule       = [0, interval: uint]                          ; Daily
           / [1, interval: uint, weekdays: [* weekday]]   ; Weekly
           / [2, interval: uint, day: month-day]          ; Monthly
           / [3, interval: uint, month: uint, day: month-day] ; Yearly
month-day  = [0, uint]                  ; Day(1..31)
           / 1                          ; Last
           / [2, n: int, weekday]       ; Nth (n: 1..4 or -1)
ends       = null / [0, until: date] / [1, count: uint]
reminder   = [base: 0 / 1, offset]      ; base: 0 PlannedFor, 1 Deadline
offset     = 0 / [1, minutes: uint]     ; AtTime / Before
assignee   = [0, user] / [1, id16]      ; Member / Guest (share link)
attachment = [name: tstr, media_type: tstr, size: uint, file_id: id16, key: b32,
              chunks: [* b32], thumbnail: blob / null, places: [* place]]
place      = [0, blob] / 1 / [2, url: tstr]   ; Inline / Relay / Link
comment    = [author: [0, user] / [1, id16], text: tstr]
member     = [user, keys, role: 0 / 1 / 2, display_name: tstr / null]
                                        ; role: 0 Owner, 1 Editor, 2 Viewer
keys       = [sign: b32, agree: b32]    ; MemberKeys
share-link = [id: id16, created_by: user, label: tstr / null, revoked: bool,
              auth_key: b32, agree_key: b32]
profile    = [name: tstr, avatar: tstr / null, color: tstr]
view       = [name: tstr, sort_key: frac, lists: [* id16], tags: [* tstr],
              dates: uint, flagged_only: bool, state: uint, sort: uint,
              group: uint, extensions: {* tstr => any}]
```

A `view` (a saved view, ADR 0051) always has these 10 items. Its
`extensions` map holds other apps' options, each one CBOR item, kept as
it came; a name may come once.

### Dates and times

A date is a day of the proleptic Gregorian calendar from `-262143-01-01`
to `+262142-12-31` ([2.8.1](2-merge.md#281-the-rule)). Its text is
chrono's:

- A year from 0 to 9999 is four digits, with no sign: `0999`, `2026`.
- Any other year is its sign (`+` or `-`) and then its value in at
  least four digits, with no other leading zeros: `+10000`, `-0001`,
  `-10000`.
- The month and the day are two digits each.

A date and time is the date, `T`, then `HH:MM:SS` and the fraction as in
the table above. `HH` is `00` to `23` and `MM` is `00` to `59`. `SS` is
`00` to `59`, or `60` for a leap second: chrono's leap second, which the
reference reads on any day and after any minute (`08:00:60` is the
second after `08:00:59`, and sorts before `08:01:00`). The fraction
follows the `60` the same way.

In `0x02` only this spelling is read
([strict reading](#strict-reading-one-encoding-per-value)): `+2026-11-28`,
`10000-01-01` and `2026-1-5` are refused, and so is a date outside the
range. In `0x01` the reference reads a date or time with chrono's parser
and doesn't check the spelling: it also takes a sign on any year, a year
of one to three digits, a month, day, hour, minute or second of one digit,
white space (Unicode's) before any number, `-`, `T` or `:` and at the
end, and a fraction of any number of digits, of which the first nine
count. A year without a sign is one to four digits: a fifth digit stands
where the `-` must be, so `02026-01-05` is refused. After a sign there is
no limit on the digits: chrono reads every digit that follows, so leading
zeros are free (`+0000000002026-01-05` is 5 January 2026), and only the
value counts: the date MUST still be in the range above. A writer MUST
write the spelling above (see [Known issues](README.md#known-issues)).

### Integer types

Each integer has a type, the same in both encodings. In `0x02` it is
the largest value the item may hold; in `0x01` it also decides the
bytes ([3.5](#35-encoding-0x01-postcard)): a `u8` or `i8` is one byte,
anything wider a varint, zig-zagged if signed.

| Value | Type |
|---|---|
| HLC `wall_ms`; head `len`; attachment `size`; `Declined`'s `invite`; `HelpSent`'s `at` | `u64` |
| A saved view's `dates`, `state`, `sort` and `group` | `u64` |
| HLC `counter`; op `kind`; a field key; a `crit` item; `ListField::Kind` | `u32` |
| A rule's `interval`; `Yearly`'s `month`; `ends`' `count`; `Before`'s `minutes` | `u32` |
| `AllDayReminderTime` | `u16` |
| `DeviceWraps`, `OpsVersion`, `DeviceOps`; a document's `Kind`; `Date`'s `which`; `month-day`'s `Day` | `u8` |
| `Nth`'s `n` | `i8` (two's complement in `0x01`: −1 is `ff`) |

In `0x01`, the number that picks an enum's variant (a `state`, a
`when`, a rule, a role, and so on) is postcard's variant index, a `u32`.

### Strict reading: one encoding per value

A reader MUST read each id and value as exactly the bytes the core
would write for it. Write the value back; if the bytes differ, the op
is `Malformed`. So, for example:

- `true` written as `1`, a choice that holds nothing written as `[0]`,
  an array with a field missing or one too many: refused;
- an empty byte run written as `h''` instead of `[]`: refused;
- an integer larger than its type ([Integer types](#integer-types); a
  `u8` field holding 256): refused;
- a value that doesn't parse as its type: refused. That includes a
  sort key that isn't a valid fractional index, a date or time that
  isn't one, and an id of the wrong length. One exception: a
  `PlannedFor` or `Deadline` that is a well-formed zoned time in a zone
  the reader doesn't know is kept as an unknown field, not refused
  ([2.8.5](2-merge.md#285-times-zones-and-daylight-saving)). In `0x01`,
  which can't keep a field, the op is refused.

A value that parses but fails a rule of
[1. The data model](1-model.md) (an attachment past its limits, a tag
name not in its stored form) is not a decoding matter: the op is read,
and that one field write is ignored where 1-model.md says so. A few
rules are judged in log order instead, and refuse the whole op: a
comment whose text isn't valid (empty, not trimmed, or over 4 000
characters) is one ([2.4.7](2-merge.md)).

### `crit`

Key 6 lists what a reader must know to read the op safely: a field
that needs another merge rule, a stricter permission, or that a reader
must act on. For each number `c` in it:

- `c` below 1000 is a field key. A reader that knows the op's kind but
  not key `c` (it is above its highest key) MUST refuse the op
  (`DecodeError::Critical(c)`). A reader that doesn't know the op's
  kind at all MUST refuse it for any field key.
- `c` of 1000 or more is the record kind `c − 1000`. A reader that
  doesn't know that kind MUST refuse the op.

A key or kind the reader knows is fine. The `crit` check comes before
the fields are read. An op refused this way makes the reader's copy of
the list incomplete, as any refused op does.

Because of the 1000 offset, a field that may go in `crit` needs a key
below 1000.

## 3.4 Op kinds and fields

In both encodings a field's number is the same: its key in `0x02`, its
variant index in `0x01`. Numbers are only ever appended. "Per" names
the id of a per-id field; "—" means a field it has once. "`0x02` only"
fields can't be written in `0x01` ([3.7](#37-which-encoding-a-writer-uses)).

### Task fields (`TaskField`), kinds 2 and 3

| Key | Field | Per | Value |
|---|---|---|---|
| 0 | `Title` | — | tstr |
| 1 | `Notes` | — | tstr / null |
| 2 | `SortKey` | — | frac |
| 3 | `State` | — | state |
| 4 | `PlannedFor` | — | when / null |
| 5 | `Deadline` | — | when / null |
| 6 | `Recurrence` | — | recurrence / null |
| 7 | `Occurrence` | — | date / null |
| 8 | `Reminders` | — | `[* reminder]` |
| 9 | `Assignee` | — | assignee / null |
| 10 | `Deleted` | — | bool |
| 11 | `Parent` | — | id16 / null |
| 12 | `DeletedWith` | — | `[* id16]` |
| 13 | `Attachment` | attachment id (id16) | attachment / null |
| 14 | `Tag` | name (tstr) | bool (on) |
| 15 | `Flagged` | — | bool |
| 16 | `Comment` | comment id (id16) | comment / null |
| 17 | `Extension` | name (tstr) | any one item; `null` deletes. `0x02` only |

### List fields (`ListField`), kinds 0 and 1

| Key | Field | Per | Value |
|---|---|---|---|
| 0 | `Name` | — | tstr |
| 1 | `SortKey` | — | frac |
| 2 | `Archived` | — | bool |
| 3 | `Deleted` | — | bool |
| 4 | `Member` | user | member / null |
| 5 | `ShareLink` | share link id (id16) | share-link / null |
| 6 | `Personal` | — | bool |
| 7 | `Followed` | list id (id16) | creator: user / null |
| 8 | `Layout` | — | blob |
| 9 | `Profile` | user | profile / null |
| 10 | `MyProfile` | — | profile |
| 11 | `Icon` | — | tstr |
| 12 | `Color` | — | tstr / null |
| 13 | `ContactLink` | secret (16-byte bstr) | `[name: tstr, made: date, stopped: bool]` |
| 14 | `Declined` | list id (id16) | `[creator: user, invite: uint]` |
| 15 | `RecoveryPin` | — | blob |
| 16 | `KemKey` | — | blob |
| 17 | `DeviceWraps` | device id (id16) | uint (≤ 255) |
| 18 | `AllDayReminderTime` | — | uint (≤ 65535) / null |
| 19 | `Person` | user | `[keys, profile / null]` |
| 20 | `Forgotten` | user | bool |
| 21 | `TodayPlace` | task id (id16) | frac / null |
| 22 | `Extension` | name (tstr) | any one item; `null` deletes. `0x02` only |
| 23 | `OpsVersion` | user | uint (≤ 255) |
| 24 | `DeviceOps` | device id (id16) | uint (≤ 255) |
| 25 | `Kind` | — | uint (≤ 2³²−1). `0x02` only |
| 26 | `View` | view id (id16) | view / null. `0x02` only |
| 27 | `HelperPart` | — | blob |
| 28 | `HelpSent` | user | `at`: uint (ms since 1970) |

### Document fields (`DocumentField`), kinds 4 and 5, `0x02` only

| Key | Field | Per | Value |
|---|---|---|---|
| 0 | `Title` | — | tstr |
| 1 | `Kind` | — | uint (≤ 255) |
| 2 | `Notes` | — | tstr / null |
| 3 | `SortKey` | — | frac |
| 4 | `Date` | which (uint ≤ 255) | date / null |
| 5 | `File` | attachment id (id16) | attachment / null |
| 6 | `Tag` | name (tstr) | bool (on) |
| 7 | `Link` | task id (id16) | bool (on) |
| 8 | `Deleted` | — | bool |
| 9 | `Extension` | name (tstr) | any one item; `null` deletes |
| 10 | `FileText` | attachment id (id16) | tstr / null |

### Fields of a record kind a reader doesn't know

None are known: every entry is kept as it came
([3.6](#36-what-a-reader-keeps)).

### What a reader refuses and what it keeps

| It meets | It does |
|---|---|
| a first byte other than `0x01`, `0x02` | refuses the op |
| `0x02` not in the deterministic form | refuses the op |
| a missing key 0, 1 or 4, or keys 2/3 against the kind's rule | refuses the op |
| a known key in the wrong form, or a value not exactly in its shape | refuses the op |
| a key or kind in `crit` it doesn't know | refuses the op |
| an op map key it doesn't know | ignores it |
| an entry whose key is above its highest | keeps it ([3.6](#36-what-a-reader-keeps)) |
| an op of a record kind it doesn't know | keeps the record ([3.6](#36-what-a-reader-keeps)) |
| an extension field | keeps it, merges it ([3.6](#36-what-a-reader-keeps)) |
| in `0x01`: a variant it doesn't know, or bytes that don't parse | refuses the op |

## 3.5 Encoding `0x01`: postcard

`0x01` is postcard, as in the README's [Postcard](README.md#conventions)
convention: the core's Rust types in declaration order, with no names
and no field numbers. A reader needs the types; this section gives them.

```
op   = 0x01 ‖ hlc ‖ kind ‖ more
hlc  = varint(wall_ms) ‖ varint(counter) ‖ 0x10 ‖ device (16 bytes)
kind = varint(kind number) ‖ the kind's fields
more = 0x00                                   ; no head
     / 0x01 ‖ varint(len) ‖ chain hash (32 bytes)
```

The kind's fields, in order:

| Kind | Fields |
|---|---|
| 0 `CreateList` | `fields: Vec<ListField>` |
| 1 `UpdateList` | `fields: Vec<ListField>` |
| 2 `CreateTask` | `task: TaskId`, `parent: Option<TaskId>`, `fields: Vec<TaskField>` |
| 3 `UpdateTask` | `task: TaskId`, `fields: Vec<TaskField>` |

A field is `varint(its number) ‖ its parts`. The parts are the same as
in [3.4](#34-op-kinds-and-fields): for a per-id field, the id first,
then the value's items in order (`ContactLink` is secret, name, made,
stopped; `Declined` is list, creator, invite; `Person` is user, keys,
profile). The value types are the ones in the CDDL above, field for
field, in the same order, and each integer has the type in
[Integer types](#integer-types). Only how each item is written differs.
On top of the README's rules:

- Every text in the CDDL (dates, times, weekdays, time zones, fractional
  indexes) is a postcard text.
- Every id that is a UUID (a list, task, comment or device id, and the
  like) is `0x10 ‖ 16 bytes`. An attachment's `file_id` is not one.
- `UserId`, `MemberKeys`' keys, a contact link's secret, and an
  attachment's `file_id`, `key` and chunk hashes are fixed-size arrays:
  their bytes, with no length.

What a reader does:

- It reads `hlc` and `kind`. A variant number it doesn't know, or bytes
  that don't parse, refuse the op: postcard can't skip what it doesn't
  know.
- After `kind` it reads `more` if it can. If `more` doesn't parse, the
  op has no head and still counts. Bytes after `more` are ignored, so
  fields may be appended to `more` later.
- Apps from before ADR 0028 write no `more`; their ops have no head.

`0x01` can carry only kinds 0–3, and none of: `TaskField::Extension`
(17), `ListField::Extension` (22), `ListField::Kind` (25),
`ListField::View` (26), or any field the writer keeps without knowing
it. A writer MUST NOT write those in `0x01`
([3.7](#37-which-encoding-a-writer-uses) says when they may be written
at all).

**What the reference reads anyway.** The reference reader doesn't check
this. In `0x01` it reads every variant of its own types, laid out as
postcard lays them out, and then judges and merges the op as if it had
come in `0x02` ([Known issues](README.md#known-issues)). A reader that
agrees with it reads these too:

| In `0x01` | Its parts, in order |
|---|---|
| kind 4 `CreateDocument`, 5 `UpdateDocument` | `document: DocumentId`, `fields: Vec<DocumentField>`; a document field is `varint(its key in 3.4) ‖ its parts`, as a task field is |
| kind 6 `Record` | `kind: u32` (the record kind), `id: bytes`, `fields: Vec<RawField>`; a `RawField` is `key: u32`, `id: Option<bytes>`, `value: bytes` |
| `Extension`: task field 17, list field 22, document field 9 | `name: String`, `value: Option<bytes>` |
| `ListField::Kind` (25) | `u32` |
| `ListField::View` (26) | `id: ViewId`, `view: Option<SavedView>`: the view's 10 items as in the CDDL, its `extensions` a postcard map (a varint count, then each name as a text and its value as bytes) |
| `Unknown`: task field 18, list field 29, document field 11 | `key: u32`, `id: Option<bytes>`, `value: bytes` |

Here `bytes` is a postcard byte string where `0x02` would have one CBOR
item. The reference doesn't check that it holds one, or that it is in
the deterministic form: bytes that hold no item (`ff`), more than one
(`01 02`), or one in another form (`18 01`) are read all the same. A
reader MUST NOT refuse the op for them. It MUST keep them as they came,
as bytes rather than as a CBOR item, and write them back unchanged in
`0x01`; an extension value counts toward the limits by its length in
bytes. The one place the reference looks inside them is a view's
`extensions`: a view whose extension value isn't one item in the
deterministic form is ignored, as a view outside the limits is
([1.12.6](1-model.md#1126-saved-views)). That value is checked on its
own, so the nesting limit counts from the value itself: no item in it
may sit inside more than 32 of its arrays and maps. (In `0x02` the same
value sits three deep in the op, so there it may nest 29 deep at most.) What the reference does when
it later writes such bytes in `0x02` is in
[Known issues](README.md#known-issues). An extension value of `f6` is
kept as that value, not read as a delete. An `Unknown` field is kept
under its `(key, id)` whatever the key, even one the reader knows: task
field 18 with key 0 is kept, not read as a title. In a view's `extensions` a name
that comes twice keeps its last value. The rest is as in `0x02`: what
the reader keeps ([3.6](#36-what-a-reader-keeps)), how the op is judged
([2.4.7](2-merge.md), [5. Keys and people](5-keys.md)) and how it
merges.

### Fields written alone

An older `0x01` reader refuses the whole op when it meets a field it
doesn't know, and so loses the op's other fields too. So fields added
after the first `0x01` apps go in ops of their own. In an op sealed in
`0x01`, a writer MUST write:

- `Attachment`, `Flagged`, `Comment`, `KemKey`, `DeviceWraps`,
  `AllDayReminderTime`, `Person`, `Forgotten`, `OpsVersion`,
  `DeviceOps`, `HelperPart` and `HelpSent` each alone: one field, the
  only one in its op;
- `Tag` and `TodayPlace` in ops that hold only more of the same field;
- `Parent` with nothing but a `SortKey`.

In `0x02` a reader keeps what it doesn't know, so a writer MAY mix them
with other fields there. The reference writes them as above in both
encodings. A reader MUST NOT refuse an op for how its fields are mixed;
it reads any mix, in either encoding.

## 3.6 What a reader keeps

An open format needs "keep what you don't understand". In `0x02` a
reader keeps three things it can't read, and gives them back unchanged.

### Fields it doesn't know

An entry whose key is above the reader's highest for that kind of
record (`TaskField::Unknown`, `ListField::Unknown`,
`DocumentField::Unknown`):

- **Stored:** its key, its id's CBOR bytes (if it has an id) and its
  value's CBOR bytes, exactly as they came.
- **Merged:** per `(key, id bytes)` on that task, list or document, the
  newest HLC wins, as for every field
  ([2. IDs, clocks and merging](2-merge.md)).
- **Passed on:** in every snapshot and checkpoint the reader writes, as
  entries of the same bytes, in an update op at the HLC of the write
  that stands ([4. The log](4-log.md)). Because they are kept, the
  reader writes them back byte for byte.
- **Shown:** never.
- **Who may write one:** on a task, whoever may edit that task; on a
  list, whoever may rename it ([5. Keys and people](5-keys.md)). A
  reader that doesn't know a field can't check more than that. A field
  that needs more goes in `crit`.

### Records of a kind it doesn't know

An op of a record kind the reader doesn't know (`OpKind::Record`):

- **Stored:** per `(list, kind ÷ 2, id bytes)`, so a create (even kind)
  and its update (the next, odd kind) are one record. The earliest
  create's HLC and kind are kept, and each field per `(key, id bytes)`,
  newest HLC wins, as it came.
- **Passed on:** in snapshots, as a create op at the create's HLC and
  update ops at the other fields' HLCs.
- **Shown:** never.
- **Who may write one:** the list's owners and editors
  ([5. Keys and people](5-keys.md)). A kind that needs more goes in
  `crit` as `1000 + kind`.

A list whose `Kind` field (25) a reader doesn't know is hidden, and kept
the same way ([1. The data model](1-model.md)).

### Extension fields

Extension fields are how another app adds a field of its own, under
its own name, without this spec changing: task key 17, list key 22,
document key 9, each `[key, name, value]`.

- **Name:** `domain/field`, e.g. `example.app/energy`: exactly one `/`,
  each side not empty and only of `a`–`z`, `0`–`9`, `.`, `-`, `_`; at
  most 128 bytes in all.
- **Value:** any one CBOR item, in the deterministic form. `null`
  (`0xf6`) deletes the field; so an extension can't hold `null` as a
  value.
- **Merged:** per name, the newest HLC wins.
- **Kept, synced and put in snapshots** by every reader. Todomu's apps
  show none.
- **Limits:** a value at most 4096 bytes (its CBOR); per task, list or
  document at most 32 live names, and at most 16384 bytes of names
  (UTF-8) and values together.
- **Writing:** a writer MUST NOT write a bad name, a value that isn't
  one deterministic item, or a write that takes the record past the
  limits. Deleting is always allowed.
- **Reading:** a reader judges each op's extension writes against the
  state before it, in log order. It refuses the whole op (as not
  permitted) if one write sets a bad name or a value over 4096 bytes,
  or if a write adds a name or makes a value longer and the record then
  has more than 32 names or 16384 bytes. A write that only deletes or
  shrinks always passes. A `null` under a bad name is ignored.
- **Who may write one:** as for fields a reader doesn't know, above.

A saved view's `extensions` map (ADR 0051) holds the same kind of
names and values, with the same limits per view.

## 3.7 Which encoding a writer uses

Apps that only read `0x01` are still installed. So a list moves to
`0x02` only once everyone on it reads it (ADR 0046, like hybrid wraps
in ADR 0030).

### Each device says what it reads

- A device that reads `0x02` writes `DeviceOps { device: its id,
  version: 2 }` (list key 24) into its user's personal list, once, at
  the end of a sync round. It writes only into a personal list that
  already exists.
- **My devices are ready** once every device of mine in use has written
  `DeviceOps` ≥ 2. A device is in use if it signed an op as me in any
  list I follow within the last 30 days (720 hours, by the hour the
  relay received it; [4. The log](4-log.md)). The device deciding always
  counts as ready.
- Once mine are ready, my device writes `OpsVersion { user: me,
  version: 2 }` (list key 23) into every list I'm a member of where I
  haven't yet. Each member writes only their own
  ([5. Keys and people](5-keys.md)).
- Both fields merge by the **highest version**, per user or per device,
  whatever the HLC. They never go down.

### A list's encoding

A list is on `0x02` when it has at least one member and every member
has `OpsVersion` ≥ 2 in it. Otherwise it is on `0x01`.

- Share-link guests don't count: they use the web app, which is
  deployed, not installed.
- My personal list has one member, me, so it switches once my devices
  are ready.
- Someone added later who hasn't written `OpsVersion` 2 puts the list
  back on `0x01` until they do. Ops already in `0x02` stay; that
  member's older devices can't read them until they update.

### Sealing an op

- On a list on `0x02`, a writer SHOULD seal every op in `0x02`.
- On a list on `0x01`, an op that `0x01` can carry
  ([3.5](#35-encoding-0x01-postcard)) MUST go in `0x01`.
- An op that `0x01` can't carry: extension fields, fields the writer
  keeps without knowing them, `Kind`, `View`, documents and other
  record kinds. On a list on `0x01` the writer works out the list's
  encoding again with its own not-yet-confirmed ops and this op
  counted. If that gives `0x02`, it seals the op in `0x02`. If not, it
  MUST NOT write the op; the core refuses the command with
  `CommandError::NeedsNewerApps`.
- This is how a new vault or helper's list starts on `0x02`: its create
  op holds `Kind` and my `OpsVersion` 2, and I'm its only member
  ([1. The data model](1-model.md)).
- An op of mine that is sealed again under a new key goes out as it
  was: in the list's encoding, or in `0x02` if `0x01` can't carry it.

### Snapshots and checkpoints

The ops inside a snapshot or checkpoint ([4. The log](4-log.md)) carry
no head. They are written in `0x02` when the list's state holds
anything `0x01` can't carry (kept fields, extension fields, saved
views, documents, kept records, or a `Kind` other than 0), and
otherwise in the list's encoding. A device doesn't make a snapshot
that needs `0x02` while the list is on `0x01`.

## 3.8 Worked examples

The bytes below are from the core's tests, cited with each one. Ids
come from the tests' `from_random_bytes`, which sets the UUID version
and variant bits: `[2; 16]` becomes `02020202020242028202020202020202`.

### An update in `0x02`, with a head

From `sync/src/op.rs` `tests::a_test_vector`: task
`03030303030343038303030303030303` gets the title "Milk" and a flag, at
HLC 1000.1 on device `0202…`, by a device whose head is length 5, hash
`09` × 32.

```
02                                        version 0x02
a5                                        map, 5 pairs
   00                                     0: HLC
   83 19 03e8 01                          [1000, 1,
      50 02020202020242028202020202020202  h'0202…0202']
   01 03                                  1: kind 3, UpdateTask
   02 50 03030303030343038303030303030303 2: task id
   04 82                                  4: two entries
      82 00 64 4d696c6b                   [0, "Milk"]      Title
      82 0f f5                            [15, true]       Flagged
   05 82 05 58 20 0909…09 (32 bytes)      5: head [5, h'09…09']
```

```
{
  0: [1000, 1, h'02020202020242028202020202020202'],
  1: 3,
  2: h'03030303030343038303030303030303',
  4: [[0, "Milk"], [15, true]],
  5: [5, h'0909090909090909090909090909090909090909090909090909090909090909']
}
```

### A field the reader doesn't know, kept

From `sync/src/op.rs` `tests::a_field_this_app_doesnt_know_is_kept_as_it_came`:
the same task gets "Milk" and field 40 with id `"a"` and value
`{1: [true]}`. The reader keeps field 40 and writes the op back byte
for byte.

```
02 a4
   00 83 1903e8 01 50 02020202020242028202020202020202
   01 03
   02 50 03030303030343038303030303030303
   04 82
      82 00 64 4d696c6b                   [0, "Milk"]
      83 18 28 61 61 a1 01 81 f5          [40, "a", {1: [true]}]
```

```
{
  0: [1000, 1, h'02020202020242028202020202020202'],
  1: 3,
  2: h'03030303030343038303030303030303',
  4: [[0, "Milk"], [40, "a", {1: [true]}]]
}
```

### `crit`

From `sync/src/op.rs` `tests::crit_refuses_an_op_whose_field_this_app_doesnt_know`:
the same update with no fields and `crit` naming key 40. A reader whose
highest task key is 17 refuses it with `Critical(40)`. With `06 81 0f`
(`crit: [15]`) instead, it reads the op.

```
02 a5
   00 83 1903e8 01 50 02020202020242028202020202020202
   01 03
   02 50 03030303030343038303030303030303
   04 80                                  4: []
   06 81 18 28                            6: [40]
```

### A record of a kind the reader doesn't know

From `sync/src/op.rs` `tests::a_record_of_a_kind_this_app_doesnt_know_is_kept`:
kind 42 (even, a create) with id `"p1"` and two fields. The reader keeps
it as `OpKind::Record` and writes it back byte for byte.

```
02 a4
   00 83 1903e8 01 50 02020202020242028202020202020202
   01 18 2a                               1: kind 42
   02 62 7031                             2: "p1"
   04 82
      82 00 64 416e6e61                   [0, "Anna"]
      83 01 01 f5                         [1, 1, true]
```

```
{0: [1000, 1, h'0202…0202'], 1: 42, 2: "p1", 4: [[0, "Anna"], [1, 1, true]]}
```

### An update in `0x01`

From `sync/tests/attachments.rs`
`the_attachment_field_is_number_13_and_old_ops_still_decode`: task
`02020202020242028202020202020202` gets the title "x" at HLC 1.2 on
device `0404…`, written by an app from before heads.

```
01                                        version 0x01
01                                        wall_ms 1 (varint)
02                                        counter 2 (varint)
10 04040404040444048404040404040404       device: length 16, bytes
03                                        kind 3, UpdateTask
10 02020202020242028202020202020202       task: length 16, bytes
01                                        fields: 1
   00                                     TaskField 0, Title
   01 78                                  "x": length 1, bytes
```

## Reasons

- [ADR 0001](../adr/README.md): per-field merge, newest HLC
  wins; why several fields go in one op.
- [ADR 0007](../adr/README.md): ops are
  signed and sealed per list; who may write what.
- [ADR 0023](../adr/README.md): `Parent` and `DeletedWith`,
  and why fields were written alone in `0x01`.
- [ADR 0028](../adr/README.md): the head after
  the op.
- [ADR 0030](../adr/README.md): the "everyone reads it"
  rollout that `0x02` copies.
- [ADR 0046](../adr/README.md): `0x02`,
  keeping unknown fields, `crit`, extension fields, the rollout.
- [ADR 0047](../adr/README.md): record kinds, documents, `Kind`,
  `crit` for kinds.
- [ADR 0048](../adr/README.md): `FileText`.
- [ADR 0051](../adr/README.md): saved views, `0x02` only.
- [ADR 0053](../adr/README.md): `HelperPart`
  and `HelpSent`.

## Checked against

| Rule | Test |
|---|---|
| Version byte: `0x01` and `0x02` read, others refused, empty refused | `sync/tests/replica.rs` `ops_round_trip_through_the_encoding` |
| Both encodings round-trip the ops the core writes | `sync/tests/replica.rs` `ops_round_trip_through_the_encoding` |
| `0x02` bytes of an update with a head | `sync/src/op.rs` `tests::a_test_vector` |
| Deterministic form: refused otherwise | `sync/src/cbor.rs` `tests::only_the_deterministic_form_passes` |
| Integers and text as RFC 8949 Appendix A | `sync/src/cbor.rs` `tests::integers_and_text_match_rfc_8949_appendix_a` |
| Records as arrays, choices as numbers, maps sorted, empty bytes as `[]` | `sync/src/cbor.rs` `tests::records_are_arrays_and_choices_are_numbers` |
| Wrong shapes refused (missing field, choice as array, trailing bytes, floats) | `sync/src/cbor.rs` `tests::wrong_shapes_are_refused` |
| One encoding per value; wrong entry form refused | `sync/src/op.rs` `tests::only_one_encoding_of_an_op_is_read` |
| Task and list field keys are the variant numbers | `sync/src/op.rs` `tests::field_keys_are_the_variants_numbers` |
| Document keys, kinds 4 and 5; `Kind` is key 25 and needs `0x02` | `sync/src/op.rs` `tests::document_field_keys_are_the_variants_numbers` |
| `Parent` 11, `DeletedWith` 12 | `sync/tests/replica.rs` `the_parent_fields_are_numbers_11_and_12` |
| `0x01` bytes, postcard layout; `Attachment` is 13 | `sync/tests/attachments.rs` `the_attachment_field_is_number_13_and_old_ops_still_decode` |
| `0x01` fields appended in order | `sync/tests/tags.rs` `the_tag_field_decodes_after_every_older_field`, `sync/tests/today_order.rs` `the_today_place_field_decodes_after_every_older_list_field`, `sync/tests/flag.rs` `a_flag_op_round_trips` |
| `0x01` head after the op; old readers skip it; a bad head is no head | `sync/src/op.rs` `tests::a_head_rides_after_the_op_and_old_readers_skip_it` |
| Unknown field kept, written back byte for byte, in snapshots | `sync/src/op.rs` `tests::a_field_this_app_doesnt_know_is_kept_as_it_came` |
| `crit` with an unknown key refuses; a known key is fine | `sync/src/op.rs` `tests::crit_refuses_an_op_whose_field_this_app_doesnt_know` |
| Unknown record kind kept, merged per field, in snapshots | `sync/src/op.rs` `tests::a_record_of_a_kind_this_app_doesnt_know_is_kept` |
| `crit` `1000 + kind`; any field of an unknown kind in `crit` refuses | `sync/src/op.rs` `tests::crit_refuses_a_record_kind_this_app_doesnt_know` |
| A list of a kind the reader doesn't know is hidden | `sync/src/op.rs` `tests::a_list_of_a_kind_this_app_doesnt_know_is_hidden` |
| Saved view: `0x02` only, its 10 items, `null` deletes | `sync/src/op.rs` `tests::a_saved_view_goes_in_cbor_only`, `tests::a_saved_view_has_one_shape` |
| Saved view numbers and extensions a newer app wrote are kept | `sync/src/op.rs` `tests::numbers_and_extensions_a_newer_app_wrote_are_kept` |
| Extension field names | `sync/src/op.rs` `tests::extension_names` |
| Extension limits when writing | `sync/tests/extension_fields.rs` `extension_fields_keep_within_the_limits` |
| Extension limits when an op arrives: refused whole | *untested* |
| Extension fields merge per name, kept through others' edits, `null` deletes | `sync/tests/extension_fields.rs` `a_list_switches_once_everyone_on_it_reads_0x02` |
| Extension fields in snapshots and after a restart | `sync/tests/extension_fields.rs` `extension_fields_come_back_after_a_restart_and_from_a_snapshot` |
| A list switches once every member wrote `OpsVersion` 2; `NeedsNewerApps` before | `sync/tests/extension_fields.rs` `a_list_switches_once_everyone_on_it_reads_0x02` |
| Someone added later puts the list back on `0x01` | `sync/tests/extension_fields.rs` `someone_added_later_on_an_old_app_puts_the_list_back_on_0x01` |
| `OpsVersion` waits for every device of mine in use | `sync/tests/extension_fields.rs` `my_lists_wait_for_every_device_of_mine_in_use` |
| A device quiet for 30 days no longer holds `OpsVersion` back | *untested* |
| Share-link guests don't hold a list on `0x01` | `sync/tests/extension_fields.rs` `a_guest_counts_as_ready` |
| A saved view waits for my personal list on `0x02` | `sync/tests/views.rs` `a_view_waits_for_my_personal_list_on_0x02` |
| A new vault starts on `0x02` without waiting for my other devices | `sync/tests/vault.rs` `a_vault_doesnt_wait_for_my_other_devices` |
| A shared vault waits for every member | `sync/tests/vault.rs` `a_shared_vault_waits_for_everyone_then_syncs` |
| State holding saved views needs `0x02` in checkpoints | `sync/src/views.rs` `tests::views_come_back_from_a_checkpoint_and_need_0x02` |
| No snapshot that needs `0x02` while the list is on `0x01` | *untested* |
| `OpsVersion` and `DeviceOps` merge by the highest version | *untested* |
| Op map keys a reader doesn't know are ignored | *untested* |
| Keys 2 and 3 against the kind's rule refused | *untested* |
| A field key that isn't a 32-bit uint, or an entry of 1 or 4+ items, refused | *untested* |
| A value that doesn't parse as its type (bad sort key) refuses the op | *untested* |
| A date in a zone the reader doesn't know is kept, not refused (`0x02`) | `sync/src/op.rs` `tests::a_time_in_a_zone_this_app_doesnt_know_is_kept_and_shown_as_device_time` |
| `0x01`: a longer varint is accepted | *untested* |
| `0x01` writers never write `0x02`-only fields | *untested* |
| Dates: a year outside 0–9999 has its sign and at least four digits; the calendar ends at `+262142-12-31`; other spellings refused in `0x02` | vectors `date-year-past-9999`, `date-year-before-0`, `date-year-past-9999-without-sign`, `date-sign-on-a-four-digit-year`, `date-past-the-calendar` |
| Second `60` is a leap second, read and written back | vector `time-leap-second` |
| `0x01`: dates and times read with chrono's parser, the spelling unchecked | vector `v1-date-spelling-not-checked` |
| `0x01`: a year without a sign has at most four digits; after a sign, any number | vectors `v1-date-signed-year-any-digits`, `v1-date-unsigned-year-of-five-digits` |
| `0x01`: the reference reads `0x02`-only fields and kinds anyway | an extension field: vector `v1-extension-field-read`; the others *untested* |
| `0x01`: bytes that aren't one deterministic CBOR item are kept as they came, not refused | an extension value: vector `v1-value-not-one-cbor-item-passes`; the others *untested* |
| Newer fields go alone in their op (writer) | `sync/tests/flag.rs` `a_flag_is_one_field_alone_in_its_op`; `sync/tests/tags.rs` `a_tag_is_its_own_write_and_reaches_everyone_in_the_list`; `sync/tests/today_order.rs` `a_drag_is_one_op_of_places_in_my_personal_list` |
| A reader reads any mix of fields in one op | *untested* |

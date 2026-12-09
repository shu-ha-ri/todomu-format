# 2. IDs, clocks and merging

This section says how things are named, how changes are timed, and how a
device turns a list's accepted ops into one state. Two readers that
follow it MUST reach the same state from the same log.

The op bytes are in [3. Ops](3-ops.md). The fields themselves, and what
each one means, are in [1. The data model](1-model.md). Which ops a log
accepts, and in what order, is in [4. The log](4-log.md) and
[5. Keys and people](5-keys.md).

## 2.1 IDs

Every id is random, but for two that are derived from a secret (below).
None encodes a time, a device or a person, because the relay sees ids.

| Id | Core name | Bytes | Unique within |
|---|---|---|---|
| List | `ListId` | 16, UUIDv4 | everything |
| Task | `TaskId` | 16, UUIDv4 | everything (records are kept per list, see 2.3.1) |
| Document | `DocumentId` | 16, UUIDv4 | everything |
| Attachment, a document's file | `AttachmentId` | 16, UUIDv4 | its task or document |
| Comment | `CommentId` | 16, UUIDv4 | its task |
| Saved view | `ViewId` | 16, UUIDv4 | everything |
| Share link | `ShareLinkId` | 16, UUIDv4 | everything |
| Device | `DeviceId` | 16, UUIDv4 | everything; part of every clock (2.2) |
| User | `UserId` | 32, from the identity keys | see [5. Keys and people](5-keys.md) |
| Contact link | `ContactLinkId` | 16, derived from the link's secret, not a UUID | see [5. Keys and people](5-keys.md) |

**Derived ids.** Two ids don't come from the random source. Each is
derived from a secret, so the relay learns nothing from it:

- **My Inbox's list id**: a UUIDv4 made (as below) from the first 16
  bytes of `HKDF-SHA256(ikm = seed, salt = ∅, info = "todomu/v1/inbox/id")`,
  so every device of mine makes the same one
  ([My Inbox](5-keys.md)).
- **A contact link's id**:
  `HMAC-SHA256(secret, "todomu/v1/contact-link-id")`, first 16 bytes,
  with no version bits set ([Contact links](5-keys.md)).

Every other id is made new as follows.

**Making a UUIDv4 id.** A writer MUST take 16 bytes from the operating
system's secure random source (for the Inbox, the derived bytes) and
then set the version and variant bits as RFC 9562 says:

```
byte[6] = (byte[6] & 0x0f) | 0x40
byte[8] = (byte[8] & 0x3f) | 0x80
```

That leaves 122 random bits. A writer MUST NOT use UUIDv7 or any other
version that embeds a time, a counter, a hardware address or a hash of
content. A device id MUST NOT come from hardware. A writer MUST make a
new id for each new thing; a task copied or moved to another list gets a
new id ([ADR 0027](../adr/README.md)).

A reader takes the 16 bytes as they come. The reference does not check
the version bits, and a reader MUST NOT refuse an op because of them.

**Text form.** Where an id is written as text (the export file, links
the apps share), it is the RFC 9562 form: 36 characters, lower case,
hyphens after the 4th, 6th, 8th and 10th byte. The bytes `00 01 02 … 0f`
made into a v4 id read:

```
00010203-0405-4607-8809-0a0b0c0d0e0f
```

A `UserId` as text is 64 lower-case hex digits; a contact link id is 32.

**Order of ids.** Where ids break a tie, they compare as their bytes,
unsigned, first byte first. For UUID ids this is the same order as their
lower-case text forms.

## 2.2 The hybrid logical clock

Every op carries one clock value, an `Hlc`. Every field the op writes
takes that value. Clocks order all writes in a way that respects
causality (an edit made after seeing another sorts after it) and stays
close to real time.

### 2.2.1 Parts and order

| Part | Core name | Type | Meaning |
|---|---|---|---|
| Wall time | `wall_ms` | `u64` | milliseconds since 1970-01-01T00:00Z; may run a little ahead of real time |
| Counter | `counter` | `u32` | orders events within one millisecond |
| Device | `device` | `DeviceId` | the device that issued it |

Two clocks compare by `wall_ms`, then `counter`, then `device` (as bytes,
2.1). This is a total order. Its bytes in an op are in
[3. Ops](3-ops.md).

Example, in the order they sort:

```
(1000, 0, 1111…)  <  (1000, 0, 2222…)  <  (1000, 1, 1111…)  <  (1001, 0, 1111…)
```

### 2.2.2 Issuing a clock (send)

Each device keeps `last`, the largest `(wall_ms, counter)` it has issued
or observed, with its own device id. A device MUST store `last` and keep
it across restarts. A new device starts from `(0, 0, own id)`.

To issue a clock for a new op, with `physical` the device's time in ms:

1. `wall = max(last.wall_ms, physical)`.
2. If `wall == last.wall_ms`, `counter = last.counter + 1`; otherwise
   `counter = 0`.
3. If that counter would pass `u32::MAX`, use `wall + 1` and counter 0.
4. `last = (wall, counter, own device)`. That is the op's clock.

So each clock a device issues is strictly greater than every clock it
issued or observed before, even if its physical clock goes back. A
device MUST issue a fresh clock for every op and MUST NOT reuse one. All
fields in one op share the op's clock.

### 2.2.3 Observing a clock (receive)

After a device applies ops from a log, it observes the largest clock
among them, after the cap in 2.2.4. To observe `remote` at physical time
`physical`:

1. If `remote.wall_ms > physical + 24 h` (86 400 000 ms, `DEFAULT_MAX_DRIFT_MS`),
   the device MUST NOT change `last`. The op still applies.
2. Otherwise, if `(remote.wall_ms, remote.counter) > (last.wall_ms,
   last.counter)`, set `last = (remote.wall_ms, remote.counter, own
   device)`.

The device id of `remote` plays no part. The next clock the device
issues is then strictly greater than `remote`.

The reference observes once per batch of entries, with the batch's
largest clock. If that one is refused, smaller ones in the batch are not
observed either. A reader MAY observe each op's clock instead: either way
the merge result is the same, only later local clocks differ.

### 2.2.4 The receive cap (field pinning)

A clock far in the future would win every field until real time caught
up. To bound that, the relay stamps each entry with the hour it received
it ([4. The log](4-log.md)), and the reader caps every op by that hour
**before** judging or merging it:

```
latest_ms = (hour + 1) × 3 600 000 + 600 000     // end of that hour + 10 min (PIN_GRACE_MS)
op.hlc.wall_ms = min(op.hlc.wall_ms, latest_ms)
```

`hour` is hours since 1970-01-01T00:00Z by the relay's clock. Only
`wall_ms` is capped; `counter` and `device` stay. From then on the
capped clock is the op's clock everywhere: in every register it writes,
as a task's creation time, as the age of a link (2.5), in
`last_touched`, and in what the device observes (2.2.3).

Clocks inside field values are not capped. A task's state `Done { at }`
or `LetGo { at }` keeps the clock that was written.

Example. An op claims `wall_ms = 1 770 192 000 000` (a month ahead). The
relay received it in hour 491 000 (2026-01-05, 08:00 to 09:00 UTC). Its
clock becomes `1 767 604 200 000` (09:10 UTC). An honest edit made two
hours later wins.

A reader MUST apply the cap. Honest offline edits upload after they were
made, so the cap never touches them.

### 2.2.5 Equal clocks

Distinct ops of honest devices never share a clock. Two writes can still
carry equal clocks in two cases:

- two writes to one field inside one op;
- two ops of one device whose counters were equal and whose wall times
  the cap made equal.

The register rule in 2.3 settles both the same way: the write applied
later wins. Within an op that is the later field. Between ops it is the
one later in the log, because a reader MUST apply a list's accepted ops
in log order ([4. The log](4-log.md)).

## 2.3 The merge rule

The state of a list is a set of registers. Each register holds one value
and the clock that wrote it.

**Last writer wins.** A write with clock `c` replaces the register's
value if the register is empty or `c ≥` the register's clock. Otherwise
it is dropped. Each field of each record is one register; a field keyed
by an id or a name (2.4) is one register per key.

So, for ops with distinct clocks, applying a set of ops in any order,
any number of times, gives the same state: the merge is commutative,
associative and idempotent.

**Accepted first, merged second.** A log is read in log order. Whether
an op is accepted (signature, epoch, permissions, limits) is judged
against the state built from the entries before it; see
[4. The log](4-log.md) and [5. Keys and people](5-keys.md). Only accepted
ops are merged, and they are merged by the rules below. The judgements
that touch merging are listed in 2.4.7.

**A write that is not valid is ignored.** Some fields check their value
when it is merged (2.4). A write that fails the check leaves the register
as it was, unless the table says otherwise. Nothing else in the op is
affected.

### 2.3.1 Records

| Record | Kept by | Created when |
|---|---|---|
| List | list id | a `CreateList` op has been merged |
| Task | (list id, task id) | a `CreateTask` op has been merged in that list |
| Document | (list id, document id) | a `CreateDocument` op has been merged in that list |
| Record of an unknown kind | (list id, kind ÷ 2, id bytes) | an op with an even kind has been merged |

**Creates.** A create op is a set of ordinary writes with the create's
clock. It also sets the record's identity, which no later op changes:

- the creation clock is the **earliest** clock of all create ops for that
  record;
- for a task, the parent it is born under (`parent` in `CreateTask`)
  comes from that same earliest create.

Two creates for one id only come from a client that misbehaves. Keeping
the earliest makes every reader agree. The fields of every create are
written like any other writes.

**Updates before the create.** An update for a record that has not been
created yet is merged into its registers all the same. The record is not
shown until a create arrives. Then it shows every write, whatever order
they came in. (Comments are the exception: the log refuses a new comment
on a task not yet created, see 2.4.7.)

**Lists are separate.** A task record is kept per list. An op in one
list's log that names a task of another list writes into a record of its
own list, which has no create and is never shown. It can't touch the
other list's task.

**Visibility is read, not written.** A task is shown only if its record
was created and is not deleted, and its list is live (created, not
deleted), holds tasks, and is not a personal list or a recovery helper's
list. Hiding a deleted list's tasks writes nothing to them.

### 2.3.2 Defaults

A register that was never written reads as:

| Field | Reads as |
|---|---|
| title, name | empty text |
| sort key | `V` (the first key, 2.6) |
| state | open |
| flagged, archived, deleted | false |
| any optional field | none |
| a list's icon | the default icon; colour: none |

## 2.4 Each field

### 2.4.1 Tasks

| Field | Core name | Merge |
|---|---|---|
| Title, notes, sort key, state, planned for, deadline, recurrence, occurrence, reminders, assignee, flagged | `Title` … `Flagged` | one register each |
| Deleted | `Deleted` | one register; see 2.4.3 |
| Parent | `Parent` | one register; `None` is a value ("no parent"), not "unset"; see 2.5 |
| Taken along by a delete | `DeletedWith` | one register holding the whole list of task ids |
| Tags | `Tag { name, on }` | one register per tag key; see 2.4.2 |
| Attachments | `Attachment { id, attachment }` | one register per attachment id; `None` removes |
| Comments | `Comment { id, comment }` | per comment id; see 2.4.4 |
| Extension fields | `Extension { name, value }` | one register per name; `None` deletes |
| Fields this reader doesn't know | `Unknown { key, id, value }` | one register per (key, id bytes), the value's bytes as they came |

Checks on merge (an invalid write is ignored):

- **Attachment:** a `Some` value MUST pass `Attachment::validate`
  ([1. The data model](1-model.md)). `None` always merges.
- **Tag:** the name MUST equal what `tag_name` makes of it (2.4.2).
- **Comment:** a `Some` value MUST pass `Comment::is_valid`. `None`
  always merges.
- **Extension:** the name MUST be a valid extension name and the value at
  most 4096 bytes ([3. Ops](3-ops.md)).

Read-time rules:

- **Recurrence:** a rule that fails validation (2.8.1) is read as no rule.
- **Occurrence** is read only while the task has a (valid) recurrence;
  otherwise it reads as none. The register keeps its value.
- **`last_touched`** is the largest clock among the task's creation and
  its registers: every field above except extension and unknown fields,
  each tag, each attachment, and each comment's write, first-write and
  delete clocks. It is never written.

**Several fields in one op.** An op may write several fields, so that
related changes land together. Each field still merges on its own: a
newer write to one of them does not undo the others.

### 2.4.2 Tags

A tag's **key** is its name in lower case (Unicode lower-casing,
`tag_key`). The register for a key holds the name as written and whether
the tag is on. The newest write per key wins, so writes that differ only
in case are one tag.

A write is valid only if its name is already in the form `tag_name`
makes: leading white space and `#`s removed, trailing white space
trimmed, every run of (Unicode) white space made one space, 1 to 50 characters, no control characters
([1. The data model](1-model.md)). Others are ignored.

**Spelling.** When reading, each tag is spelled as its **oldest standing
write** among all tasks the reader shows, in every list: the write with
the smallest clock among registers that hold the tag on. Equal clocks go
to the smaller spelling (bytes of its UTF-8). This is read only; nothing
is rewritten.

### 2.4.3 Deletes and tombstones

Nothing is ever removed from the state. A delete is a write.

| Thing | Delete | Comes back? |
|---|---|---|
| Task, document, list | `Deleted(true)` | yes: `Deleted(false)` with a newer clock (undo of a delete, [ADR 0033](../adr/README.md)) |
| Attachment, document file | `None` for its id | yes: a newer `Some` |
| Tag | `on = false` | yes: a newer `on = true` |
| Extension field | `None` | yes: a newer value |
| Saved view, Today place | `None` | yes: a newer value |
| Comment | `None` | **never** (2.4.4) |

A task delete is two ops on the deleted task (2.5.3). A deleted task's
registers stay; its sub-tasks are hidden by the reading rule, not by
writes to them. Restoring the task brings them back with it.

There is no garbage collection of tombstones in this version.

### 2.4.4 Comments

Per comment id, the reader keeps three things:

- **the comment:** a register (last writer wins) of the comment's value;
- **written:** the smallest clock of any valid `Some` write;
- **deleted:** the largest clock of any `None` write, if there is one.

A comment is shown if it has a value and no delete. A delete is final:
no write, however late its clock, brings the comment back. Its time is
*written*; it is *edited* at the register's clock if that is later.
Comments are shown by written clock, then id.

All three parts are joins, so the order of merging doesn't matter. Who
may write, edit and delete a comment is judged in log order (2.4.7).

### 2.4.5 Lists

| Field | Merge |
|---|---|
| Name, sort key, archived, deleted, personal, layout, all-day reminder time, helper part | one register each |
| Icon, colour, my profile | one register each; a value that isn't valid is ignored |
| All-day reminder time | a `Some` of 1440 or more minutes is ignored |
| Helper part | a value that doesn't read as a helper part is ignored |
| Profile, followed, person, forgotten, today place, saved view, extension field, help sent, unknown field | one register per key (user, list, task, view id, name, (key, id)) |
| Profile | a `Some` that isn't valid is written as `None` |
| Person | ignored unless the user id matches the keys it carries |
| Saved view | a `Some` that fails `saved_view_ok` is ignored |
| Device wraps, device ops, ops version | the **largest** version per device or user, whatever the clock |
| Contact link | per secret: the newest write (`≥`) gives name and date; `stopped` is the OR of all writes, so once stopped it stays stopped |
| Declined | per list: replaced only by a strictly newer clock (`>`), so on equal clocks the one earlier in the log stays |
| Personal | a plain register. An owner may write it in any op, not only the create op ([5. Keys and people](5-keys.md)) |
| Kind | a register, merged by clock like the others. Only the create op may write it: the log refuses an update op that holds `Kind`, whole (2.4.7). A reader MUST judge an op before it merges it; the reference's merge also ignores `Kind` in an update op |
| Members, share links | **not** by clock: resolved in log order, see [5. Keys and people](5-keys.md) |
| Recovery pin, KEM key | the first in the log counts, see [5. Keys and people](5-keys.md) |

**Several personal lists.** A device reads what's mine from every live
personal list it holds and merges them per key: the strictly newer
clock wins, and on equal clocks the list with the smaller id wins.
Contact links merge as in the table, device wraps and device ops take
the largest version. Normally there is one personal list
([5. Keys and people](5-keys.md)).

### 2.4.6 Documents and other records

A document's fields merge as a task's: title, kind, notes, sort key and
deleted are registers; dates are one register per date number; files one
per attachment id (`None` removes); tags as in 2.4.2; links one per task
id; read text one per attachment id; extension and unknown fields as for
tasks. On merge, a title outside 1 to 200 characters is ignored, an
invalid file is ignored, and read text longer than 32 768 bytes is
ignored. Read text shows only while its file does. Documents are shown
only in a live vault list.

A record of a kind this reader doesn't know ([3. Ops](3-ops.md)) is kept:
its creation is the earliest create (an even kind) with that create's
kind, and its fields are one register per (key, id bytes).

### 2.4.7 Judgements in log order that touch merging

These are decided per op in log order, against the state before it. An
op that fails one is refused whole ([4. The log](4-log.md)). Every reader
judges the same log in the same order, so all agree.

| Judgement | Refused when |
|---|---|
| Comment, new | the op is a create; the text isn't valid (empty, not trimmed, or over 4 000 characters); the author isn't the signer; or the task has not been created yet at that point of the log |
| Comment, edit | the comment isn't live; the text isn't valid; or the signer isn't its author |
| Comment, delete | the comment isn't live, or the signer is neither its author nor an owner |
| Comment, any write to a deleted one | always |
| Kind | the op isn't the list's create op |
| Extension fields | a write has a bad name or a value over 4096 bytes; or the op adds or lengthens a field and the record would then hold more than 32 fields or more than 16 KiB of names and values |
| Document files | the op adds files and the document would hold more than 20 |
| Saved views | the op adds views and the list would hold more than 100 |

A write that only removes or shrinks is always accepted.

## 2.5 Parents, sub-tasks and loops

A sub-task is a task with a parent. Its parent can change. Only one level
is shown. The tree is worked out when reading and never written
([ADR 0023](../adr/README.md)).

### 2.5.1 A task's link

- If the `Parent` register was ever written, the link is its value
  (a "moved" link). `Parent(None)` means no link.
- Otherwise the link is the parent from the task's create (a "born"
  link), if it had one.

The **age** of a link is the clock of the `Parent` write, or the task's
creation clock for a born link.

### 2.5.2 The reading rule

Per list, over every created task of that list, deleted ones included:

1. **Self-links.** A link to itself counts as no link.
2. **Loops.** Each task has at most one link, so loops never share a
   task. In each loop, the link of the task with the smallest
   (age, task id) is ignored. So the newer change wins. Equal ages only
   come from one device's writes or from the cap; then the link on the
   smaller task id is ignored.
3. **Gone tasks.** Work out each task's place from the top down:
   - a deleted task is **gone** (it is gone "by" itself);
   - a task with no link is **top-level**;
   - a task linked to a task not created in this list (unknown, or of
     another list): **gone** if its link is born, else **top-level**;
   - a task linked to a gone task: **gone** (by the same deleted task)
     if its link is born, or if that deleted task's `DeletedWith` names
     it; else **top-level**.
4. **Shown under.** A task linked to a top-level task T is shown under T.
   A task linked to a task S that is shown under T is shown under T too,
   *through* S (`via`). So a deeper chain is shown as one level.
5. **Order under a parent.** Take every task shown under T and sort it by
   (sort key, id). Then list, in that order, the ones not shown through
   another task, each followed at once by the ones shown through it, the
   same way.

Gone tasks are not shown. When a task hangs on a gone task, the
`DeletedWith` that counts is that of the deleted task its parent is gone
by: the parent itself if it is deleted, otherwise the deleted task the
parent went with. A delete further up that names the task does not
count when its parent was deleted by itself. The table in
[ADR 0023](../adr/README.md) walks through the races.

Example. Tasks 1, 2, 3 are top-level. At clock 10, 1 is put under 2; at
clock 11, 3 is put under 1; at clock 12, 2 is put under 3. That is a loop
2 → 3 → 1 → 2. The oldest link is 1's (age 10), so it is ignored:

```
1   top-level
3   under 1
2   under 1, through 3
```

### 2.5.3 Writing parent changes and deletes

These are rules for writers. A reader handles any links at all.

- **A parent change** is one op on the moved task holding
  `[Parent(Some(p)), SortKey(k)]` and nothing else. Its own sub-tasks are
  not written; they follow it.
- **Making it a task again:** `[Parent(None), SortKey(k)]`, alone.
- **Before either,** the writer MUST write `Parent(None)`, one op each,
  on every task of that list whose link rule 2 ignores. Otherwise the
  ignored link comes back when the loop is opened elsewhere.
- **Reordering a sub-task shown through another task** writes
  `[Parent(Some(T)), SortKey(k)]`, so it is linked to T where its key now
  places it.
- **Deleting** is two ops on the deleted task: first `DeletedWith`
  naming every task the reader shows under it (for a top-level task, all
  its sub-tasks; for a sub-task, those shown through it), even when there
  are none; then `Deleted(true)`. Cut off between the two, nothing has
  happened.
- A writer MUST NOT link a task to itself, to a sub-task, to a closed
  task or to a task of another list.

Older apps drop an op that holds a parent field ([3. Ops](3-ops.md)),
which is why these ops hold nothing else.

## 2.6 The order of tasks

### 2.6.1 Fractional indexes

A position is a **sort key** (`FractionalIndex`): a string of base-62
digits read as a fraction between 0 and 1. The digits, in order, are:

```
0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz
```

These are in ASCII order, so comparing keys as bytes compares the
fractions. A valid key is 1 to 512 digits long, uses only these digits
and does not end in `0`, so each fraction has one spelling. An op that
holds a key that isn't valid can't be decoded ([3. Ops](3-ops.md)).

**Siblings** (the top-level tasks of a list, the sub-tasks under one
parent before rule 5 above, lists in the sidebar) are ordered by sort key,
then id. Two devices can pick the same key at the same time; the id
settles it, so the order is always total. A reorder is one `SortKey`
write.

**Making a key.** Any valid key strictly between the neighbours is
correct. The reference makes keys as below, and writers SHOULD do the
same. A digit's value is its place in the list above, `0` to `61`; a
digit past the end of a key counts as `0`.

`between(lower, upper)`, where either neighbour may be missing:

- If both are given and `lower` isn't below `upper`, it is an error
  (`BoundsNotOrdered`): there is no room.
- No neighbours: `V`.
- Only a lower one (append): keep its leading run of `z` digits, then
  write the next digit plus one (`1` if there is no next digit), and
  drop the rest. `V` gives `W`, `zz` gives `zz1`, `zzk` gives `zzl`.
- Only an upper one: find its first digit that isn't `0`. If that digit
  is above `1`, keep the digits before it, write it minus one, and drop
  the rest (`V` gives `U`, `0V` gives `0U`). Otherwise the result is
  `midpoint(empty, upper)` (`1` gives `0V`).
- Both: `midpoint(lower, upper)`.
- A result longer than 512 digits is an error (`TooLong`).

`midpoint(a, b)`, for `a` below `b`, where `a` may be empty (zero) and
`b` may be missing (one). It writes the result digit by digit:

1. If `b` is given: count the positions *i*, from the first and within
   `b`'s length, at which `a`'s digit equals `b`'s, up to the first that
   differs. Write `b`'s digits at those positions, and drop them from the
   front of both `a` and `b`.
2. Let `da` be `a`'s first digit (`0` if `a` is empty), and `db` be
   `b`'s first digit, or `62` if `b` is missing.
3. If `db − da` is 2 or more: write the digit `da + ceil((db − da) / 2)`.
   Done.
4. Otherwise, if `b` is given and has more than one digit: write `b`'s
   first digit. Done.
5. Otherwise: write the digit `da`, drop `a`'s first digit, treat `b` as
   missing from now on, and go back to step 2.

`between_jittered(lower, upper, entropy)`, with `entropy` a random `u16`,
spreads keys out so that two devices inserting at one spot pick the same
key once in 65 536 times:

1. Pick the starting interval `(lo, hi)`:
   - both neighbours: `lo = lower`, `hi = upper`;
   - only a lower one: `lo = between(lower, none)`, then
     `hi = between(lo, none)` (after `V`: `W` to `X`);
   - only an upper one: `hi = between(none, upper)`, then
     `lo = between(none, hi)` (before `V`: `T` to `U`);
   - no neighbours: `hi = V`, `lo = between(none, V)`, which is `U`.
2. `mid = between(lo, hi)`.
3. For *i* from 0 to 15, bit 0 being the lowest bit of `entropy`: if bit
   *i* is set, `lo = mid`, else `hi = mid`; then `mid = between(lo, hi)`.
4. The key is `mid`. An error from any `between` above is the result.

So the key comes from 17 calls of `between` in a row, not from
splitting the interval in exact halves.

New tasks go last among their siblings. If two neighbours have the same
key there is no room between them; the reference then places the task
just after the lower one.

| lower | upper | `between` |
|---|---|---|
| none | none | `V` |
| `V` | none | `W` |
| `zz` | none | `zz1` |
| none | `V` | `U` |
| none | `1` | `0V` |
| `V` | `z` | `k` |
| `1` | `2` | `1V` |
| `1` | `2V` | `2` |
| `Vz` | `W` | `VzV` |

| lower | upper | `entropy` | `between_jittered` |
|---|---|---|---|
| `V` | `W` | `0xa5c3` | `VlvM` |
| `V` | none | `0x0001` | `WV02` |
| `zz` | none | `0x1234` | `zz1B4X` |
| none | `V` | `0x8001` | `TV06` |
| none | none | `0xffff` | `Uzzzl` |

### 2.6.2 Today order

The order of Today is personal. It lives in my personal list
([1. The data model](1-model.md)) as **places**: `TodayPlace { task,
place }`, one register per task id, a sort key or `None`. Only my
personal lists are read for places, so what I write is never in a shared
list's log. A place of a task not in Today does nothing, and stays.

Today has two sections ([ADR 0044](../adr/README.md)). A
reader MUST order the tasks in Today in four bands:

| Band | Section | Tasks | Order |
|---|---|---|---|
| 1 | Priority | flagged, no place | the automatic order |
| 2 | Priority | flagged, with a place | place, then task id |
| 3 | the rest | not flagged, with a place | place, then task id |
| 4 | the rest | not flagged, no place | the automatic order |

The **automatic order** is the reference's view order, which a reader
SHOULD follow: timed tasks by time, then tasks planned for today, then
tasks due today, then carried over (the most recent day first); ties by
the list's place in the sidebar, then the task's place in its list (a
sub-task after its parent). Which tasks are in Today is a view, not data
([1. The data model](1-model.md)).

**What a drag writes** (writers): one op in my personal list holding only
`TodayPlace` fields. A task stays in its own section. Afterwards every
task from the top of its section down to the moved one has a place, in
the order shown, and so has every flagged task without one in that
section. Tasks already placed keep their places where there is room; the
others get keys between them. Where there is no room, the run is placed
anew below the next placed task, or with every placed task after it.
The same op clears (`None`) the places of tasks this device knows were
deleted. Flagging a task clears its place in an op of its own, so a new
flag comes first. Unflagging changes no place.

## 2.7 Undo after a tick

An undo leaves no mark of its own. `undo_complete` writes back, with new
clocks, the fields the tick wrote, as they were just before: one
`UpdateTask` op per task, holding the same fields the tick wrote on that
task (`State`, `PlannedFor`, `Occurrence`, `Deadline`). They merge as any
edit. A newer edit made elsewhere in between loses to the undo.

## 2.8 Recurrence

A recurring task holds a rule (`Recurrence`), its current date in
`planned_for`, and its slot in the series in `occurrence`. Completing it
moves it on. The device that ticks works out the next date and writes
it; no other device works it out again. So the result has to be the same
on every implementation that ticks: it is fixed by the task's fields,
the moment of the tick and the device's time zone.

### 2.8.1 The rule

| Part | Core name | Values |
|---|---|---|
| Rule | `rule` | `Daily { interval }`, `Weekly { interval, weekdays }`, `Monthly { interval, day }`, `Yearly { interval, month, day }` |
| Start | `start` | a date; the series is every matching date on or after it |
| Anchor | `anchor` | `FromSchedule` (a fixed calendar) or `FromCompletion` (after the last tick) |
| On missed | `on_missed` | `SkipToNext` (the only value) |
| Ends | `ends` | none, `Until(date)` (inclusive) or `Count(n)` |

A day of the month (`MonthDay`) is `Day(n)` with `n` in 1 to 31, `Last`,
or `Nth { n, weekday }` with `n` in 1 to 4 or −1 (the last).

A rule is **valid** if: `interval ≥ 1`; `month` is 1 to 12; `Day(n)` has
`n` in 1 to 31; `Nth` has `n` in 1 to 4 or −1; and a `Count` end is at
least 1 and only with `FromSchedule`. An invalid rule is read as no rule
(2.4.1).

Dates are days of the proleptic Gregorian calendar. The reference's
calendar type (chrono's `NaiveDate`) runs from 1 January of the year
−262 143 to 31 December 262 142; a date outside that is never produced,
and a series that runs off the end stops there. How a date is written
is in [3. Ops](3-ops.md#dates-and-times).

### 2.8.2 The series

The series is the same for both anchors; `FromCompletion` uses it only
for `Until`. Weeks start on Monday. Periods are counted from the period
that holds `start`:

| Rule | Period *k* holds |
|---|---|
| `Daily` | `start + k × interval` days |
| `Weekly` | in the week starting `M0 + k × interval × 7` days, each of `weekdays` (or `start`'s weekday if empty); `M0` is the Monday on or before `start` |
| `Monthly` | `day` of the month `k × interval` months after `start`'s month |
| `Yearly` | `day` of `month` in the year `k × interval` years after `start`'s year |

In period 0, dates before `start` are dropped. So "every 3 weeks on
Tuesday" with a Wednesday `start` begins three weeks later, and "the
31st, monthly" with `start` on the 20th of a 30-day month begins the
next active month.

`day` in a month:

- `Day(n)`: the *n*th, or the last day if the month is shorter. The 31st
  is 30 April and 28 or 29 February; 29 February yearly is 28 February
  in common years.
- `Last`: the last day.
- `Nth { n ≥ 1 }`: the *n*th such weekday (at most the 28th).
- `Nth { -1 }`: the last such weekday.

**Ends.** `Until(d)`: no dates after `d`. `Count(n)`: no dates after the
*n*th date of the series, counted from its first date on or after
`start`. Dates that were missed or skipped count too. If the *n*th date
is past the end of the calendar, the series has no end.

### 2.8.3 Completing a recurring task

Inputs: the task, the moment of the tick and `tz`, the device's zone.
`today` is the date at that moment in the task's own calendar, as in
2.8.4: in the zone of `planned_for` if its time is zoned, in `tz`
otherwise. A zoned time is a time in that place: someone who travels
still ticks the occurrence the task shows, and the next one follows in
the task's zone.

1. If the task has no valid rule or no `planned_for`, it is **finished**:
   one op `[State(Done { at })]`, `at` being that op's own clock.
2. `slot = occurrence`, or `planned_for`'s date if there is none.
3. If `planned_for`'s date is before `today`, the task was missed, and `current` is the occurrence
   it has skipped to: `slot` if `slot ≥ today`; for `FromSchedule` the
   first series date on or after `today` within `ends`, or `slot` if the
   series has ended; for `FromCompletion` `slot`. Otherwise
   `current = slot`.
4. The next date:
   - `FromSchedule`: the first series date on or after
     `max(current, today) + 1 day`, within `ends`.
   - `FromCompletion`: `today` plus `interval` days, weeks (× 7 days),
     months or years (× 12 months). Adding months keeps the day, or the
     month's last day if it is shorter (31 Jan + 1 month = 28 Feb).
     `start`, `weekdays` and `day` are not used. If it is after an
     `Until` date, there is none.
5. If there is no next date, the task is finished as in step 1.
6. Otherwise one op on the task:
   `[State(Open), PlannedFor(planned_for with the next date),
   Occurrence(next)]`. "With the next date" keeps the time of day and
   the zone (`When::with_date`).
7. Then its sub-tasks, as shown under it (2.5.2), one op per sub-task
   that changes, in display order:
   - each sub-task that is done or let go gets `State(Open)`;
   - each sub-task without a rule of its own has its `planned_for` and
     `deadline` (where set) moved by the **jump**, the days from the
     parent's old `planned_for` date to the next date, keeping time and
     zone. A date that would leave the calendar stays. No move when the
     jump is 0.

   The ops for reset sub-tasks come first, each with its moved dates if
   it has some, then the ops for open sub-tasks that only move.

Worked example. A weekly task on Mondays from Mon 2 Nov 2026, planned
for 2 Nov, has a sub-task planned for Tue 3 Nov.

| Ticked on | `current` | Next | Jump | Sub-task |
|---|---|---|---|---|
| Sun 1 Nov (early) | 2 Nov | Mon 9 Nov | 7 | Tue 10 Nov |
| Mon 2 Nov | 2 Nov | Mon 9 Nov | 7 | Tue 10 Nov |
| Wed 18 Nov (late) | Mon 23 Nov | Mon 30 Nov | 28 | Tue 1 Dec |

The late tick counts as the occurrence the view shows, 23 Nov (a
missed occurrence is shown on the next series date, 2.8.4), so the task
moves on to the 30th and leaves the date it was ticked on. A daily task
ticked late moves to tomorrow. Counting from the missed slot instead
would give the 23rd, the date the task is already shown on, and the
tick would seem to do nothing. The sub-tasks move by the whole jump,
four weeks here, so they keep their distance to the parent.

Moving one occurrence (`set_planned_for`) changes only `planned_for`;
the slot stays in `occurrence`, so the next tick continues from the
slot. Editing the series (`set_recurrence`) writes, in one op,
`Recurrence`, and if the new series has a date on or after
`max(start, today)`, `PlannedFor` (old time and zone, or all-day) and
`Occurrence` on that date. Stopping it writes `[Recurrence(None),
Occurrence(None)]` and keeps the date.

### 2.8.4 Missed occurrences

A missed occurrence is never written. Readers work it out:

- `FromSchedule`: an open task whose slot is before today shows on the
  first series date on or after today. If the series has ended, the last
  missed one stays (carried over).
- `FromCompletion`: it stays on its date (carried over).

"Today" here is the date in the task's own zone for a zoned time, the
device's otherwise. Fading into Someday is worked out the same way and
never written. A reader MUST NOT write ops to make either happen.

### 2.8.5 Times, zones and daylight saving

The engine works on dates only. Every occurrence keeps the time of day
and zone of `planned_for` ([1. The data model](1-model.md)):

- an all-day date;
- a floating time, which follows the device's zone;
- a zoned time (an IANA zone), the same instant from every device.

Its "date" is the date as written, in its own zone. Seen from a device
(`local_date`), a zoned time falls on the date the device's zone gives
that instant.

To turn a time into an instant in a zone:

- a time that happens twice (clocks go back) is the **earlier** one;
- a time that doesn't exist (clocks go forward) moves **forward by the
  gap**: 02:30 on a spring-forward night is 03:30.

So a daily 02:30 task in Berlin fires at 03:30 on 29 March 2026 and at
the first 02:30 on 25 October 2026, and its dates never change.

**Zone names.** A zone is written as its IANA name, spelled exactly as
the tz database spells it. The names a reader knows, and the rules each
follows, are those of the tz database release it carries. A name is
known only if it is, byte for byte, one of that release's names: case
counts, nothing is trimmed, and an offset such as `+05:00` is not a
name. A link is a name of its own: it follows its target's rules, and a
reader writes it back as it came, never as the target's name.

The reference uses `chrono-tz` 0.10.4, which carries release 2025b. It
knows exactly the 597 names on the `Zone` and `Link` lines of that
release's files `africa`, `antarctica`, `asia`, `australasia`,
`europe`, `northamerica`, `southamerica`, `etcetera` (`UTC`,
`Etc/GMT+5` and the like) and `backward` (`Asia/Calcutta`,
`US/Eastern` and the like); not those of `backzone` or `factory`. A
writer SHOULD carry a recent release.

A reader that doesn't carry a tz database of its own, such as one in a
browser that asks its host (`Intl`), MUST still match names exactly. A
name the host accepts only when case is ignored, or as an offset, is
unknown to the reader, and a link the host resolves to its target is
still written back as it came. A host that can't list its names exactly
doesn't say which names are known: `Intl.supportedValuesOf('timeZone')`
lists only canonical names (in Node 26 CLDR's, not the tz database's:
`Asia/Calcutta`, not `Asia/Kolkata`), and `Intl.DateTimeFormat` takes
any name in any case (`US/EASTERN`) and answers with its target. Such a
reader MUST carry its own list of names, and a name is known only if it
is, byte for byte, on that list; it asks the host only for the rules. To
agree with the reference it SHOULD carry the reference's list,
[`vectors/tz-names.json`](vectors/tz-names.json): its `release`
(`"2025b"`) and its 597 `names`, in the order of their bytes, generated
from `chrono-tz` and checked against it with the vectors. Every name on
the list MUST be one the host takes (Node 26's `Intl` takes all 597); a
reader checks that, since a name it knows but can't follow has no rules.
Readers with different releases know different names. In `0x02` that
changes only how a value is shown (below), not which ops count.

New zones appear a few times a year, so a reader will meet names its
release doesn't have. A `PlannedFor` or `Deadline` in `0x02` that is a
well-formed zoned time (`[2, datetime, text]`, whatever the text) in
such a zone is kept as an unknown field
([3. Ops](3-ops.md)): the op counts, and the value goes back out
unchanged in snapshots and checkpoints. While it is the newest write of
its field, the reader shows it as a floating time, the same wall-clock
time in the device's zone. A reader that later learns the zone reads it
as written from the kept bytes. In `0x01` the op is refused (`Decode`),
and the reader is incomplete ([4.6.10](4-log.md)); so were all ops with
an unknown zone at readers before December 2026. A reader that edits
such a field writes what it shows, a floating time.

## Reasons

- [ADR 0001](../adr/README.md): per-field last-writer-wins
  on HLC, fractional indexes, tombstones, the drift guard.
- [ADR 0003](../adr/README.md): random UUIDv4 ids, never v7.
- [ADR 0005](../adr/README.md): the recurrence rules
  and their edge cases.
- [ADR 0012](../adr/README.md): the receive
  cap against field pinning; ties after a cap go by log order.
- [ADR 0023](../adr/README.md): a parent that can change, the
  reading rule, deletes that name their sub-tasks.
- [ADR 0026](../adr/README.md),
  [ADR 0038](../adr/README.md), [ADR 0039](../adr/README.md),
  [ADR 0040](../adr/README.md): attachments, tags, the flag and
  comments, each merged per id or name.
- [ADR 0033](../adr/README.md): undoing a delete writes
  `Deleted(false)`.
- [ADR 0034](../adr/README.md): undo after a tick writes
  the old values back.
- [ADR 0043](../adr/README.md),
  [ADR 0044](../adr/README.md): places in Today, its two
  sections.
- [ADR 0046](../adr/README.md),
  [ADR 0047](../adr/README.md),
  [ADR 0051](../adr/README.md): extension and unknown fields,
  documents, saved views and their limits.

## Checked against

Paths are under `core/`. `sync/tests/x.rs` means `core/crates/sync/tests/x.rs`.

| Rule | Test |
|---|---|
| 2.1 Ids are v4 from random bytes | *untested* |
| 2.1 The Inbox's id and a contact link's id are derived | `crypto/src/tests.rs` `tests::kat_inbox_derivation`, `tests::kat_contact_link_id` |
| 2.1 A reader accepts any id bytes | *untested* |
| 2.1 Text form of ids | *untested* |
| 2.2.1 Clock order: wall, counter, device | `hlc/src/lib.rs` `tests::causality_holds` |
| 2.2.2 Issuing is strictly monotonic, also when the physical clock goes back | `hlc/src/lib.rs` `tests::now_is_strictly_monotonic_even_if_physical_clock_goes_back` |
| 2.2.2 Counter overflow takes the next millisecond | `hlc/src/lib.rs` `tests::counter_overflow_borrows_next_millisecond` |
| 2.2.2 The clock survives a restart | *untested* |
| 2.2.3 Observing pulls the clock forward | `hlc/src/lib.rs` `tests::observe_pulls_clock_forward` |
| 2.2.3 A clock more than 24 h ahead is not observed | `hlc/src/lib.rs` `tests::observe_rejects_far_future` |
| 2.2.3 …and its op still applies | *untested* |
| 2.2.4 The receive cap | `sync/tests/sharing.rs` `a_far_future_clock_cant_pin_a_field` |
| 2.2.4 Clocks inside values are not capped | *untested* |
| 2.2.5 Equal clocks after a cap go by log order | *untested* |
| 2.3 Merge order doesn't matter, duplicates too | `sync/tests/replica.rs` `merge_order_does_not_matter`; `sim/tests/convergence.rs` `converges_default_config` |
| 2.3 Different fields both survive | `sync/tests/replica.rs` `concurrent_edits_to_different_fields_both_survive` |
| 2.3 One field: the later clock wins | `sync/tests/replica.rs` `concurrent_edits_to_one_field_resolve_to_the_later_hlc`; `sync/tests/flag.rs` `the_later_of_two_flags_wins_everywhere`; `sync/tests/appearance.rs` `the_same_field_changed_at_the_same_time_has_one_winner` |
| 2.3.1 Earliest create wins identity | *untested* |
| 2.3.1 Updates before the create | `sync/tests/replica.rs` `merge_order_does_not_matter` (shuffled ops) |
| 2.3.1 An op can't touch another list's task | `sync/tests/replica.rs` `an_op_in_one_list_cannot_touch_a_task_in_another` |
| 2.3.1 A deleted list hides its tasks | `sync/tests/replica.rs` `deleting_a_list_hides_its_tasks` |
| 2.4.1 Attachments per id, invalid ones ignored | `sync/tests/attachments.rs` `a_remove_and_a_re_add_of_one_attachment_resolve_by_clock_everywhere`, `invalid_attachment_writes_are_ignored`, `concurrent_attachments_on_two_devices_both_survive_in_order` |
| 2.4.1 Invalid recurrence read as none | *untested* (engine side: `recurrence/src/engine.rs` `tests::invalid_rules_never_panic`) |
| 2.4.1 `last_touched` | `sync/tests/replica_tree.rs` `a_parent_change_counts_as_a_touch`; `sync/tests/tags.rs` `per_tag_the_newest_write_wins_ignoring_case_in_any_order` |
| 2.4.2 Tags per key, any case, any order | `sync/tests/tags.rs` `per_tag_the_newest_write_wins_ignoring_case_in_any_order`, `two_people_tagging_one_task_at_once_keep_both_tags` |
| 2.4.2 Tag names not as written are ignored | `sync/tests/tags.rs` `tag_writes_with_names_not_as_written_are_ignored` |
| 2.4.2 Spelled as the oldest standing write | `sync/tests/tags.rs` `a_tag_is_spelled_as_first_written_across_lists`, `a_tag_other_people_spelled_otherwise_shows_one_way` |
| 2.4.3 Undo of a delete | `client/tests/done_tasks.rs` `deleting_done_tasks_takes_their_subtasks_and_undo_brings_all_back`, `a_task_reopened_elsewhere_while_deleted_comes_back_open_on_undo` |
| 2.4.4 First write is the time; only the author edits | `sync/tests/comments.rs` `only_the_author_edits_and_the_first_write_stays_the_time` |
| 2.4.4 A delete is final | `sync/tests/comments.rs` `a_delete_wins_over_an_edit_made_at_the_same_time` |
| 2.4.5 Icon and colour merge apart; unknown ids | `sync/tests/appearance.rs` `an_icon_and_a_color_changed_at_the_same_time_both_stay`, `malformed_ids_are_refused` |
| 2.4.5 Saved views per id | `sync/src/views.rs` `tests::the_newest_write_per_view_wins_in_any_order`, `tests::a_view_out_of_bounds_is_ignored_on_arrival` |
| 2.4.5 A stopped contact link reaches my other devices | `sync/tests/invitations.rs` `a_stopped_link_never_matches` |
| 2.4.5 Contact links: `stopped` is the OR of all writes | *untested* |
| 2.4.5 Kind only from create (refused in an update op); max-registers; declined ties | *untested* |
| 2.4.5 Personal is a register an owner may write in any op | *untested* |
| 2.4.5 Several personal lists merge per key | *untested* |
| 2.4.6 Document fields; read text limit; 20 files | `sync/tests/vault.rs` `a_files_text_syncs_is_cut_at_the_limit_and_goes_with_the_file`, `a_document_holds_up_to_20_files_and_every_device_keeps_them` |
| 2.4.7 Comment judgements in log order | `sync/tests/comments.rs` `the_log_refuses_an_edit_by_anyone_but_the_author`, `a_new_comment_names_its_signer_and_goes_on_a_task_that_exists`, `authors_delete_their_own_and_owners_anyones` |
| 2.4.7 A comment with invalid text refuses the whole op | *untested* |
| 2.4.7 Extension field limits | `sync/tests/extension_fields.rs` `extension_fields_keep_within_the_limits` |
| 2.4.7 Saved view limits | `sync/tests/views.rs` `views_past_the_limits_are_ignored_when_they_arrive` |
| 2.5.2 Rule 1, self-links | `sync/tests/replica_tree.rs` `a_self_link_is_no_link` |
| 2.5.2 Rule 2, loops and equal clocks | `sync/tests/replica_tree.rs` `the_oldest_link_of_a_loop_is_ignored`, `equal_clocks_ignore_the_smaller_id` |
| 2.5.2 Rule 3, gone tasks | `sync/tests/replica_tree.rs` `born_under_a_gone_parent_goes_with_it`, `moved_under_a_deleted_parent_is_top_level_unless_named`, `the_deleted_task_it_hangs_on_decides`, `a_task_pulled_out_survives_its_old_parents_delete`, `of_two_deletes_one_list_wins`, `a_link_into_another_list_reads_as_unknown`; `sync/tests/replica.rs` `a_subtask_added_to_a_concurrently_deleted_task_is_hidden` |
| 2.5.2 Rule 4, one shown level | `sync/tests/replica_tree.rs` `a_chain_shows_under_the_top_task_with_its_via` |
| 2.5.2 Rule 5, order under a parent | `model/tests/views.rs` `subtasks_come_in_rule_5_order` |
| 2.5.2 The tree doesn't depend on apply order | `sync/tests/replica_tree.rs` `apply_order_does_not_change_the_tree`; `sim/tests/tree.rs` `reading_rule_matches_the_reference` |
| 2.5.2 The newest parent write wins with its position | `sync/tests/replica_tree.rs` `the_newest_parent_write_wins_with_its_position` |
| 2.5.3 Parent change: one op, goes last; its own sub-tasks follow | `sync/tests/subtasks.rs` `make_subtask_of_writes_one_op_and_goes_last`, `a_demoted_task_keeps_its_subtasks_its_own` |
| 2.5.3 Ignored links cleared first | `sync/tests/subtasks.rs` `ignored_links_are_cleared_before_a_parent_change`, `making_a_task_again_clears_ignored_links_first` |
| 2.5.3 Reordering a sub-task shown through another links it | `sync/tests/subtasks.rs` `reordering_a_shown_through_subtask_links_it_to_the_parent` |
| 2.5.3 Delete: names, then deletes | `sync/tests/subtasks.rs` `delete_names_its_subtasks_then_deletes`, `delete_without_subtasks_names_none_then_deletes` |
| 2.5.3 Writer refusals | `sync/tests/subtasks.rs` `make_subtask_of_refuses_itself_other_list_subtask_and_closed_parent` |
| 2.6.1 Valid keys | `ordering/src/lib.rs` `tests::rejects_bad_keys_and_bounds`, `tests::hostile_keys_are_capped_and_never_recurse` |
| 2.6.1 `between` values | `ordering/src/lib.rs` `tests::known_values`; vectors `sort-key-first`, `sort-key-append`, `sort-key-prepend`, `sort-key-prepend-midpoint`, `sort-key-midpoint`, `sort-key-midpoint-shortest`, `sort-key-midpoint-deeper`, `sort-key-equal-bounds` |
| 2.6.1 The jittered key: each starting interval, bit 0 first, 17 calls of `between` | vectors `sort-key-jittered-between`, `sort-key-jittered-append`, `sort-key-jittered-append-after-z`, `sort-key-jittered-prepend`, `sort-key-jittered-first` |
| 2.6.1 Keys stay strictly ordered, jittered too | `ordering/src/lib.rs` `tests::inserts_keep_strict_order`, `tests::jittered_inserts_keep_strict_order` |
| 2.6.1 Siblings by key, then id | `model/tests/views.rs` `list_view_orders_siblings_and_breaks_sort_key_ties_by_id`; `sync/tests/replica.rs` `reordering_never_conflicts` |
| 2.6.2 The four bands; equal places by id | `model/tests/today_order.rs` `priority_holds_the_flagged_tasks_placed_or_not`, `equal_places_go_by_task_id`, `a_place_of_a_task_not_in_today_does_nothing` |
| 2.6.2 Places merge per task | `sync/tests/today_order.rs` `places_merge_per_task_in_any_order`, `places_follow_me_to_my_other_device_and_the_later_one_wins` |
| 2.6.2 Places only in my personal list | `sync/tests/today_order.rs` `a_drag_is_one_op_of_places_in_my_personal_list`, `people_i_share_a_list_with_keep_their_own_order` |
| 2.6.2 What a drag writes | `sync/tests/today_order.rs` `a_drag_stays_in_its_section`, `dragging_above_an_unplaced_flagged_task_places_it_too`, `places_of_tasks_that_are_gone_are_cleared_with_the_next_drag`, `a_drag_keeps_the_places_of_tasks_in_lists_this_device_hasnt_read` |
| 2.6.2 Flagging clears the place | `sync/tests/today_order.rs` `flagging_clears_the_place_and_unflagging_keeps_it` |
| 2.6.2 The automatic order | `model/tests/views.rs` `timed_first_by_time_then_planned_then_due_then_carried_over` |
| 2.7 Undo writes the old values back | `client/tests/tick_undo.rs` `undo_puts_a_ticked_task_back_in_its_old_place`, `undo_puts_a_repeating_task_back_on_its_old_date_with_its_subtasks`, `a_tick_and_its_undo_reach_my_other_devices` |
| 2.8.1 Validity | `recurrence/tests/golden.rs` `count_is_only_valid_from_schedule_and_at_least_one`; `recurrence/src/engine.rs` `tests::validate_errors` |
| 2.8.1 The end of the calendar | `recurrence/src/engine.rs` `tests::edges_of_the_calendar_do_not_panic` |
| 2.8.2 The series matches a brute-force walk | `recurrence/tests/properties.rs` `dates_after_equals_brute_force`, `first_on_or_after_agrees_with_dates_after_and_brute_force` |
| 2.8.2 Weeks from `start`'s week | `recurrence/tests/golden.rs` `every_3_weeks_on_tuesday_created_on_a_wednesday_skips_week_0`, `every_2_weeks_on_monday_and_thursday_starting_midweek`, `weekly_without_weekdays_uses_the_start_weekday` |
| 2.8.2 Month ends clamp | `recurrence/tests/golden.rs` `month_end_31st_monthly_clamps_through_leap_year_2028_and_never_drifts`, `february_29_yearly_from_2028_falls_on_28th_in_common_years`, `month_end_start_after_the_day_in_its_own_month_begins_next_month` |
| 2.8.2 Nth and last weekday | `recurrence/tests/golden.rs` `nth_weekday_last_friday_through_2026_in_4_and_5_friday_months`, `nth_weekday_first_monday_when_the_month_starts_on_monday` |
| 2.8.2 Until and Count | `recurrence/tests/golden.rs` `until_is_inclusive`, `count_starts_at_the_first_matching_date_not_at_start`, `count_with_clamped_month_end_dates` |
| 2.8.3 Next date, `FromSchedule` | `recurrence/tests/golden.rs` `complete_weekly_tuesday_early_on_time_late_and_very_late`, `complete_daily_early_does_not_bring_the_next_one_forward`; `recurrence/tests/properties.rs` `next_after_completion_from_schedule_is_after_both_and_in_series` |
| 2.8.3 Next date, `FromCompletion` | `recurrence/tests/golden.rs` `from_completion_monthly_and_yearly_clamp_to_month_end`, `until_with_from_completion`; `recurrence/tests/properties.rs` `next_after_completion_from_completion_is_one_interval_after_completion` |
| 2.8.3 A late tick counts as the skipped-to occurrence | `recurrence/tests/golden.rs` `skip_to_next_then_complete_uses_the_effective_occurrence`; `model/tests/recurring.rs` `a_late_tick_shifts_by_the_whole_jump` |
| 2.8.3 Finished: no rule, no date or ended | `sync/tests/recurring_tasks.rs` `completing_a_one_off_task_marks_it_done`; no date: *untested* |
| 2.8.3 Sub-tasks reset and shift; own repeat left alone | `model/tests/recurring.rs` `advance_shifts_dates_by_the_jump`, `the_time_of_day_stays`, `a_subtask_with_its_own_repeat_is_left_alone`, `let_go_subtasks_reset_as_today`; `sync/tests/recurring_tasks.rs` `completing_a_repeating_parent_writes_one_op_per_subtask`, `checklist_resets_in_the_same_order_when_a_recurring_task_comes_back` |
| 2.8.3 A moved occurrence | `model/tests/recurring.rs` `a_moved_occurrence_shifts_from_where_it_was_moved_to`; `sync/tests/recurring_tasks.rs` `moving_one_instance_does_not_move_the_series` |
| 2.8.3 Editing the series | `sync/tests/recurring_tasks.rs` `editing_the_series_moves_to_the_new_schedule` |
| 2.8.3 A zoned task ticked far from its zone counts in its own zone | `model/tests/recurring.rs` `a_zoned_task_ticked_while_travelling_keeps_to_its_own_zone`; vectors `complete-zoned-far-from-its-zone`, `complete-zoned-west-of-its-zone` |
| 2.8.4 Missed occurrences | `recurrence/tests/golden.rs` `skip_to_next_weekly_monday_missed_moves_to_next_monday`, `skip_to_next_ended_series_carries_the_last_missed_instance_over`, `skip_to_next_from_completion_carries_over_unchanged`; `recurrence/tests/properties.rs` `effective_occurrence_never_shows_a_backlog` |
| 2.8.4 Never written | `model/tests/views.rs` `fading_is_derived_and_never_mutates_the_task` |
| 2.8.5 Daylight saving | `recurrence/src/when.rs` `tests::spring_forward_gap_shifts_forward`, `tests::fall_back_overlap_takes_earlier`; `recurrence/tests/golden.rs` `dst_berlin_spring_forward_daily_0230_nonexistent_time_moves_to_0330`, `dst_berlin_fall_back_daily_0230_ambiguous_time_fires_at_the_first_one`, `dst_new_york_spring_forward_daily_0230_nonexistent_time_moves_to_0330` |
| 2.8.5 Zoned dates are in the task's zone | `recurrence/tests/golden.rs` `travel_zoned_series_dates_are_in_the_task_zone_not_the_device_zone`, `travel_zoned_0800_berlin_is_the_same_instant_from_every_device_zone` |
| 2.8.5 Zone names are those of tzdata 2025b, links included | `core/vectors/tests/vectors.rs` `the_zone_names_are_those_the_core_knows`, which checks [`tz-names.json`](vectors/tz-names.json) against `chrono-tz`; vector `time-zone-backzone-kept` (3-ops.json) |
| 2.8.5 Names match exactly; a link is written back as it came | vectors `time-zone-wrong-case-kept`, `time-zone-link-wrong-case-kept`, `time-zone-offset-kept`, `time-zone-link-as-written` (3-ops.json) |
| 2.8.5 A zoned time in a zone the reader doesn't know: kept in `0x02` | vector `unknown-time-zone-kept` (3-ops.json) |

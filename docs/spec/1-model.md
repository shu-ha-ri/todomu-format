# 1. The data model

This section says what a reader finds in a list once its ops are applied:
the lists, the tasks and every field they have, the documents in a vault,
and what my personal list holds. It also says what is *not* in the data,
so a reader doesn't look for it, and what Todomu's export file holds.

How the ops are written is in [3. Ops](3-ops.md). How they are applied,
and which write wins, is in [2. IDs, clocks and merging](2-merge.md).
Each piece of data below names the op field it comes from (`ListField`,
`TaskField`, `DocumentField` in `core/crates/sync/src/op.rs`); look the
field up there for its encoding and its merge rule.

## 1.1 Terms and value types

- **Text** is UTF-8. A limit in **characters** counts Unicode scalar
  values (what Rust's `chars().count()` counts), not bytes and not
  grapheme clusters. A limit in **bytes** counts UTF-8 bytes.
- **Trimmed** means without white space (Unicode `White_Space`) at
  either end.
- **Ids** (`ListId`, `TaskId`, `DocumentId`, `AttachmentId`,
  `CommentId`, `ViewId`, `ShareLinkId`) are random 16-byte UUIDv4s. A
  `UserId` is 32 bytes, derived from a person's public keys
  ([5-keys.md](5-keys.md)). A `DeviceId` names one device. See
  [2-merge.md](2-merge.md) for ids, the hybrid logical clock (**HLC**)
  and the fractional index used as a **sort key**.
- **A date** is a calendar date (`NaiveDate`), with no zone.
- **A `When`** says when something is planned or due. It is one of:

  | Variant | Holds | Means | Text form (export) |
  |---|---|---|---|
  | `Date` | a date | all day | `2026-12-05` |
  | `Floating` | a date and a time of day | that wall-clock time wherever the device is | `2026-12-05T09:00` (`:SS` only if not 0) |
  | `Zoned` | a date, a time of day and an IANA zone | that wall-clock time in that zone | `2026-12-05T09:00[Europe/Berlin]` |

  A `Zoned` time that doesn't exist (a daylight-saving gap) is moved
  forward by the length of the gap; one that occurs twice is the
  earlier. A `Date` starts at midnight on the device. Which zone names
  a reader knows, and what an unknown one does, is in
  [2.8.5](2-merge.md#285-times-zones-and-daylight-saving).
- **Never written** means no op has set the field. Each field below has
  a default for that case.

## 1.2 What a list is

Every list has one log, one key and one set of members
([4-log.md](4-log.md), [5-keys.md](5-keys.md)). What a list holds is its
**kind**, said once, in the op that creates it (`ListField::Kind`):

| Kind | Number | Holds | Shown |
|---|---|---|---|
| tasks (`ListKind::Tasks`) | 0, or no `Kind` field | tasks | as a list |
| vault (`ListKind::Vault`) | 1 | documents | in the Vault, nowhere else |
| helper (`ListKind::Helper`) | 2 | one recovery helper's part ([5-keys.md](5-keys.md)) | nowhere |

- `Kind` counts only in the create op. The log refuses a later op that
  writes `Kind`, the whole op ([4-log.md](4-log.md)). The replica doesn't
  check this itself: it would merge a `Kind` from any op as a register,
  by clock. So a reader MUST judge the op before it merges it
  ([2.4.5](2-merge.md)).
- A reader MUST hide a list of a kind it doesn't know, and MUST keep its
  ops as it keeps unknown fields ([3-ops.md](3-ops.md)).
- Ops that create or change tasks are refused in a vault and in a
  helper's list. Ops for documents are refused outside a vault. Share
  links are refused in a vault and in a helper's list.

Separately, a list is my **personal list** when its `Personal` field is
true (§1.12). A personal list is never shown as a list.

## 1.3 List fields

| Field | From | Type and values | Never written |
|---|---|---|---|
| name | `ListField::Name` | text, no limit of its own | `""` |
| sort key | `ListField::SortKey` | fractional index: the list's place among my lists | the first index |
| archived | `ListField::Archived` | bool | `false` |
| deleted | `ListField::Deleted` | bool, a tombstone; only owners write it | `false` |
| kind | `ListField::Kind` | see §1.2 | `0` |
| icon | `ListField::Icon` | an icon id | `list-task` |
| color | `ListField::Color` | a color id, or none: each viewer's own theme color | none |
| members | `ListField::Member` | per user, a member or none ([5-keys.md](5-keys.md)); the create op MUST name its creator as owner | none |
| share links | `ListField::ShareLink` | per link id, a link or none; revoked ones kept ([5-keys.md](5-keys.md)) | none |
| profiles | `ListField::Profile` | per user, a profile or none (§1.12.1) | none |
| extension fields | `ListField::Extension` | [3-ops.md](3-ops.md) | none |
| created at | the create op | the HLC of the earliest create op | — |
| key epoch | the key log | [5-keys.md](5-keys.md) | — |

- **Icon and color ids** are 1 to 24 bytes of `a`–`z`, `0`–`9` and `-`.
  An op that writes a malformed one is refused; a replica that gets one
  anyway ignores that field. A well-formed id the reader doesn't know is
  kept and written back unchanged, but shown as the default: the icon as
  `list-task`, the color as none.
- **Known icons**, in the order the pickers show them: `list-task`,
  `bag-dash`, `house-door`, `cart`, `fork-knife`, `airplane`, `balloon`,
  `briefcase`, `book`, `pencil`, `wrench`, `cake`, `gift`,
  `mortarboard`, `heart-pulse`, `heart`, `triangle`, `bar-chart`,
  `cash-stack`, `calendar-event`, `pin-angle`, `lightning`, `sun`,
  `moon-stars` (Bootstrap Icons names).
- **Known colors:** `green`, `blue`, `purple`, `mono`.
- Icon and color are separate fields, so changing one never writes the
  other.
- **A deleted list** is gone with everything in it. **An archived list**
  keeps its tasks, but they leave Today, tags, saved views and the other
  views built across lists (§1.14).
- **Lists are ordered** by sort key, then by id. This is the "list
  order" used below.
- Each `Member` also has a `display_name`. Todomu always writes none
  and shows the member's profile instead.
- **A share link written as none** removes that link's record. A writer
  SHOULD NOT write one: to end a link it revokes it, and the record
  stays. The reference never writes none, but reads it: from an owner, in
  a list that may have share links, the op is allowed whether the link
  exists or not. In log order the link is then gone: it isn't live, its
  guests' ops are refused, and owner devices rotate the key as for a
  revoked link ([5.6](5-keys.md#56-share-links)).
  A later write of the same id counts as a new link
  ([Known issues](README.md#known-issues)).

## 1.4 Tasks

A task belongs to one list for its whole life: moving a task to another
list is a copy there and a delete here, with a new id
([ADR 0027](../adr/README.md)). A task is shown once its create op
(`OpKind::CreateTask`) is applied and it isn't deleted.

| Field | From | Type and values | Never written |
|---|---|---|---|
| id | the create op | `TaskId` | — |
| list | the log it is in | `ListId` | — |
| parent, via | the create op's `parent`, `TaskField::Parent` | §1.5 | top level |
| title | `TaskField::Title` | text, no limit of its own; may be empty | `""` |
| notes | `TaskField::Notes` | text or none | none |
| sort key | `TaskField::SortKey` | fractional index: its place among its siblings | the first index |
| state | `TaskField::State` | `Open`, `Done { at }`, `LetGo { at }` | `Open` |
| planned for | `TaskField::PlannedFor` | a `When` or none: when I mean to do it | none |
| deadline | `TaskField::Deadline` | a `When` or none: a real hard deadline | none |
| recurrence | `TaskField::Recurrence` | a `Recurrence` or none (§1.4.2) | none |
| occurrence | `TaskField::Occurrence` | a date or none (§1.4.2) | none |
| reminders | `TaskField::Reminders` | a list of reminder rules (§1.4.3) | empty |
| assignee | `TaskField::Assignee` | a member or a share link's guests, or none | none |
| flagged | `TaskField::Flagged` | bool (§1.8) | `false` |
| tags | `TaskField::Tag`, one write per tag | §1.7 | none |
| attachments | `TaskField::Attachment`, per id | §1.10 | none |
| comments | `TaskField::Comment`, per id | §1.9 | none |
| deleted | `TaskField::Deleted` | bool, a tombstone | `false` |
| deleted with | `TaskField::DeletedWith` | task ids: the sub-tasks a delete took along (§1.5) | none |
| extension fields | `TaskField::Extension` | [3-ops.md](3-ops.md) | none |
| created at | the create op | the HLC of the earliest create op | — |
| last touched | derived | the newest HLC of any write to the task | created at |

- **Last touched** is the newest HLC among the create op and every
  write of the fields above, comments and attachments included;
  extension fields and fields the reader doesn't know don't count. It is
  never written on its own. Fading (§1.14) reads it.
- **An op in one list's log touches only tasks of that list.** A write
  naming a task id that was created in another list lands nowhere.
- **Assignee** is `Member(UserId)` or `Guest(ShareLinkId)`: all guests
  on one link are one assignee. A writer MUST NOT assign someone who
  isn't a member or a live link of the list. Readers don't check it.

### 1.4.1 State

`Open` is open. `Done { at }` is ticked and `LetGo { at }` is "not doing
this"; both are **closed**. `at` is the HLC of the op that closed the
task: its wall-clock time is when it was closed. Reopening writes
`Open`. Completing a repeating task usually doesn't close it: it moves
to its next occurrence instead ([2-merge.md](2-merge.md)).

### 1.4.2 Recurrence

A `Recurrence` holds the series. The task's `planned for` holds the
current occurrence, with its time of day and zone.

| Part | Values |
|---|---|
| `rule` | `Daily { interval }`; `Weekly { interval, weekdays }` (empty: the weekday of `start`); `Monthly { interval, day }`; `Yearly { interval, month, day }` |
| `day` (a `MonthDay`) | `Day(1..=31)`, clamped to the month's last day; `Last`; `Nth { n, weekday }` with `n` in 1..=4 or -1 (the last) |
| `start` | a date: the series is every date on or after it that matches |
| `anchor` | `FromSchedule` (a fixed calendar) or `FromCompletion` (counted from when it was last done; only the interval and unit count) |
| `on_missed` | `SkipToNext`, the only value |
| `ends` | none, `Until(date)` (that date included), or `Count(n)` |

A recurrence is **valid** when every interval is at least 1, `month` is
1..=12, `day` is as above, and a `Count` is at least 1 and only with
`FromSchedule`. A writer MUST NOT write an invalid one. A reader MUST
read an invalid recurrence as none. **Occurrence** is the series date of
the current occurrence; it differs from `planned for`'s date only when
this one occurrence was moved. A reader MUST ignore it when the task has
no (valid) recurrence. What a tick and a missed date do is in
[2-merge.md](2-merge.md).

### 1.4.3 Reminders

A reminder rule is a **base** (`PlannedFor` or `Deadline`) and an
**offset**: `AtTime`, or `Before { minutes }`. Whole days count in
calendar days, the rest in real minutes. An all-day base fires at the
all-day reminder time (§1.12.2).

A writer MUST write a task's reminders in their canonical form
(`normalize_reminders`): at most 8 rules, each at most 44 640 minutes
(31 days) before its base, `Before { minutes: 0 }` written as `AtTime`,
no duplicates, sorted by base (`PlannedFor` first) and then by minutes,
most first. Readers don't check reminders on arrival; the reminder
planner treats more than 31 days as 31 days. Each device plans
reminders for itself (README, "What isn't in here").

## 1.5 Sub-tasks and parents

A sub-task is a task with a parent, with every field a task has
([ADR 0023](../adr/README.md)). The data holds **links**,
not a tree:

- A task's link is the `parent` in its create op ("born"), until
  `TaskField::Parent` is written, which replaces it ("moved"). `Parent`
  with none makes it top level.
- `TaskField::DeletedWith` names the sub-tasks a delete took along. A
  writer deleting a task writes `DeletedWith` (naming every sub-task
  shown under it, possibly none), then `Deleted(true)`, in two ops.
- A writer making a task a sub-task MUST pick an open, top-level task of
  the same list as the parent, and writes `[Parent, SortKey]` with
  nothing else in the op. It MUST NOT make a closed sub-task top level.

What a reader shows is worked out from the links and never stored. The
reading rule (self links, loops, deleted parents) is in
[2-merge.md](2-merge.md). Its result:

- **One shown level, same list only.** A shown task's `parent` is a
  shown top-level task of its list, or none.
- **`via`** is the sub-task this one hangs on when it is linked to a
  sub-task rather than to the top-level task. `via` is none for a task
  linked straight to its parent, and for top-level tasks.
- A sub-task whose parent is closed stays a sub-task. It leaves the
  list's view with its parent, but is in Today by its own dates (§1.14).

## 1.6 Done tasks

Closed tasks stay in the data until they are deleted
([ADR 0033](../adr/README.md)).

- A list's **done tasks** are its closed top-level tasks, done and let
  go, newest first by the HLC in their state; equal HLCs by id, larger
  first. A closed sub-task of an open task stays with its parent.
- **Delete all done tasks** deletes each as §1.5 says, sub-tasks
  included.
- **Undo** writes `Deleted(false)` on each task, one op per task. A
  deleted task's record is kept whole, so it comes back with everything
  it had. A writer MUST refuse to restore a task that was never in the
  list.
- Whether a list shows its done tasks is a device setting, not data
  (§1.15).

## 1.7 Tags

A tag is a name on tasks, not a record of its own. It is mine across all
my lists ([ADR 0038](../adr/README.md)).

- **The stored name** (`tag_name`): leading `#`s and white space
  dropped until neither leads, the ends trimmed, every run of white
  space made one space; 1 to 50 characters; no control characters.
  `@errands` keeps its `@`.
- **`TaskField::Tag { name, on }`** puts one tag on a task (`on`) or
  takes it off. A write whose `name` isn't already in the stored form is
  ignored.
- **Tags match ignoring case** (`tag_key`: the name in lower case).
  Per task and key there is one tag.
- **Spelling:** a reader SHOULD show every tag on a task as the oldest
  write of that tag (by key) still standing on any task it can see; ties
  go to the smaller spelling. A writer adding a tag I already have, in
  any case, SHOULD write my existing spelling.
- Tags go in ops that hold tags only, in `0x01`
  ([Fields written alone](3-ops.md#fields-written-alone)). A new task
  is created without tags; they follow in a second op.
- Documents carry tags the same way (`DocumentField::Tag`), under the
  same rules, but readers don't respell them.

## 1.8 Flag

`TaskField::Flagged(bool)` marks a task as more important than the
others ([ADR 0039](../adr/README.md)). Never written: not flagged.
Sub-tasks can be flagged. A flagged task comes first in Today, under
Priority (§1.14); a list keeps its own order. The flag goes alone in
its op in `0x01` ([Fields written alone](3-ops.md#fields-written-alone)).

## 1.9 Comments

A task has a thread of comments ([ADR 0040](../adr/README.md)),
one `TaskField::Comment { id, comment }` field per comment id. A comment
(`Comment`) is:

| Part | Values |
|---|---|
| author | `Member(UserId)`, or `Guest(ShareLinkId)`: all guests on one link are one author |
| text | trimmed, not empty, at most 4 000 characters; line breaks inside are kept |

A reader shows, per comment:

- the text and author of the newest write;
- **written:** the earliest HLC among its writes;
- **edited:** the newest write's HLC, if later than written;
- nothing at all once a delete (`comment: none`) was written: **a
  delete is final**, whatever the clocks of other writes.

Comments are shown oldest first, by written, then by id.

Every comment write is judged in log order ([4-log.md](4-log.md)); an
op with a write that breaks one of these is refused whole:

| Write | Allowed when |
|---|---|
| a new comment | the task exists in the list, the text is valid, and the author is the op's signer, who may edit tasks |
| an edit | the comment is live, the text is valid, and the author is the comment's author and the signer |
| a delete | the comment is live and the signer is its author or an owner |
| anything to a deleted comment | never |
| any comment in a create-task op | never |

A deleted task hides its comments; restoring it brings them back.

## 1.10 Attachments and their file records

A file on a task is `TaskField::Attachment { id, attachment }`, one per
attachment id; none removes it ([ADR 0026](../adr/README.md)).
A document's files are the same record in `DocumentField::File`. The
record (`Attachment`) holds everything needed to fetch and open the file;
the file itself is encrypted with its own key, in chunks
([The file chunk cipher](#1101-the-file-chunk-cipher)). How chunks are
stored and fetched is in [6. The relay](6-relay.md#68-files).

| Part | Type | Rule |
|---|---|---|
| name | text | not empty, trimmed, at most 255 characters |
| media type | text | 1 to 127 bytes, each `0x21` to `0x7E`: printable ASCII, no spaces (e.g. `image/jpeg`) |
| size | `u64` | the plaintext size in bytes |
| file id | 16 bytes | the encrypted file's id |
| key | 32 bytes | the file's own key; secret |
| chunks | list of 32-byte SHA-256 hashes | one per encrypted chunk of 1 MiB of plaintext, in order |
| thumbnail | bytes or none | a small preview image, at most 16 KiB |
| places | 1 to 4 `Place`s | where the bytes can be fetched |

A `Place` is one of:

- `Inline(bytes)`: the whole plaintext file, inside the op. It MUST then
  be the only place, `chunks` MUST be empty, and the bytes MUST be
  exactly `size` long and at most 32 KiB.
- `Relay`: the relay's short-stay mailbox.
- `Link { url }`: a link to the ciphertext in someone's own cloud:
  starts with `https://` (any case), more than 8 and at most 1 024
  bytes, each `0x21` to `0x7E`: printable ASCII, no spaces.

Without an inline place, `size` MUST be at most 10 MiB, or 1 GiB when
every place is a link, and there MUST be one chunk hash per started MiB:
`max(1, ceil(size / 1 MiB))`.

- A write whose attachment breaks any of these is **ignored**: it
  neither adds nor removes anything.
- A task shows its attachments in the order they were added (the HLC of
  the write that stands), then by id. Removing writes none, a tombstone.
- A deleted task hides its attachments but keeps the records, so a
  device can drop its copies.
- An attachment goes alone in its op in `0x01`
  ([Fields written alone](3-ops.md#fields-written-alone)).

### 1.10.1 The file chunk cipher

The plaintext is cut into chunks of exactly 1 MiB (1 048 576 bytes). Only
the last may be shorter, and it is empty only when the whole file is: a
file is always at least one chunk. Chunk `i` (a `u32`, counted from 0) is
sealed on its own with XChaCha20-Poly1305 ([5.1 Primitives](5-keys.md#51-primitives)):

```text
chunk_key = HKDF-SHA256(ikm = key, salt = ∅, info = "todomu/v1/file-chunk")
last      = 0x01 for the file's last chunk, else 0x00
nonce(24) = file_id(16) ‖ i(4, BE) ‖ last(1) ‖ 0x00 0x00 0x00
aad       = "todomu/v1/file-chunk" ‖ 0x00 ‖ 0x01 ‖ file_id(16) ‖ i(4, BE) ‖ last(1)
chunk     = 0x01 ‖ ciphertext ‖ tag(16)
hash      = SHA-256(chunk)
```

- `key` and `file_id` are the record's. The labels are ASCII. The `0x00`
  after the AAD's label ends it; the `0x01` after that is the chunk's
  version.
- `0x01` is the chunk's version byte. The hash covers the whole chunk,
  version byte included, and is the chunk's name in `chunks` and on the
  relay.
- Chunks are not padded. A chunk is its plaintext plus 17 bytes, so
  whoever stores it learns the file's size to the byte. This is known
  and accepted for now.
- The nonce is fixed on purpose: the same file sealed again under the
  same key and id gives the same chunks and hashes. Each file has its own
  random key, so a nonce never repeats under one key.
- A reader MUST check a chunk's hash against `chunks[i]` before it
  decrypts. It takes `last` from the chunk's place in `chunks`, not from
  the chunk, and MUST refuse a chunk whose length isn't its expected
  plaintext length plus 17 (1 MiB, or for the last chunk
  `size − (count − 1) × 1 MiB`). A chunk whose version byte isn't `0x01`
  can't be opened. So chunks can be fetched and opened in any order, and
  reordering, cutting short or adding chunks fails.

Example: `key` is `44` × 32, `file_id` is `55` × 16, and the file is the
5 bytes `hello`. It is one chunk, the last, 22 bytes:

```text
chunk = 01c1241fd6524eb025e75099f40ff896ff3c2a78aff4
hash  = afb0b3e701c5467843b9ed86de19ffa88eea67c61b4ec1c9a6ff9b984e400932
```

## 1.11 Vaults and documents

A vault is a list of kind 1. It holds documents and no tasks, and has no
share links ([ADR 0047](../adr/README.md)). The apps call vaults
"folders" and the Vault "Files"; the data says vault.

A document is created by `OpKind::CreateDocument` and changed by
`OpKind::UpdateDocument` ([3-ops.md](3-ops.md)). Its fields:

| Field | From | Type and values | Never written |
|---|---|---|---|
| title | `DocumentField::Title` | 1 to 200 characters; a write outside that is ignored | `""` |
| kind | `DocumentField::Kind` | 0 contract, 1 insurance, 2 tax, 3 ID, 4 medical, 5 warranty, 6 letter, 7 other; any other number reads as other | other |
| notes | `DocumentField::Notes` | text or none | none |
| sort key | `DocumentField::SortKey` | fractional index | the first index |
| dates | `DocumentField::Date { which, date }` | per `which`: 0 valid until, 1 renews on, 2 cancel by; a date or none | none |
| files | `DocumentField::File`, per attachment id | an attachment (§1.10), at most 20 per document | none |
| tags | `DocumentField::Tag` | as tasks' (§1.7) | none |
| links | `DocumentField::Link { task, on }` | per task id, in any list: the document is about that task | none |
| file texts | `DocumentField::FileText { id, text }` | per file: the text read from it, at most 32 KiB of UTF-8 (bytes, not characters); a longer write is ignored | none |
| deleted | `DocumentField::Deleted` | bool, a tombstone; only an undo writes `false` | `false` |
| extension fields | `DocumentField::Extension` | [3-ops.md](3-ops.md) | none |

- A date `which` the reader doesn't know is kept and not shown.
- **At most 20 files:** an op that would leave a document with more than
  20 live files is refused; removing is always allowed.
- **File texts** are shown only for files the document still has.
  Removing a file SHOULD also clear its text in the same op. A writer
  cuts a text longer than 32 KiB (in bytes) at the last white space before the
  limit, and stores blank text as none.
- **Links** are kept on the document. A task shows the documents that
  link it. A reader shows a link only when it can read both the vault
  and the task's list; a deleted task or document hides it.
- A vault shows its documents by sort key, then id.
- Last touched is the newest HLC among the create op and the writes of
  title, kind, notes, sort key, dates, files, tags, links and deleted.
- Every device in a vault keeps its files, whatever its download
  setting ([6-relay.md](6-relay.md)).

**A date can make a task:** a writer adds a task to a list of tasks,
with the date as an all-day deadline, then writes the link on the
document.

**Scanning a letter** ([ADR 0048](../adr/README.md)) reads
the text on the device and writes nothing new: once the person
confirms, a document (kind usually letter) with its title, the scan as
its file, the recognised text as that file's `FileText`, the dates it
found, and optionally a task linked to it, all with the fields above.
Reading the text writes nothing.

## 1.12 The personal list

Each identity has a personal list: a list only I am in, that holds what
is mine across my devices (ADR 0017). It is never shown, searched or
exported, and tasks written to it are never shown.

- **How to find it:** a live list whose `ListField::Personal` is true
  and whose creator is me. The creator is the signer of its genesis
  ([4-log.md](4-log.md)), or, if that identity moved, the identity it
  moved to, following every `Moved` entry the list's log accepted
  ([5.12](5-keys.md)) (`creator_now`). So my personal list stays mine
  after I replace my identity. Anyone can mark a list personal and add
  me to it; a reader MUST NOT read such a list as mine.
- Todomu creates it with an empty name, `Personal(true)` and me as
  owner, the first time a device has something to write there.
- **Several personal lists** exist when two devices made one before they
  synced. A reader MUST read them as one, per key, the newest write
  winning ([2-merge.md](2-merge.md)). A writer writes to the one with the
  smallest id.
- The fields below are **personal-list only**. The log takes them from
  an owner in any list, but a reader MUST read them from my personal
  lists only. Nobody else sees them.

| Field | Holds | See |
|---|---|---|
| `MyProfile(Profile)` | my profile, which my devices copy into my shared lists | §1.12.1 |
| `AllDayReminderTime(Option<u16>)` | when all-day tasks remind me | §1.12.2 |
| `Person { user, keys, profile }` | someone I know | §1.12.3 |
| `Forgotten { user, forgotten }` | whether I forgot them | §1.12.3 |
| `Layout(bytes)` | my sidebar layout | §1.12.4 |
| `TodayPlace { task, place }` | where I put a task in Today | §1.12.5 |
| `View { id, view }` | a saved view | §1.12.6 |
| `DeviceOps { device, version }` | the newest op encoding a device of mine reads | §1.12.7 |
| `DeviceWraps { device, version }` | the newest key wrap version a device of mine reads | §1.12.7 |
| `Followed { list, creator }` | a list someone else created that I follow, or (creator none) one I left | [5-keys.md](5-keys.md) |
| `ContactLink { secret, name, made, stopped }` | one of my contact links | [5-keys.md](5-keys.md) |
| `Declined { list, creator, invite }` | an invitation I declined | [5-keys.md](5-keys.md) |

`RecoveryPin(bytes)` is not one of these. It is each member's own field
in every list, a viewer's too, and the first valid pin for an identity in
a list's log counts. My personal list holds mine like any other list
does, which is where my devices find it
([Pinning the recovery key](5-keys.md)).

### 1.12.1 Profile

A profile ([ADR 0019](../adr/README.md)) is what a member shows
the people they share lists with:

| Part | Values |
|---|---|
| name | at most 60 characters; may be empty |
| avatar | an id (as icon ids: 1–24 bytes of `a`–`z`, `0`–`9`, `-`) or none: the initial in a circle |
| color | an id: the app's color theme |

The drawn avatars are `leaf`, `sprout`, `mountain`, `wave`, `drop`,
`cloud`, `sun`, `moon`, `star`, `compass`. An avatar id the reader
doesn't know shows as the initial.

- `MyProfile` in my personal list is my one profile. An invalid one is
  ignored.
- `ListField::Profile { user, profile }` in a shared list is a member's
  profile there. Only that member may write it; an op with an invalid
  profile, or another member's, is refused. A member who has written a
  `Profile` field in a list, none included, has opened the list on a
  device of theirs: an app shows the others as not joined yet.

### 1.12.2 All-day reminder time

`AllDayReminderTime(Option<u16>)` is minutes after midnight, 0 to 1 439,
on each device's own clock; none means not set
([ADR 0031](../adr/README.md)). A write of
1 440 or more is ignored. Until it is set, a device uses its own time,
09:00 by default. It goes alone in its op in `0x01`
([Fields written alone](3-ops.md#fields-written-alone)).

### 1.12.3 People I know

People I know are everyone who is or was a member of a list I follow,
other than me ([ADR 0036](../adr/README.md)).

- `Person { user, keys, profile }`: their public keys (a signing and an
  agreement key, [5-keys.md](5-keys.md)) and the profile they last
  showed on a list we share. A write whose `keys` don't derive `user` is
  ignored; an invalid profile reads as none.
- `Forgotten { user, forgotten }`: a forgotten person isn't shown, and
  their invitations need a contact link's tag again. It is a field of
  its own, so remembering someone never undoes forgetting them.
- Each goes alone in its op in `0x01`
  ([Fields written alone](3-ops.md#fields-written-alone)).

### 1.12.4 Sidebar layout

`Layout(bytes)` is my sidebar layout: the order of my lists and my
groups of them ([ADR 0015](../adr/README.md)). It syncs
between my devices and nobody else sees it. The bytes are the client's
own encoding (`client/src/sidebar.rs`), postcard as in the README's
[Postcard](README.md#conventions) convention, of:

```text
enum Stored  { V1(Layout) }                      ; variant 0
struct Layout { lists: Vec<String>, groups: Vec<Group> }
struct Group  { id: String, name: String, collapsed: bool, lists: Vec<String> }
```

- `Layout.lists` are the ungrouped lists, in my order; `groups` are my
  groups, in my order; each group's `lists` are its lists, in order.
- A list is named by its id as text: lower case, hyphenated, 36
  characters ([2.1](2-merge.md)). A group's `id` is a UUIDv4 as text in
  the same form, made when the group is; it means nothing outside the
  layout.
- `name` is the group's name, trimmed and not empty. `collapsed` is
  whether it is shown folded.
- The layout arranges my lists of tasks, not my vaults, and leaves out
  my Inbox, which is always first. A list it doesn't name (a new one, or
  one I was added to) goes at the end of `Layout.lists`: after the
  ungrouped lists the layout names, in list order (§1.3) among
  themselves. Groups keep their place, and nothing is added to them. An
  id of a list I don't have is skipped. A list named twice counts where
  it is first named, reading `Layout.lists` first and then each group in
  order. An archived list isn't shown but keeps its place.
- **Shown as one sequence**, the groups come after the ungrouped lists:
  my Inbox, then `Layout.lists`, then each group in order with its
  `lists`, archived lists left out. Todomu's sidebar shows them so, each
  group's name before its lists, and its pickers of my lists (where to
  move a task, what to export, a view's lists) use the same order; one
  that offers archived lists puts them after, in list order. A reader
  that shows my lists in one sequence SHOULD use this order. Nothing in
  the data or a file depends on it: the export file (§1.17.1) and
  search put my Inbox first and then use list order (§1.3), and a view
  grouped by list uses list order; none of them reads the layout.
- A later layout will be a new variant of `Stored`. A reader that can't
  read the bytes MUST keep them unchanged and SHOULD fall back to list
  order.

Example: one ungrouped list `00010203-0405-4607-8809-0a0b0c0d0e0f` and
no groups:

```text
00                  Stored::V1
01                  lists: 1 item
24                  a text of 36 bytes:
30303031303230332d303430352d343630372d383830392d306130623063306430653066
00                  groups: none
```

The "list named twice" and "unknown id" rules are how Todomu reads a
layout; nothing else in the data depends on them.

### 1.12.5 Today order

`TodayPlace { task, place }` is where I put a task in my Today: a
fractional index, or none to clear it
([ADR 0043](../adr/README.md),
[ADR 0044](../adr/README.md)). It is mine: people I share a
list with have their own Today.

- A place of a task that isn't in Today does nothing, and stays.
- Equal places go by task id.
- How places and flags make Today's order is in §1.14.
- A drag writes one op, with every place the drag writes. `TodayPlace`
  fields go in ops that hold nothing else in `0x01`
  ([Fields written alone](3-ops.md#fields-written-alone)). Flagging a
  task clears its place, in an op of its own. A drag also clears the
  places of tasks the device saw deleted. A task moved to another list
  takes its place to its new id.

### 1.12.6 Saved views

`View { id, view }` is one saved view; none deletes it
([ADR 0051](../adr/README.md)). It needs the personal list on
op encoding `0x02` ([3-ops.md](3-ops.md)). A view (`SavedView`) holds,
in this order:

| Part | Values |
|---|---|
| name | 1 to 50 characters, trimmed |
| sort key | fractional index: its place in the sidebar, below the built-in views |
| lists | list ids; empty: all my lists |
| tags | tag names, matched ignoring case; empty: any |
| dates | 0 any, 1 overdue, 2 today, 3 next 7 days, 4 next 30 days, 5 no date |
| flagged only | bool |
| state | 0 open, 1 closed (done or let go), 2 both |
| sort | 0 list order, 1 by date (undated last), 2 by deadline (none last), 3 by title (ignoring case and accents) |
| group | 0 none, 1 by list, 2 by date (overdue, each day, no date; with state 1, by the day it was closed) |
| extensions | name → one CBOR item: other apps' options, with the limits of extension fields ([3-ops.md](3-ops.md)) |

- **Limits:** a write with a name that isn't 1–50 characters and
  trimmed, with extensions outside the limits, or with an extension
  value that isn't one CBOR item in the deterministic form (only `0x01`
  can carry one, [3.5](3-ops.md#35-encoding-0x01-postcard)), is
  ignored. An op that would leave more than 100 live views is refused;
  changing or deleting a view is always allowed.
- **Numbers a reader doesn't know** (in dates, state, sort, group) read
  as 0, and MUST be written back unchanged when the reader changes
  something else in the view. So MUST the extensions.
- A list id or tag a view names may outlive the list or tag; it is kept
  and ignored.
- **What a view shows:** the tasks, sub-tasks counted as tasks, in a
  list of tasks that isn't archived (vaults never) and among `lists` if
  any, that match every part: has one of `tags` if any; is flagged if
  `flagged only`; matches `state`; and matches `dates`. A task's
  **date** is the earlier of its planned day (as Today counts it,
  carried over included, §1.14) and its deadline's day. Overdue: its
  date is before today. Today: on or before today. Next 7 / 30 days: on
  or before 6 / 29 days from today. A task that has faded (§1.14) is
  never overdue, today or next. No date: it has neither.
- **Order:** list order, then each task's place in its list (§1.14).
  The other sorts keep that order for ties.
- Views are shown in the sidebar by sort key, then id.

### 1.12.7 Device versions

`DeviceOps { device, version }` and `DeviceWraps { device, version }`
say, per device of mine, the newest op encoding and the newest key wrap
version it reads. Each device writes its own, alone in its op in
`0x01` ([Fields written alone](3-ops.md#fields-written-alone)). The
highest version written for a device counts, whatever the clocks. What
they decide is in [3-ops.md](3-ops.md) and [5-keys.md](5-keys.md).

## 1.13 The Inbox (Quick List)

Every identity has one Inbox ([ADR 0027](../adr/README.md),
[ADR 0045](../adr/README.md)): where a task goes when it is
made without picking a list.

- In the data it is an ordinary list of tasks, named `Inbox`. The apps
  show it as "Quick List".
- Its id and its epoch-0 key are derived from the identity seed
  ([5-keys.md](5-keys.md)), so every device of mine, and a restore, make
  the same list. Only a device with my seed can tell a list is my
  Inbox.
- Todomu's apps never rename, share, archive or delete it, and show it
  first. That is a rule of the apps, not of the log: a reader MUST
  accept such changes like any other.
- After an identity is replaced ([5-keys.md](5-keys.md)), the old
  Inbox is an ordinary list called `Inbox`.

## 1.14 Derived, never stored

These are worked out from the data and the device's clock and zone.
Nothing here is written. They are here because the personal list's
places and views refer to them.

- **Order inside a list:** top-level tasks by sort key, then id. A
  task's **place** for views across lists is its own sort key and id
  for a top-level task, and its parent's, then its index among the
  parent's sub-tasks, for a sub-task. Sub-task order is in
  [2-merge.md](2-merge.md).
- **A list's view:** its open top-level tasks in order, each with all
  its sub-tasks. Open sub-tasks of a closed parent aren't in it.
- **Fading:** an open task with no recurrence fades into Someday once it
  hasn't been touched for 60 days and neither its planned day nor its
  deadline's day is today or later. Touching it brings it back. The 60
  days are a constant of the apps, not data.
- **Today** holds every open task (sub-tasks too, by their own dates) of
  a list that isn't archived and that hasn't faded, whose planned day
  (its current occurrence, [2-merge.md](2-merge.md)) is today or
  earlier, or whose deadline's day is. Days are counted in the device's
  zone; whether a `Zoned` plan is in the past is judged in its own zone.
  Its **automatic order** is: timed tasks for today by time, then tasks
  planned for today, then tasks due today, then tasks carried over
  (planned or due earlier, the most recent first); ties by list order,
  then place.
- **Today's sections and my places:** **Priority** holds the flagged
  tasks: first those I haven't placed, in the automatic order, then
  those I placed, by place. **The rest** holds the others: those I
  placed, by place, then the others in the automatic order. There is no
  cap.
- **A tag's view:** the open tasks with that tag, sub-tasks too, from
  every list that isn't archived, in list order and then by place.

## 1.15 Not in the data

A reader won't find these in any list, personal or shared:

- **Kept on each device only** (sealed in its own storage, ADR 0010):
  whether a list shows its done tasks; which file chunks the device
  holds, whether it downloads files by itself, and transfer progress
  (`app/files`); its login (`app/session`); invitations waiting for an
  answer (`app/invitations`); an identity move or a recovery helper's
  progress under way (`app/move`, `app/help`); the search index; the
  reminders it planned; undo windows.
- **A device's own fallbacks:** the all-day reminder time before
  `AllDayReminderTime` is set, and the sidebar layout before the
  personal list exists.
- **Derived values** (§1.14): carried over, faded, Today, last touched.
- **Who someone is outside Todomu:** no email, phone or username; a user
  is their keys.

The sidebar layout, by contrast, is data: it syncs in the personal list
(§1.12.4).

## 1.16 Invalid data: refused or ignored

"Refused" means the whole op is refused at its place in the log, by
every device ([4-log.md](4-log.md)). "Ignored" means that one field
write is dropped and the rest of the op applies.

| Data | Refused | Ignored on arrival | Read as |
|---|---|---|---|
| `Kind` after the create op | yes | — | — |
| task ops in a vault or helper's list; document ops outside a vault | yes | — | — |
| malformed icon or color id | yes | yes, if it gets through | — |
| unknown icon or color id | — | — | default, kept |
| unknown list kind | — | — | list hidden, kept |
| invalid `Profile` in a list, or another member's | yes | — | — |
| invalid `MyProfile` | — | yes | — |
| `Person` whose keys don't match its user | — | yes | — |
| `AllDayReminderTime` of 1 440 or more | — | yes | — |
| tag name not in its stored form | — | yes | — |
| invalid attachment | — | yes | — |
| comment write breaking §1.9 | yes | — | — |
| document title outside 1–200 characters | — | yes | — |
| a document past 20 files | yes | — | — |
| file text over 32 KiB | — | yes | — |
| unknown document kind or date | — | — | other; date kept, not shown |
| invalid saved view | — | yes | — |
| a 101st saved view | yes | — | — |
| unknown number in a saved view | — | — | 0, kept |
| invalid recurrence | — | — | none |
| occurrence without a recurrence | — | — | none |
| reminders past the limits | — | — | not checked; the planner caps at 31 days |
| assignee not in the list; title, notes or name of any length | — | — | not checked |
| extension fields | [3-ops.md](3-ops.md) | | |

A writer MUST NOT write anything this table refuses or ignores; the
core's commands refuse it before anything is written.

## 1.17 The export file

`Client::export` writes my lists to a file on the device
([ADR 0050](../adr/README.md)). Nothing goes through the relay. The
file is plain, not encrypted. There are two formats.

### 1.17.1 Todomu's own file (JSON)

Named `Todomu export YYYY-MM-DD.json`, media type `application/json`.
Keys are camelCase. A value written as none is `null`, except `text` on
a file, which is left out.

| Key | Value |
|---|---|
| `format` | `"todomu-export"` |
| `version` | `1` |
| `about` | `"https://todomu.app/format"`, the page that describes this format; a reader ignores it |
| `exportedAt` | RFC 3339, UTC, whole seconds (`2026-12-05T08:00:00Z`) |
| `core` | the version of the core that wrote it |
| `lists` | the lists: my Inbox first, then my lists of tasks in list order, then my vaults in list order |

A list:

| Key | Value |
|---|---|
| `id` | the list id, as a hyphenated UUID |
| `name` | the name as shown: `"Quick List"` for my Inbox |
| `kind` | `"tasks"` or `"vault"` |
| `icon`, `color` | as shown: a known icon; a known color or `null` |
| `archived` | bool |
| `quickList` | whether it is my Inbox |
| `tasks` | a list of tasks: every task that isn't deleted, closed ones too, top-level tasks in order, each followed by its sub-tasks |
| `documents` | a vault's documents, by sort key then id |

A task:

| Key | Value |
|---|---|
| `id` | the task id |
| `parent` | the shown parent's id, or `null` |
| `title`, `notes` | text; notes or `null` |
| `state` | `"open"`, `"done"` or `"letGo"` |
| `closedAt` | when it was closed (RFC 3339), or `null` |
| `planned`, `deadline` | a `When` in its text form (§1.1), or `null` |
| `repeat` | `null`, or `{ rrule, start, fromCompletion }`: an RFC 5545 RRULE value, the series' start (`YYYY-MM-DD`), and whether it counts from completion |
| `reminders` | `[{ of, minutesBefore }]`, `of` being `"planned"` or `"deadline"` |
| `flagged` | bool |
| `tags` | names as shown |
| `comments` | `[{ author, mine, text, writtenAt }]`: the name the author shows in the list or `null`, whether I wrote it, the text, and when (RFC 3339) |
| `files` | `[{ name, mediaType, size }]` |
| `createdAt` | RFC 3339 |

A document:

| Key | Value |
|---|---|
| `id`, `title`, `notes` | as tasks |
| `kind` | `"Contract"`, `"Insurance"`, `"Tax"`, `"Id"`, `"Medical"`, `"Warranty"`, `"Letter"` or `"Other"` |
| `validUntil`, `renewsOn`, `cancelBy` | `YYYY-MM-DD` or `null` |
| `tags` | names |
| `tasks` | the ids of the tasks it links |
| `files` | `[{ name, mediaType, size, text }]`, `text` being the text read from the file, when there is one |

An example, with made-up values:

```json
{
  "format": "todomu-export",
  "version": 1,
  "about": "https://todomu.app/format",
  "exportedAt": "2026-12-05T08:00:00Z",
  "core": "0.1.0",
  "lists": [
    {
      "id": "6f1c0e8a-2b4d-4c1e-9a7b-3d5e6f708192",
      "name": "Quick List",
      "kind": "tasks",
      "icon": "list-task",
      "color": null,
      "archived": false,
      "quickList": true,
      "tasks": [
        {
          "id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
          "parent": null,
          "title": "Water the plants",
          "notes": null,
          "state": "open",
          "closedAt": null,
          "planned": "2026-12-06",
          "deadline": null,
          "repeat": {
            "rrule": "FREQ=WEEKLY;BYDAY=SA",
            "start": "2026-12-06",
            "fromCompletion": false
          },
          "reminders": [{ "of": "planned", "minutesBefore": 0 }],
          "flagged": false,
          "tags": ["home"],
          "comments": [],
          "files": [],
          "createdAt": "2026-12-01T18:30:00Z"
        }
      ],
      "documents": []
    }
  ]
}
```

- **Not in it:** the files' bytes, members and share links, assignees,
  occurrences, my personal list (Today order, saved views, profile,
  settings), extension fields and fields the core doesn't know, and
  deleted tasks and documents.
- **A reader** MUST refuse a file whose `format` isn't
  `"todomu-export"` and SHOULD refuse a `version` above the one it
  knows. It SHOULD ignore keys it doesn't know: later writers of
  version 1 may add keys; removing or changing one needs version 2.
- Todomu's own import reads lists of tasks back as new lists, with new
  ids, a let-go task as done, my Inbox as a list named "Imported Quick
  List", and vaults not yet.

### 1.17.2 iCalendar (.ics)

One `VCALENDAR` per list of tasks (`{list name}.ics`, media type
`text/calendar`), or a zip of them, stored uncompressed, for more than
one (`Todomu export YYYY-MM-DD.zip`). Vaults are left out. Lines end in
CRLF and are folded at 75 octets; text is escaped as RFC 5545 says. The
calendar has `X-WR-CALNAME` (the list's shown name), and one `VTODO` per
task:

| Todomu | VTODO |
|---|---|
| id | `UID:{task id}@todomu.app` |
| title, notes | `SUMMARY`, `DESCRIPTION` |
| planned for | `DTSTART` (a repeating task without a date: the series' start) |
| deadline | `DUE` |
| `Date`, `Floating`, `Zoned` | `;VALUE=DATE`, a floating time, the same moment in UTC (`Z`). `DTSTART` and `DUE` share one form, the less plain of the two; a date beside a time becomes that day at 00:00 |
| deadline not after planned | `DUE` left out for a repeating task, `DTSTART` otherwise |
| open | `STATUS:NEEDS-ACTION` |
| done | `STATUS:COMPLETED`, `PERCENT-COMPLETE:100`, `COMPLETED:` the time |
| let go | `STATUS:CANCELLED` |
| flagged | `PRIORITY:1` |
| recurrence | `RRULE`; one that counts from completion is written as the same schedule |
| sub-task | `RELATED-TO;RELTYPE=PARENT:{parent id}@todomu.app` |
| tags | `CATEGORIES` |
| reminders | `VALARM` with `ACTION:DISPLAY` and a `TRIGGER` before `DTSTART`, or `;RELATED=END` before `DUE`; for an all-day date, counted from midnight to the all-day reminder time |
| created at, last touched, now | `CREATED`, `LAST-MODIFIED`, `DTSTAMP` |

Comments, files and assignees aren't in it. The export reports how many
files, comments, completion-counted repeats and vaults it left out.

## Reasons

- [ADR 0015](../adr/README.md): sidebar groups (now synced,
  ADR 0017)
- [ADR 0017](../adr/README.md): the personal list
- [ADR 0019](../adr/README.md): profiles
- [ADR 0023](../adr/README.md): sub-tasks and parents
- [ADR 0026](../adr/README.md): attachments
- [ADR 0027](../adr/README.md): the Inbox, duplicating and moving
- [ADR 0031](../adr/README.md): the all-day
  reminder time
- [ADR 0033](../adr/README.md): done tasks
- [ADR 0036](../adr/README.md): people I know
- [ADR 0038](../adr/README.md): tags
- [ADR 0039](../adr/README.md): the flag
- [ADR 0040](../adr/README.md): comments
- [ADR 0043](../adr/README.md),
  [ADR 0044](../adr/README.md): Today's order and sections
- [ADR 0045](../adr/README.md): the Quick List
- [ADR 0047](../adr/README.md): vaults and documents
- [ADR 0048](../adr/README.md): scanning a letter
- [ADR 0050](../adr/README.md): the export
- [ADR 0051](../adr/README.md): saved views
- [ADR 0053](../adr/README.md): helpers'
  lists

## Checked against

Tests are named `crate/tests/file.rs` `fn`, or `crate/src/file.rs` `fn`
for a unit test inside the source.

| Rule | Test |
|---|---|
| `Kind` counts only in the create op; an unknown kind is hidden | `sync/src/op.rs` `a_list_of_a_kind_this_app_doesnt_know_is_hidden` |
| A `Kind` in an update op refuses the op | *untested* |
| A new list has the default icon and no color | `sync/tests/appearance.rs` `a_new_list_has_the_default_icon_and_no_color`, `lists_from_before_appearances_keep_the_defaults` |
| Unknown icon and color ids show as the default and are kept | `sync/tests/appearance.rs` `ids_from_a_newer_app_fall_back`, `an_icon_from_a_newer_app_survives_a_color_change` |
| Malformed icon and color ids are refused, and ignored if they arrive | `sync/tests/appearance.rs` `malformed_ids_are_refused` |
| Icon and color are separate fields | `sync/tests/appearance.rs` `an_icon_and_a_color_changed_at_the_same_time_both_stay` |
| A deleted list hides its tasks | `sync/tests/replica.rs` `deleting_a_list_hides_its_tasks` |
| A share link written as none: allowed from an owner, removes the link in log order | *untested* |
| Lists and siblings order by sort key, then id | `model/tests/views.rs` `list_view_orders_siblings_and_breaks_sort_key_ties_by_id` |
| An op touches only tasks of its own list | `sync/tests/replica.rs` `an_op_in_one_list_cannot_touch_a_task_in_another` |
| A task never written flagged is not flagged | `sync/tests/flag.rs` `a_new_task_is_not_flagged` |
| Task title, notes, list name: no limit | *untested* |
| Last touched counts a parent change | `sync/tests/replica_tree.rs` `a_parent_change_counts_as_a_touch` |
| Last touched leaves out extension and unknown fields | *untested* |
| An invalid recurrence is refused by the writer | `client/tests/sharing.rs` `repeating_tasks` |
| An invalid recurrence reads as none; an occurrence without one is ignored | *untested* |
| Reminders: at most 8, at most 31 days, canonical order | `reminders/tests/plan.rs` `reminder_rules_are_checked_and_normalized` |
| Reminders aren't checked on arrival; the planner caps at 31 days | *untested* |
| The assignee must be in the list (writer) | *untested* |
| One shown level, same list; `via` for a chain | `sync/tests/replica.rs` `subtasks_are_one_level_only`; `sync/tests/replica_tree.rs` `a_chain_shows_under_the_top_task_with_its_via`, `a_link_into_another_list_reads_as_unknown`; `model/tests/views.rs` `the_shown_tree_passes_the_invariants` |
| A parent change is `[Parent, SortKey]`; the writer's checks | `sync/tests/subtasks.rs` `make_subtask_of_writes_one_op_and_goes_last`, `make_subtask_of_refuses_itself_other_list_subtask_and_closed_parent`, `promote_refuses_top_level_and_closed_subtasks` |
| A delete writes `DeletedWith`, then `Deleted` | `sync/tests/subtasks.rs` `delete_names_its_subtasks_then_deletes`, `delete_without_subtasks_names_none_then_deletes` |
| Open sub-tasks of a closed parent leave the list's view | `model/tests/views.rs` `open_subtasks_of_a_closed_parent_leave_the_list` |
| Done tasks: closed top-level tasks, newest first | `client/tests/done_tasks.rs` `done_and_let_go_tasks_are_listed_apart_newest_first`, `a_done_subtask_of_an_open_task_stays_in_its_checklist` |
| Delete all done tasks and undo | `client/tests/done_tasks.rs` `deleting_done_tasks_takes_their_subtasks_and_undo_brings_all_back`, `restoring_a_task_never_in_the_list_changes_nothing` |
| Tag names in their stored form | `sync/tests/tags.rs` `tag_names_are_trimmed_and_checked`, `bad_names_are_refused_before_anything_is_written` |
| `# #x` is stored as `x` | `sync/tests/tags.rs` `tag_names_are_trimmed_and_checked`; vector `tag-hash-space-hash` |
| A tag write not in the stored form is ignored | `sync/tests/tags.rs` `tag_writes_with_names_not_as_written_are_ignored` |
| Tags match ignoring case | `sync/tests/tags.rs` `per_tag_the_newest_write_wins_ignoring_case_in_any_order` |
| Tags are spelled as their oldest standing write | `sync/tests/tags.rs` `a_tag_is_spelled_as_first_written_across_lists`, `a_tag_other_people_spelled_otherwise_shows_one_way` |
| Tags go in ops of their own | `sync/tests/tags.rs` `a_tag_is_its_own_write_and_reaches_everyone_in_the_list` |
| Document tags aren't respelled | *untested* |
| The flag is alone in its op; flagged tasks come first in Today | `sync/tests/flag.rs` `a_flag_is_one_field_alone_in_its_op`; `model/tests/flag.rs` `flagged_tasks_come_first_in_today_then_the_usual_order`, `a_list_keeps_its_own_order` |
| Comment text: trimmed, not empty, at most 4 000 characters (writer) | `sync/tests/comments.rs` `empty_or_long_comments_are_refused` |
| An op with an invalid comment text is refused | *untested* |
| A new comment names its signer, on a task that exists | `sync/tests/comments.rs` `a_new_comment_names_its_signer_and_goes_on_a_task_that_exists` |
| Only the author edits; written is the first write | `sync/tests/comments.rs` `only_the_author_edits_and_the_first_write_stays_the_time`, `the_log_refuses_an_edit_by_anyone_but_the_author` |
| Authors delete their own, owners any; a delete is final | `sync/tests/comments.rs` `authors_delete_their_own_and_owners_anyones`, `a_delete_wins_over_an_edit_made_at_the_same_time` |
| Guests comment as their link | `sync/tests/comments.rs` `guests_comment_as_their_link` |
| A create-task op holds no comments | *untested* |
| The file chunk cipher: key, nonce, AAD, layout, known answer | `crypto/src/file.rs` `kat_first_chunk`, `round_trips`, `deterministic` |
| Chunks: hash checked first, opened in any order; reordering, truncation, extension, another file's chunk, an unknown version fail | `crypto/src/file.rs` `chunks_open_in_any_order`, `truncation_and_extension_fail`, `a_chunk_from_another_file_fails`, `tampering_fails`, `wrong_size_fails`, `unknown_version_is_rejected` |
| Attachment limits | `model/tests/attachment.rs` `files_within_the_limits_are_valid`, `files_beyond_the_limits_are_refused`; `sync/tests/attachments.rs` `the_largest_attachment_fits_one_log_entry` |
| A link and a media type are bytes `0x21`–`0x7E`: a space is refused | vector `attachment-link-with-space` |
| An invalid attachment write is ignored | `sync/tests/attachments.rs` `invalid_attachment_writes_are_ignored` |
| Attachments show by when added, then id | `sync/tests/attachments.rs` `concurrent_attachments_on_two_devices_both_survive_in_order` |
| A deleted task hides its attachments and keeps the records | `sync/tests/attachments.rs` `a_deleted_task_hides_its_attachments_and_keeps_the_records` |
| A vault holds documents only, has no share links; titles 1–200 (writer) | `sync/tests/vault.rs` `a_vault_holds_documents_and_nothing_else` |
| A document title outside 1–200 characters is ignored on arrival | *untested* |
| Unknown document kind reads as other; unknown date kept | *untested* |
| At most 20 files (writer) | `sync/tests/vault.rs` `a_document_holds_up_to_20_files_and_every_device_keeps_them` |
| An op past 20 files is refused | *untested* |
| File text: cut at the limit, goes with its file | `sync/tests/vault.rs` `a_files_text_syncs_is_cut_at_the_limit_and_goes_with_the_file` |
| File text over 32 KiB is ignored on arrival | vectors `file-text-32-kib`, `file-text-past-32-kib` |
| Links show only where both sides can be read | `sync/tests/vault.rs` `links_show_only_where_both_sides_can_be_read` |
| Documents in their own order | `sync/tests/vault.rs` `documents_are_in_their_own_order` |
| A date makes a task linked to the document | `sync/tests/vault.rs` `a_date_makes_a_task_that_links_the_document` |
| A scanned letter becomes a document, its text and a task | `client/tests/vault.rs` `a_scanned_letter_becomes_a_document_its_text_and_a_task` |
| Personal-list fields count only in my personal list | `sync/src/views.rs` `a_view_in_a_list_that_isnt_my_personal_list_is_never_mine` |
| A personal list must be created by me to count | *untested* |
| A personal list made by an identity that moved to me is mine | *untested* |
| `RecoveryPin` is each member's own field in every list; the first per identity counts | `sync/tests/moves.rs` `a_pin_is_first_come_in_each_list` |
| A personal list is never shown | *untested* |
| Several personal lists read as one | `sync/src/views.rs` `the_newest_write_per_view_wins_in_any_order` |
| A profile in a list is its member's own | `sync/tests/viewers.rs` `a_viewer_writes_their_own_profile_and_keys_and_can_leave` |
| Profile limits (60 characters, ids) on arrival | *untested* |
| The all-day reminder time syncs; past 23:59 is refused by the writer | `client/tests/sync.rs` `the_all_day_reminder_time_follows_me_to_my_other_devices`, `the_shared_all_day_reminder_time_is_kept` |
| An all-day time of 1 440 or more is ignored on arrival | *untested* |
| People I know are remembered and can be forgotten | `sync/tests/invitations.rs` `people_on_a_shared_list_know_each_other_both_ways`, `people_are_remembered_after_we_share_nothing_any_more`, `forgetting_someone_ignores_their_untagged_invitations_on_all_my_devices` |
| A `Person` whose keys don't match is ignored | *untested* |
| Contact links are shared by my devices; names 1–60 characters | `sync/tests/invitations.rs` `contact_links_are_shared_by_my_devices` |
| The sidebar layout syncs to my other devices | `sync/tests/today_order.rs` `an_old_app_drops_the_places_and_keeps_every_other_setting` |
| The layout leaves the Inbox first | `client/tests/sidebar.rs` `the_inbox_stays_first` |
| The layout's bytes: postcard of `Stored::V1(Layout)`, ids as text | *untested* |
| Lists the layout doesn't name show ungrouped; gone ones are dropped | `client/tests/sidebar.rs` `new_archived_and_deleted_lists` |
| Unnamed lists go after the ungrouped lists the layout names, in list order; a list named twice counts where first named | *untested* |
| Shown as one sequence: Inbox, ungrouped lists, then each group's lists | *untested* (the apps' sidebars: `apps/apple/Todomu/Views/Sidebar.swift` `rows`, `apps/web/src/ui/Sidebar.svelte`, `apps/android/…/screens/Sidebar.kt`) |
| Today places: one op per drag in my personal list | `sync/tests/today_order.rs` `a_drag_is_one_op_of_places_in_my_personal_list` |
| Flagging clears the place; a drag stays in its section | `sync/tests/today_order.rs` `flagging_clears_the_place_and_unflagging_keeps_it`, `a_drag_stays_in_its_section` |
| Places of deleted tasks are cleared; unknown tasks keep theirs | `sync/tests/today_order.rs` `places_of_tasks_that_are_gone_are_cleared_with_the_next_drag`, `a_drag_keeps_the_places_of_tasks_in_lists_this_device_hasnt_read` |
| A moved task keeps its place | `sync/tests/today_order.rs` `a_task_moved_to_another_list_keeps_its_place` |
| Places are mine alone | `sync/tests/today_order.rs` `people_i_share_a_list_with_keep_their_own_order` |
| Today's sections and order with places | `model/tests/today_order.rs` `priority_holds_the_flagged_tasks_placed_or_not`, `equal_places_go_by_task_id`, `nothing_flagged_no_priority_and_no_cap`, `a_place_of_a_task_not_in_today_does_nothing` |
| Today's automatic order | `model/tests/views.rs` `timed_first_by_time_then_planned_then_due_then_carried_over`, `archived_lists_stay_out_of_today` |
| Fading is derived | `model/tests/views.rs` `untouched_tasks_fade_to_someday_and_leave_today`, `fading_is_derived_and_never_mutates_the_task` |
| A view's name is 1–50 characters, trimmed; unknown numbers read as 0 | `model/src/saved_view.rs` `names_are_trimmed_and_bounded`, `unknown_numbers_read_as_the_default` |
| An invalid view is ignored on arrival; at most 100 | `sync/src/views.rs` `a_view_out_of_bounds_is_ignored_on_arrival`, `at_most_100_views`; `sync/tests/views.rs` `views_keep_within_the_limits_when_written`, `views_past_the_limits_are_ignored_when_they_arrive` |
| Views need `0x02` | `sync/tests/views.rs` `a_view_waits_for_my_personal_list_on_0x02` |
| What a newer app wrote in a view survives an edit | `sync/tests/views.rs` `what_a_newer_app_wrote_survives_an_edit_here`; `sync/src/op.rs` `numbers_and_extensions_a_newer_app_wrote_are_kept` |
| What a view shows, sorts and groups | `client/tests/views.rs` `each_dates_choice_means_what_today_means`, `a_task_that_faded_into_someday_isnt_overdue`, `lists_tags_flags_and_state_narrow_it_down`, `each_sort_keeps_list_order_for_ties`, `each_group_makes_its_sections`, `closed_tasks_group_by_the_day_they_were_closed` |
| Device versions: the highest counts | `sync/tests/hybrid.rs` `my_old_device_holds_my_key_back_until_it_updates_or_goes_quiet`; `sync/tests/extension_fields.rs` `my_lists_wait_for_every_device_of_mine_in_use` |
| One Inbox per identity, the same on every device | `client/tests/inbox.rs` `every_identity_has_its_inbox_first`, `two_devices_that_made_it_apart_end_with_one_inbox`, `a_restore_from_the_phrase_brings_the_same_inbox`, `a_guest_has_no_inbox`; `sync/tests/copying.rs` `an_inbox_made_on_two_devices_is_one_list` |
| The apps don't rename, share, archive or delete the Inbox | `client/tests/inbox.rs` `the_inbox_cant_be_renamed_shared_archived_or_deleted` |
| A replaced identity's old Inbox is an ordinary list | `client/tests/inbox.rs` `a_new_identity_gets_its_own_inbox_and_keeps_the_old_one_readable` |
| The JSON export holds everything listed and reads back | `client/tests/export.rs` `todomus_file_comes_back_the_same_in_a_new_identity`, `the_file_holds_vaults_with_documents_their_text_and_links` |
| Another format, or a newer version, is refused | `client/tests/export.rs` `a_file_from_a_newer_todomu_or_another_app_is_refused` |
| The .ics export | `client/tests/export.rs` `a_list_as_ics_for_other_apps`, `several_lists_as_ics_are_a_zip_and_vaults_are_counted_out`, `an_ics_export_comes_back_through_the_ics_import` |

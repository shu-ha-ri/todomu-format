# todomu-reader

An independent reader (and small writer) of the Todomu format, written
only from the spec in [`docs/spec/`](../docs/spec/README.md), for #121:
a format becomes a standard once a second implementation agrees with the
first. It reads every vector, signs in to a real relay, reads an
account's lists as the reference shows them, and adds and completes
tasks the reference then sees. Where it got stuck, the spec was missing
something; those findings are the gaps below.

TypeScript run natively by Node (26 or later, type stripping): no build
step. The library under `src/` uses only web APIs, so it runs in a
browser too; only `cli/`, `scripts/` and `test/` use Node.

## The independence rule

This reader is built from `docs/spec/` alone: its six sections, its
README, and `docs/spec/vectors/` with its README. Nothing else in this
repository is read while writing it: not `core/`, `server/`, `apps/`,
`site/`, `deploy/`, `scripts/` (the repository's) or `docs/adr/`, nor
their history. The reference relay and fixture (`target/release/
todomu-server`, `todomu-fixture`) are run as black boxes: their output
is data, their source is off limits. If the spec doesn't say something,
that is a gap: it is logged, and the code makes the most reasonable
assumption and marks it `// GAP: G<n>`.

## Gaps

[GAPS.md](GAPS.md) has the format and G1–G5; the rest are by section:
[gaps/1-3.md](gaps/1-3.md), [gaps/4.md](gaps/4.md),
[gaps/5.md](gaps/5.md), [gaps/6.md](gaps/6.md), and
[gaps/7.md](gaps/7.md) (joining the parts and the end-to-end run). A gap
with a `Settled:` line is one the spec now answers; the code follows the
spec there and no longer marks it. G7.1–G7.5 are settled; G7.6 and G7.7 are open.

## Layout

| Path | What |
|---|---|
| `src/bytes.ts`, `src/postcard.ts`, `src/cbor.ts` | bytes, postcard 1.x (README Conventions), deterministic CBOR (3-ops.md §3.3) |
| `src/model/` | the data model (1-model.md): types, validation, text rules, layout, export file |
| `src/merge/` | ids, clocks, merging, order, recurrence (2-merge.md): `ListReplica` and the per-op judge |
| `src/ops/` | ops in `0x01` and `0x02` (3-ops.md) |
| `src/keys/` | keys and people (5-keys.md): phrases, identity, wraps, statements, links, pairing, helpers, roles; the one place for §5's primitives |
| `src/log/` | the log (4-log.md): stamps, entries, envelopes, chain, snapshots, `LogJudge`; `ReplicaModel` judges and merges ops with `src/ops` and `src/merge` |
| `src/relay/` | the relay's protocol (6-relay.md): requests and answers, sign-in, `RelayClient` |
| `src/account/` | an account end to end: sign in, find my lists, read, add and complete tasks |
| `cli/todomu.ts` | the command line, over `src/account` |
| `scripts/e2e.sh`, `scripts/compare.ts` | the end-to-end run against the reference relay and fixture |
| `scripts/gen-tz-names.ts` | writes `src/merge/tz-names.ts`, the zone names the reader knows, from `docs/spec/vectors/tz-names.json` (2-merge.md §2.8.5); `test/tz-names.test.ts` checks they match |
| `scripts/relay-smoke.ts`, `scripts/relay-exchange-live.ts` | live checks of `src/relay` against a relay |
| `test/` | `node --test`: the vectors (`test/vectors.ts` loads them) and unit tests |

## The account (`src/account/`)

- **Signing in.** From a recovery or seed phrase (5-keys.md §5.2), or as
  a new device: it shows a pairing link on `https://todomu.app` (the
  base names no relay), a device of mine accepts it, and the new device
  opens the identity from the mailbox of the relay it is set to use, then
  syncs with the relay the payload names (or the one it asked, if that is
  empty) (§5.3, 6-relay.md). Each device has its own random device id and keeps its
  clock's `last` (2-merge.md §2.2.2). The session is kept sealed under a
  key from the seed (6-relay.md §6.3).
- **Finding my lists.** The lists the relay lists whose creator is me (or
  an identity that moved to me), my Inbox, and the lists my personal list
  names in `Followed`, with the creator from there; never a list someone
  else created from the relay alone (5-keys.md §5.3, 4-log.md §4.6.1). A
  `Followed` written as none is a list I left: not shown.
- **Reading.** Each log is fetched from where the device left off and
  judged by `LogJudge` with `ReplicaModel` (4.6–4.8): keys from wraps (and
  the Inbox's epoch-0 key from the seed), signatures, epochs, roles and
  limits, then merged. A log that went back is compared and rewound
  (4.7.4), a compacted one read from its base. Own ops are tracked as
  4.7.3 says, and ops a full pull didn't show are sent again as the same
  bytes. The device observes the largest capped clock (2.2.3).
- **Views.** My lists as one sequence (1-model.md §1.12.4): my Inbox,
  shown as "Quick List" (§1.13), then the ungrouped lists, then each
  group's lists in group order, as my layout arranges them; then archived
  lists, marked, in list order. A list shows its open top-level tasks by sort key then id,
  each with its sub-tasks, then its done tasks newest first (§1.14,
  §1.6); dates as text (§1.1), tags in their oldest spelling (§1.7).
- **Writing.** Adding a task: `CreateTask` with `Title` and a jittered
  sort key after the last top-level task (2-merge.md §2.6.1). Completing
  one: `State(Done { at })` with `at` the op's own clock, or for a
  repeating task the next occurrence and its sub-tasks' resets and moves
  (§2.8.3). Each op gets a fresh clock and this device's head (4.7.2), is
  written in the list's encoding (3-ops.md §3.7), sealed and signed under
  the current key (4.4) and appended; the list is read again so the op is
  confirmed. Only owners and editors write.
- **Not done** (none is needed to read or to add and complete tasks):
  head ops (4.7.2, a SHOULD), `DeviceOps`/`DeviceWraps` and `OpsVersion`
  (3.7, 5.5: without them my lists stay on `0x01` for this device's
  sake, which is safe), key upkeep, invitations, share links, vaults.

## The command line

```sh
npm run cli -- [--state <dir>] [--tz <zone>] <command> …
# or: node cli/todomu.ts …
```

| Command | What |
|---|---|
| `signin --relay <origin> --phrase-file <file>` | sign in with a recovery (or seed) phrase |
| `pair [--relay <origin>] [--base <base>] [--wait <s>]` | become a new device: shows a pairing link on `--base` (default `https://todomu.app`), polls `--relay` (default `https://sync.todomu.app`) until a device of mine accepts it, then syncs with the relay that device named |
| `accept <pairing link>` | send my identity to a new device's link (§5.3 step 2) |
| `lists [--json]` | my lists |
| `tasks <list name or id> [--json]` | open tasks in order with sub-tasks, then done ones: title, notes, planned and deadline as text, flag, tags, sub-tasks, recurrence, state |
| `add <list> <title>` | add a task at the end of a list |
| `complete <task id>` | complete a task (an id or a unique start of one); a repeating one moves on |
| `dump` | every list's contents as JSON (what `scripts/compare.ts` reads) |

State (identity, device id, clock, session, what it has read) is in
`--state <dir>`, default `~/.todomu-reader`: the directory mode 0700,
files mode 0600. It holds the seed, so keep it private. The command line
never prints a secret: no phrase (a phrase that doesn't read is reported
by the number of the word only), seed, recovery secret, session or key.
`--tz` is the device's zone for completing a repeating task (default
`$TZ`, else the host's).

## Tests

```sh
npm install
npm run check   # tsc --noEmit: the whole package, then src/ without Node's types
npm test        # node --test, every test/**/*.test.ts
```

The tests run the spec's vectors (`docs/spec/vectors/*.json`) through
`test/vectors.ts`, plus unit tests. `test/coverage.test.ts` reports
every vector kind no test handles yet, as a TODO; `VECTORS_STRICT=1 npm
test` makes that a failure. The relay-only kinds of 6-relay.json are
skipped, as its README says a client does.

## End to end: `scripts/e2e.sh`

```sh
cargo build --release   # in the repository, for todomu-server and todomu-fixture
npm run e2e             # or scripts/e2e.sh [scratch dir]
```

It starts the reference relay on `127.0.0.1:8796` with a fresh data
directory (stopped on exit), and has `todomu-fixture make` sign up an
identity and fill it with lists, writing the phrase and what the
reference shows (`expected.json`). Then:

1. The reader signs in with the phrase and reads everything;
   `scripts/compare.ts view` compares what it shows with
   `expected.json`: the lists in order (id, name as shown, archived,
   Inbox, my role, open count), each list's open tasks in order and its
   done tasks (id, title, notes, planned and deadline as text, flag, tags,
   state, recurrence, and sub-tasks with theirs), and the extension
   fields' bytes.
2. The reader adds a task, completes one and completes a repeating one.
   `todomu-fixture view` must show the new task last in its list, the
   done one among the done tasks and the repeating one on its next date
   (`compare.ts writes`), and show everything as the reader does
   (`compare.ts view` again).
3. A second reader device pairs: it shows a link on `https://todomu.app`
   and polls the local relay (`--relay`), the first accepts it, and the
   new device (its own device id) syncs with the relay the payload names
   and reads the same.
4. Nothing the reader printed holds the seed, the recovery secret or the
   phrase, and the state files are mode 0600.

Fields of the reference's view that aren't compared, and why, are listed
at the top of `scripts/compare.ts`: how a list looks (`icon`, `color`),
what the reference's app allows (`canEdit`, `shared`, `canPromote`),
fields outside the reader's task view (`reminders`, `assignee`,
`attachmentCount`, `commentCount`), and where a task sits (`listId`,
`parentId`, `parentTitle`), which the comparison checks by position.

License: MIT OR Apache-2.0.

/**
 * Judging a list's log (docs/spec/4-log.md §4.5–§4.8) against 4-log.json:
 * `log-judge` and `log-compare`. What is inside ops is read by
 * src/log/replica-model.ts, over sections 1–3.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fromHex, toHex } from '../src/bytes.ts';
import { identityFromSeed } from '../src/log/keys.ts';
import { compareWithRelay, judgeLog, showProblem, showVerdict, type LogJudge } from '../src/log/judge.ts';
import { ReplicaModel } from '../src/log/replica-model.ts';
import type { Op } from '../src/ops/op.ts';
import { concat } from '../src/bytes.ts';
import { encodeReceived } from '../src/log/entry.ts';
import { memberSealer, withHead0x01 } from '../src/log/write.ts';
import { peekVectors, testVectors } from './vectors.ts';

interface JudgeInput {
  list: string;
  creator: string;
  reader: string;
  start?: number;
  entries: string[];
  served_len?: number;
  served?: string[];
}

function judge(input: JudgeInput): LogJudge<Op> {
  return judgeLog(
    {
      listId: fromHex(input.list),
      creator: fromHex(input.creator),
      reader: { kind: 'member', identity: identityFromSeed(fromHex(input.reader)) },
      start: input.start ?? 0,
      model: (id) => new ReplicaModel(id),
    },
    input.entries.map(fromHex),
  );
}

function model(j: LogJudge<Op>): ReplicaModel {
  return j.model as ReplicaModel;
}

/** The list's name, or null before it is created. */
function nameOf(m: ReplicaModel): string | null {
  return m.created() ? m.replica.list().name : null;
}

/** Titles of the list's tasks that exist and aren't deleted, sorted (UTF-16). */
function titlesOf(m: ReplicaModel): string[] {
  const r = m.replica;
  if (!m.created() || r.list().deleted || r.kind !== 0) return [];
  const out: string[] = [];
  for (const t of r.tasks.values()) if (t.created !== null && !t.deleted) out.push(t.reg<string>('Title')?.value ?? '');
  return out.sort();
}

/** Members sorted by user id, with their roles. */
function memberRolesOf(m: ReplicaModel): { user: string; role: string }[] {
  return [...m.members()].sort((a, b) => (toHex(a.userId) < toHex(b.userId) ? -1 : 1)).map((x) => ({ user: toHex(x.userId), role: x.role }));
}

testVectors<JudgeInput>('4-log', 'log-judge', (v) => {
  const j = judge(v.input);
  assert.equal(j.malformed, v.expect.malformed, 'malformed');
  assert.deepEqual(j.verdicts.map(showVerdict), v.expect.verdicts, 'verdicts');
  assert.deepEqual(j.problems.map(showProblem), v.expect.problems, 'problems');
  const m = model(j);
  assert.deepEqual(
    {
      name: nameOf(m),
      titles: titlesOf(m),
      members: memberRolesOf(m),
      key_owners: j.keyOwners.map(toHex),
      owners_version: j.ownersVersion,
      keys: j.heldEpochs,
      read_everything: j.readEverything,
    },
    v.expect.state,
    'state',
  );
});

testVectors<JudgeInput>('4-log', 'log-compare', (v) => {
  const j = judge(v.input);
  const cursor = compareWithRelay(j, v.input.served_len!, v.input.served!.map(fromHex));
  assert.deepEqual(j.problems.map(showProblem), v.expect.problems, 'problems');
  assert.equal(cursor, v.expect.cursor);
  const head = j.head();
  assert.deepEqual(head === null ? null : { len: head.len, hash: toHex(head.hash) }, v.expect.head);
  assert.deepEqual(titlesOf(model(j)), v.expect.titles);
});

// ---- Writing an entry for an op this device authors

const ALICE_DEVICE = fromHex('01010000000040008000000000000000');

test('an op Alice seals with her head is accepted, by her and by Bob, with no fork', () => {
  const genuine = peekVectors<JudgeInput>('4-log', 'log-judge').find((v) => v.name === 'genuine-log')!.input;
  const alice = identityFromSeed(fromHex('01'.repeat(32)));
  const options = {
    listId: fromHex(genuine.list),
    creator: fromHex(genuine.creator),
    reader: { kind: 'member' as const, identity: alice },
    model: (id: Uint8Array) => new ReplicaModel(id),
  };
  const j = judgeLog(options, genuine.entries.map(fromHex));
  assert.ok(j.readEverything);
  const head = j.head()!;
  assert.equal(head.len, 10);
  // UpdateTask "Bread" (aefb6bb8…) to "Rye bread", in 0x01 (3-ops.md §3.5).
  const op = concat(
    Uint8Array.of(0x01),
    fromHex('80bda5ae9a34'), // wall_ms 1793786000000, as the log's ops
    Uint8Array.of(0x10), // counter 16
    Uint8Array.of(0x10),
    ALICE_DEVICE,
    Uint8Array.of(0x03, 0x10),
    fromHex('aefb6bb805b94488b1e828cb39203aa0'),
    Uint8Array.of(0x01, 0x00, 9),
    new TextEncoder().encode('Rye bread'),
  );
  const entry = j.writeOp(memberSealer(alice), withHead0x01(op, head));
  const stored = encodeReceived(498273, entry);
  j.append([stored]);
  assert.equal(showVerdict(j.verdicts.at(-1)!), 'accepted');
  assert.deepEqual(titlesOf(model(j)), ['Oat milk', 'Rye bread']);
  assert.deepEqual(j.problems, []);
  const bob = judge({ ...genuine, entries: [...genuine.entries, toHex(stored)] });
  assert.deepEqual(bob.verdicts.map(showVerdict).at(-1), 'accepted');
  assert.deepEqual(titlesOf(model(bob)), ['Oat milk', 'Rye bread']);
  assert.deepEqual(bob.problems, []);
  // The same op with a head that isn't Alice's chain shows Bob a fork.
  const forged = encodeReceived(498273, j.writeOp(memberSealer(alice), withHead0x01(op, { len: 10, hash: new Uint8Array(32) })));
  const bob2 = judge({ ...genuine, entries: [...genuine.entries, toHex(forged)] });
  assert.deepEqual(bob2.problems.map(showProblem), ['Forked(position=10,len=10)']);
});

test('a key that arrives in a later page judges the skipped ops again (4.6.8)', () => {
  const late = peekVectors<JudgeInput>('4-log', 'log-judge').find((v) => v.name === 'late-key-judges-again')!.input;
  const j = judgeLog(
    {
      listId: fromHex(late.list),
      creator: fromHex(late.creator),
      reader: { kind: 'member', identity: identityFromSeed(fromHex(late.reader)) },
      model: (id) => new ReplicaModel(id),
    },
    late.entries.slice(0, 3).map(fromHex),
  );
  assert.deepEqual(j.verdicts.map(showVerdict), ['accepted', 'skipped', 'skipped']);
  j.append(late.entries.slice(3).map(fromHex));
  assert.deepEqual(j.verdicts.map(showVerdict), ['accepted', 'accepted', 'accepted', 'accepted']);
  assert.ok(j.readEverything);
});

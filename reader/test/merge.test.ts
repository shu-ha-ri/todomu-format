/**
 * Section 2 (IDs, clocks, merging): the 2-merge.json vectors.
 */

import assert from 'node:assert/strict';
import { fromHex, toHex } from '../src/bytes.ts';
import {
  ListReplica,
  SortKeyFailure,
  capHlc,
  compareHlc,
  completeTask,
  formatDate,
  hlcReceive,
  hlcSend,
  keyBetween,
  keyBetweenJittered,
  resolveWhen,
  sortKeyValid,
  type TickSubtask,
} from '../src/merge/index.ts';
import { decodeOp, type Op } from '../src/ops/index.ts';
import { recurrenceFromJson, taskToJson, whenFromJson, whenToJson, type JsonWhen } from './mergejson.ts';
import { hlcFromJson, hlcToJson, type JsonHlc } from './opjson.ts';
import { testVectors } from './vectors.ts';

testVectors<{ clocks: JsonHlc[] }, { sorted: JsonHlc[] }>('2-merge', 'hlc-order', (v) => {
  const sorted = v.input.clocks.map(hlcFromJson).sort(compareHlc).map(hlcToJson);
  assert.deepEqual(sorted, v.expect.sorted);
});

testVectors<{ last: JsonHlc; physical_ms: number }, { hlc: JsonHlc }>('2-merge', 'hlc-send', (v) => {
  assert.deepEqual(hlcToJson(hlcSend(hlcFromJson(v.input.last), BigInt(v.input.physical_ms))), v.expect.hlc);
});

testVectors<
  { last: JsonHlc; remote: JsonHlc; physical_ms: number },
  { observed: boolean; last: JsonHlc; next: JsonHlc }
>('2-merge', 'hlc-receive', (v) => {
  const physical = BigInt(v.input.physical_ms);
  const r = hlcReceive(hlcFromJson(v.input.last), hlcFromJson(v.input.remote), physical);
  assert.equal(r.observed, v.expect.observed);
  assert.deepEqual(hlcToJson(r.last), v.expect.last);
  assert.deepEqual(hlcToJson(hlcSend(r.last, physical)), v.expect.next);
});

testVectors<{ hour: number; hlc: JsonHlc }, { hlc: JsonHlc }>('2-merge', 'hlc-cap', (v) => {
  assert.deepEqual(hlcToJson(capHlc(hlcFromJson(v.input.hlc), v.input.hour)), v.expect.hlc);
});

// ---- merge ----

interface MergeInput {
  list: string;
  ops: string[];
  hours?: number[];
  log_order?: boolean;
}

function readState(listId: Uint8Array, ops: readonly { op: Op; hour: number | undefined }[]) {
  const r = new ListReplica(listId);
  for (const { op, hour } of ops) r.apply(op, hour === undefined ? {} : { hour });
  return r;
}

function pick(actual: Record<string, unknown>, expect: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.keys(expect).map((k) => [k, actual[k]]));
}

function stateOf(r: ListReplica, expect: any): unknown {
  const out: Record<string, unknown> = {};
  out['tasks'] = r.shownTasks().map((t, n) => pick(taskToJson(t), expect.tasks[n] ?? { id: null }));
  if (expect.list !== undefined) {
    const l = r.list();
    const all: Record<string, unknown> = {
      shown: l.shown,
      name: l.name,
      icon: l.icon,
      color: l.color,
      archived: l.archived,
      kind: l.kind,
      ops_versions: Object.fromEntries(l.opsVersions),
    };
    out['list'] = pick(all, expect.list);
  }
  if (expect.personal !== undefined) {
    const p = r.personalFields();
    const all: Record<string, unknown> = {
      contact_links: Object.fromEntries(
        [...p.contactLinks].map(([k, c]) => [k, { name: c.name, stopped: c.stopped }] as const),
      ),
      declined: Object.fromEntries([...p.declined].map(([k, d]) => [k, Number(d.invite)] as const)),
      device_ops: Object.fromEntries(p.deviceOps),
    };
    out['personal'] = pick(all, expect.personal);
  }
  if (expect.ignored_links !== undefined) out['ignored_links'] = r.ignoredLinks().map(toHex);
  return out;
}

/** A fixed shuffle (a small LCG), so failures repeat. */
function shuffled<T>(xs: readonly T[], seed: number): T[] {
  const out = [...xs];
  let s = seed;
  for (let i = out.length - 1; i > 0; i--) {
    s = (s * 1103515245 + 12345) % 2147483648;
    const j = s % (i + 1);
    [out[i], out[j]] = [out[j]!, out[i]!];
  }
  return out;
}

testVectors<MergeInput, any>('2-merge', 'merge', (v) => {
  const listId = fromHex(v.input.list);
  const ops = v.input.ops.map((hex, i) => ({ op: decodeOp(fromHex(hex)), hour: v.input.hours?.[i] }));
  const want = v.expect;
  assert.deepEqual(stateOf(readState(listId, ops), want), stateOf(readState(listId, ops), want)); // sanity
  const got = stateOf(readState(listId, ops), want) as any;
  assert.deepEqual(got, {
    tasks: want.tasks,
    ...(want.list !== undefined ? { list: want.list } : {}),
    ...(want.personal !== undefined ? { personal: want.personal } : {}),
    ...(want.ignored_links !== undefined ? { ignored_links: want.ignored_links } : {}),
  });
  if (v.input.log_order === true) return;
  // Every order and repeat of the ops gives the same state.
  const orders = [[...ops].reverse(), ...[1, 2, 3, 4, 5].map((s) => shuffled(ops, s)), [...ops, ...shuffled(ops, 9)]];
  for (const order of orders) assert.deepEqual(stateOf(readState(listId, order), want), got);
});

// ---- sort keys ----

function sortKeyOrError(f: () => string): { key: string } | { error: string } {
  try {
    return { key: f() };
  } catch (e) {
    if (e instanceof SortKeyFailure) return { error: e.reason };
    throw e;
  }
}

testVectors<{ lower: string | null; upper: string | null }, any>('2-merge', 'sort-key-between', (v) => {
  assert.deepEqual(sortKeyOrError(() => keyBetween(v.input.lower, v.input.upper)), v.expect);
});

testVectors<{ lower: string | null; upper: string | null; entropy: number }, any>('2-merge', 'sort-key-jittered', (v) => {
  assert.deepEqual(sortKeyOrError(() => keyBetweenJittered(v.input.lower, v.input.upper, v.input.entropy)), v.expect);
});

testVectors<{ keys: string[] }, { valid: boolean[] }>('2-merge', 'sort-key-valid', (v) => {
  assert.deepEqual(v.input.keys.map(sortKeyValid), v.expect.valid);
});

// ---- recurrence and times ----

interface CompleteInput {
  recurrence: unknown;
  planned_for: JsonWhen | null;
  occurrence: string | null;
  now: string;
  tz: string;
  subtask?: { planned_for: JsonWhen | null; done: boolean };
}

testVectors<CompleteInput, any>('2-merge', 'recurrence-complete', (v) => {
  const i = v.input;
  const subtasks: TickSubtask[] =
    i.subtask === undefined
      ? []
      : [
          {
            state: i.subtask.done ? { type: 'Done', at: { wallMs: 0n, counter: 0, device: new Uint8Array(16) } } : { type: 'Open' },
            recurrence: null,
            plannedFor: i.subtask.planned_for === null ? null : whenFromJson(i.subtask.planned_for),
            deadline: null,
          },
        ];
  const c = completeTask(
    {
      recurrence: recurrenceFromJson(i.recurrence),
      plannedFor: i.planned_for === null ? null : whenFromJson(i.planned_for),
      occurrence: i.occurrence,
    },
    Date.parse(i.now),
    i.tz,
    subtasks,
  );
  if (c.finish) {
    assert.deepEqual({ finish: true }, v.expect);
    return;
  }
  const got: Record<string, unknown> = { occurrence: c.occurrence, planned_for: whenToJson(c.plannedFor) };
  if (i.subtask !== undefined) {
    const w = c.subtasks.find((s) => s.index === 0);
    got['subtask'] = {
      planned_for: whenToJson(w?.plannedFor ?? subtasks[0]!.plannedFor),
      reset: w?.reset ?? false,
    };
  }
  assert.deepEqual(got, v.expect);
});

testVectors<{ when: JsonWhen; tz: string }, { utc: string; local_date: string }>('2-merge', 'when-resolve', (v) => {
  const r = resolveWhen(whenFromJson(v.input.when), v.input.tz);
  assert.equal(new Date(r.utcMs).toISOString().replace('.000Z', 'Z'), v.expect.utc);
  assert.equal(formatDate(r.localDate), v.expect.local_date);
});

// ---- views and judging (no vectors) ----

import { test } from 'node:test';
import { encodeOp } from '../src/ops/index.ts';

const DEV = fromHex('d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0');
const hlcAt = (ms: number) => ({ wallMs: BigInt(ms), counter: 0, device: DEV });
const fw = (name: string, key: number, value: unknown, id?: unknown) =>
  id === undefined ? { kept: false as const, key, name, value } : { kept: false as const, key, name, id, value };
const mk = (kind: number, ms: number, fields: any[], id: Uint8Array | null = null, parent: Uint8Array | null = null): Op =>
  decodeOp(encodeOp({ hlc: hlcAt(ms), kind, id, parent, fields, head: null }, 2));
const tid = (n: number) => new Uint8Array(16).fill(n);

test('list view: open top-level tasks in order with sub-tasks; done tasks newest first', () => {
  const r = new ListReplica(tid(0xa1));
  r.apply(mk(0, 1, [fw('Name', 0, 'L')]));
  r.apply(mk(2, 2, [fw('Title', 0, 'B'), fw('SortKey', 2, 'W')], tid(1)));
  r.apply(mk(2, 3, [fw('Title', 0, 'A'), fw('SortKey', 2, 'V')], tid(2)));
  r.apply(mk(2, 4, [fw('Title', 0, 'sub'), fw('SortKey', 2, 'V')], tid(3), tid(1)));
  r.apply(mk(2, 5, [fw('Title', 0, 'C')], tid(4)));
  r.apply(mk(2, 6, [fw('Title', 0, 'D')], tid(5)));
  r.apply(mk(3, 7, [fw('State', 3, { type: 'Done', at: hlcAt(7) })], tid(4)));
  r.apply(mk(3, 8, [fw('State', 3, { type: 'LetGo', at: hlcAt(8) })], tid(5)));
  const view = r.listView();
  assert.deepEqual(view.map((e) => e.task.title), ['A', 'B']);
  assert.deepEqual(view[1]!.subtasks.map((t) => t.title), ['sub']);
  assert.deepEqual(r.doneTasks().map((e) => e.task.title), ['D', 'C']);
});

test('judging: a viewer writes no tasks; the creator creates the list', () => {
  const owner = fromHex('bbc7c0c0fd87cf26bee1a8da783e68996bfeda061b5b0cb5ed406db0249cf29a');
  const keys = {
    sign: fromHex('ac265a43f012476439ea270ea8e987dda1590120bdb04c91ccaaa4d5651ca852'),
    agree: fromHex('997626500b98b2047067cd10f55ba847f36cc93339210b10903d80b70189675f'),
  };
  const r = new ListReplica(tid(0xa1));
  const ctx = { author: { type: 'Member' as const, user: owner }, creator: owner };
  const created = r.receive(mk(0, 1, [fw('Name', 0, 'L'), fw('Member', 4, { user: owner, keys, role: 'Owner', displayName: null }, owner)]), ctx);
  assert.equal(created.accepted, true);
  assert.equal(r.receive(mk(1, 2, [fw('Member', 4, null, owner)]), ctx).accepted, false); // a list keeps an owner
  const stranger = { author: { type: 'Member' as const, user: new Uint8Array(32).fill(9) } };
  assert.equal(r.receive(mk(2, 3, [fw('Title', 0, 'x')], tid(1)), stranger).accepted, false);
  assert.equal(r.receive(mk(2, 3, [fw('Title', 0, 'x')], tid(1)), ctx).accepted, true);
});

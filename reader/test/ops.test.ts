/**
 * Section 3 (ops): the 3-ops.json vectors.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fromHex, toHex } from '../src/bytes.ts';
import { cbor, rawOf, type CborItem } from '../src/cbor.ts';
import { savedViewOk, type SavedView } from '../src/model/index.ts';
import { decodeOp, encodeOp, extensionNameValid, OpDecodeError, v1Carries } from '../src/ops/index.ts';
import { ListReplica } from '../src/merge/index.ts';
import { normalJson, opFromJson, opToJson, type JsonOp } from './opjson.ts';
import { peekVectors, testVectors } from './vectors.ts';

testVectors<{ op: JsonOp }, { '0x01': string | null; '0x02': string }>('3-ops', 'op-encode', (v) => {
  const op = opFromJson(v.input.op);
  assert.deepEqual(normalJson(opToJson(op)), normalJson(v.input.op), 'the op reads as its JSON');
  const v2 = encodeOp(op, 2);
  assert.equal(toHex(v2), v.expect['0x02']);
  assert.deepEqual(normalJson(opToJson(decodeOp(v2))), normalJson(v.input.op), '0x02 reads back');
  assert.equal(v1Carries(op), v.expect['0x01'] !== null);
  if (v.expect['0x01'] !== null) {
    const v1 = encodeOp(op, 1);
    assert.equal(toHex(v1), v.expect['0x01']);
    assert.deepEqual(normalJson(opToJson(decodeOp(v1))), normalJson(v.input.op), '0x01 reads back');
  } else {
    assert.throws(() => encodeOp(op, 1));
  }
});

testVectors<{ bytes: string }, { op: JsonOp; written: string }>('3-ops', 'op-decode', (v) => {
  const bytes = fromHex(v.input.bytes);
  const op = decodeOp(bytes);
  assert.deepEqual(normalJson(opToJson(op)), normalJson(v.expect.op));
  assert.equal(toHex(encodeOp(op, bytes[0] === 1 ? 1 : 2, { anyLayout: true })), v.expect.written);
});

testVectors<{ bytes: string }, { error: string; version?: number; key?: number }>('3-ops', 'op-refuse', (v) => {
  let refusal: unknown;
  try {
    decodeOp(fromHex(v.input.bytes));
  } catch (e) {
    assert.ok(e instanceof OpDecodeError, `want an OpDecodeError, got ${e}`);
    refusal = e.refusal;
  }
  assert.ok(refusal !== undefined, 'the op was read');
  const r = refusal as { error: string; version?: number; key?: bigint };
  assert.equal(r.error, v.expect.error);
  if (v.expect.version !== undefined) assert.equal(r.version, v.expect.version);
  if (v.expect.key !== undefined) assert.equal(r.key, BigInt(v.expect.key));
});

testVectors<{ names: string[] }, { valid: boolean[] }>('3-ops', 'extension-names', (v) => {
  assert.deepEqual(v.input.names.map(extensionNameValid), v.expect.valid);
});

testVectors<{ before: string[]; op: string }, { permitted: boolean }>('3-ops', 'extension-arrival', (v) => {
  const list = new ListReplica(fromHex('a1a1a1a1a1a141a1a1a1a1a1a1a1a1a1'));
  for (const b of v.input.before) list.apply(decodeOp(fromHex(b)));
  const op = decodeOp(fromHex(v.input.op));
  assert.equal(list.judgeLimits(op) === null, v.expect.permitted);
});

// 3-ops.md §3.5: bytes in `0x01` that aren't one CBOR item in the
// deterministic form don't refuse the op; they are kept as bytes, written
// back unchanged, and count by their length.
test('0x01 values that are not one CBOR item are kept as bytes', () => {
  const hex = peekVectors('3-ops', 'extension-arrival').find((v) => v.name === 'v1-value-not-one-cbor-item-passes')!.input.op as string;
  const op = decodeOp(fromHex(hex));
  const values = op.fields.map((f) => ('value' in f ? f.value : null) as CborItem | null);
  assert.deepEqual(values.map((x) => (x === null ? null : toHex(rawOf(x)))), ['ff', '1801']);
  assert.ok(values.every((x) => x !== null && x.type === 'raw'));
  assert.equal(toHex(encodeOp(op, 1, { anyLayout: true })), `${hex}00`); // and no head
});

test('a saved view with an extension value that is not one CBOR item is ignored', () => {
  const view: SavedView = {
    name: 'Mine',
    sortKey: 'a0',
    lists: [],
    tags: [],
    dates: 0n,
    flaggedOnly: false,
    state: 0n,
    sort: 0n,
    group: 0n,
    extensions: [['example.app/a', cbor.int(1)]],
  };
  assert.ok(savedViewOk(view));
  for (const raw of ['ff', '0102', '1801']) {
    assert.ok(!savedViewOk({ ...view, extensions: [['example.app/a', { type: 'raw', raw: fromHex(raw) }]] }), raw);
  }
});

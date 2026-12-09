/**
 * Ops as the 3-ops.json vectors write them ("An op as JSON", vectors
 * README), and clocks as the 2-merge.json vectors write them. Test-only.
 */

import { fromHex, toHex } from '../src/bytes.ts';
import { cbor, encodeCbor, type CborItem } from '../src/cbor.ts';
import type { Hlc } from '../src/model/types.ts';
import { decodeOp, fieldsOfKind, opName, type Op } from '../src/ops/index.ts';
import { parseDiag, toDiag } from './diag.ts';

export interface JsonHlc {
  wall_ms: number;
  counter: number;
  device: string;
}

export interface JsonField {
  key: number;
  id?: string;
  value: string;
  field?: string;
  kept?: boolean;
}

export interface JsonOp {
  name: string;
  hlc: JsonHlc;
  kind: number;
  id?: string;
  parent?: string;
  fields: JsonField[];
  head: { len: number; hash: string } | null;
  kept?: boolean;
}

export function hlcToJson(h: Hlc): JsonHlc {
  return { wall_ms: Number(h.wallMs), counter: h.counter, device: toHex(h.device) };
}

export function hlcFromJson(j: JsonHlc): Hlc {
  return { wallMs: BigInt(j.wall_ms), counter: j.counter, device: fromHex(j.device) };
}

/** An op in the vectors' JSON form. */
export function opToJson(op: Op): JsonOp {
  const table = fieldsOfKind(op.kind);
  const out: JsonOp = {
    name: opName(op.kind),
    hlc: hlcToJson(op.hlc),
    kind: op.kind,
    fields: op.fields.map((f): JsonField => {
      if (f.kept) {
        const j: JsonField = { key: f.key, value: toDiag(f.value), kept: true };
        if (f.id !== null) j.id = toDiag(f.id);
        return j;
      }
      const spec = table![f.key]!;
      const j: JsonField = { key: f.key, value: toDiag(spec.value.enc(f.value)), field: f.name };
      if (spec.id !== undefined) j.id = toDiag(spec.id.enc(f.id));
      return j;
    }),
    head: op.head === null ? null : { len: Number(op.head.len), hash: toHex(op.head.hash) },
  };
  if (op.id !== null) out.id = op.id instanceof Uint8Array ? `h'${toHex(op.id)}'` : toDiag(op.id);
  if (op.parent !== null) out.parent = toHex(op.parent);
  if (table === null) out.kept = true;
  return out;
}

/** The JSON form with keys in a fixed order and absent optionals dropped, for comparing. */
export function normalJson(j: JsonOp): unknown {
  return {
    name: j.name,
    hlc: j.hlc,
    kind: j.kind,
    id: j.id ?? null,
    parent: j.parent ?? null,
    head: j.head,
    kept: j.kept ?? false,
    fields: j.fields.map((f) => ({
      key: f.key,
      id: f.id ?? null,
      value: f.value,
      field: f.field ?? null,
      kept: f.kept ?? false,
    })),
  };
}

/** The op a JSON form describes: built as `0x02` bytes and read back. */
export function opFromJson(j: JsonOp): Op {
  const entries: [CborItem, CborItem][] = [
    [cbor.int(0), cbor.array([cbor.int(j.hlc.wall_ms), cbor.int(j.hlc.counter), cbor.bytes(fromHex(j.hlc.device))])],
    [cbor.int(1), cbor.int(j.kind)],
  ];
  if (j.id !== undefined) entries.push([cbor.int(2), parseDiag(j.id)]);
  if (j.parent !== undefined) entries.push([cbor.int(3), cbor.bytes(fromHex(j.parent))]);
  entries.push([
    cbor.int(4),
    cbor.array(
      j.fields.map((f) =>
        cbor.array(
          f.id === undefined ? [cbor.int(f.key), parseDiag(f.value)] : [cbor.int(f.key), parseDiag(f.id), parseDiag(f.value)],
        ),
      ),
    ),
  ]);
  if (j.head !== null) entries.push([cbor.int(5), cbor.array([cbor.int(j.head.len), cbor.bytes(fromHex(j.head.hash))])]);
  return decodeOp(new Uint8Array([0x02, ...encodeCbor(cbor.map(entries))]));
}

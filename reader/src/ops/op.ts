/**
 * Ops (3-ops.md): what one holds, and how both encodings are read and
 * written.
 *
 * - {@link decodeOp} reads `0x01` or `0x02` bytes, by their first byte,
 *   and throws {@link OpDecodeError} (`Malformed`, `UnsupportedVersion`,
 *   `Critical`) for anything §3 refuses.
 * - {@link encodeOp} writes an op in either encoding; `0x01` throws
 *   {@link CannotCarry} for what it can't carry (§3.5).
 *
 * Browser-safe: no Node APIs.
 */

import { CodecError, equal } from '../bytes.ts';
import { CborError, cbor, decodeCbor, encodeCbor, rawOf, type CborItem } from '../cbor.ts';
import type { Bytes, Head, Hlc } from '../model/types.ts';
import { PostcardError, Reader, Writer } from '../postcard.ts';
import { ShapeError, NotInV1, cborBytes, pcRead, pcWrite, u64, uuid, type Codec } from './codec.ts';
import { fieldsOfKind, HIGHEST_KIND, type FieldSpec } from './fields.ts';
import { hlc as hlcCodec, UnknownZone } from './shapes.ts';

/** The op kinds of 3-ops.md §3.2. Kinds 6 and up are record kinds. */
export const OP_KIND = {
  CreateList: 0,
  UpdateList: 1,
  CreateTask: 2,
  UpdateTask: 3,
  CreateDocument: 4,
  UpdateDocument: 5,
} as const;

/** The reference's name of an op kind (`Record` for kinds 6 and up). */
export function opName(kind: number): string {
  return (['CreateList', 'UpdateList', 'CreateTask', 'UpdateTask', 'CreateDocument', 'UpdateDocument'][kind] ??
    'Record') as string;
}

/** A field write this reader knows: its key, name, id (if per id) and value. */
export interface KnownField {
  readonly kept: false;
  readonly key: number;
  readonly name: string;
  /** The per-id field's id, undefined for a field a record has once. */
  readonly id?: any;
  readonly value: any;
}

/**
 * A field write kept without being understood (3-ops.md §3.6): its key,
 * its id's and its value's CBOR items, each with the bytes it came as
 * (`rawOf`). Also a `PlannedFor`/`Deadline` in a zone this reader doesn't
 * know (2-merge.md §2.8.5), and every field of a record kind it doesn't
 * know.
 */
export interface KeptField {
  readonly kept: true;
  readonly key: number;
  readonly id: CborItem | null;
  readonly value: CborItem;
}

export type FieldWrite = KnownField | KeptField;

/** One op (3-ops.md §3.2). */
export interface Op {
  readonly hlc: Hlc;
  /** 0 … 2³²−1. */
  readonly kind: number;
  /** Kinds 2–5: the 16-byte id. A record kind: one CBOR item. Kinds 0, 1: null. */
  readonly id: Bytes | CborItem | null;
  /** `CreateTask` only: the task it is born under. */
  readonly parent: Bytes | null;
  readonly fields: readonly FieldWrite[];
  readonly head: Head | null;
}

/** Why an op is refused (3-ops.md §3.4, "What a reader refuses"). */
export type OpRefusal =
  | { readonly error: 'Malformed'; readonly detail: string }
  | { readonly error: 'UnsupportedVersion'; readonly version: number }
  | { readonly error: 'Critical'; readonly key: bigint };

/** An op this reader refuses, whole. */
export class OpDecodeError extends CodecError {
  readonly refusal: OpRefusal;
  constructor(refusal: OpRefusal) {
    super(
      refusal.error,
      refusal.error === 'Malformed'
        ? refusal.detail
        : refusal.error === 'Critical'
          ? `${refusal.key}`
          : `version ${refusal.version}`,
    );
    this.name = 'OpDecodeError';
    this.refusal = refusal;
  }
}

/** `0x01` can't carry this op (3-ops.md §3.5). */
export class CannotCarry extends CodecError {
  constructor(detail: string) {
    super('cannot-carry', detail);
    this.name = 'CannotCarry';
  }
}

function malformed(detail: string): never {
  throw new OpDecodeError({ error: 'Malformed', detail });
}

/** Whether an op's id is a 16-byte id (kinds 2–5), not a record's CBOR item. */
export function idBytes(op: Op): Bytes | null {
  return op.id instanceof Uint8Array ? op.id : null;
}

/** Reads one op from its bytes, by its first byte. Throws {@link OpDecodeError}. */
export function decodeOp(bytes: Uint8Array): Op {
  if (bytes.length === 0) malformed('an op of no bytes');
  const version = bytes[0]!;
  const body = bytes.subarray(1);
  try {
    if (version === 0x01) return decodeV1(body);
    if (version === 0x02) return decodeV2(body);
  } catch (e) {
    if (e instanceof OpDecodeError) throw e;
    if (e instanceof CodecError) malformed(e.message);
    throw e;
  }
  throw new OpDecodeError({ error: 'UnsupportedVersion', version });
}

/**
 * Writes an op in `0x01` or `0x02`. In `0x01` an op it can't carry
 * ({@link v1Carries}) throws {@link CannotCarry}, unless `anyLayout`: then
 * every part is written as the reference reads it in `0x01` (3-ops.md
 * §3.5), as when writing back an op read from `0x01`.
 */
export function encodeOp(op: Op, encoding: 1 | 2, options: { anyLayout?: boolean } = {}): Uint8Array {
  return encoding === 2 ? encodeV2(op) : encodeV1(op, options.anyLayout ?? false);
}

/** Whether `0x01` can carry the op: kinds 0–3, no kept or `0x02`-only fields. */
export function v1Carries(op: Op): boolean {
  const table = fieldsOfKind(op.kind);
  if (op.kind > 3 || table === null) return false;
  return op.fields.every((f) => !f.kept && table[f.key]!.v1);
}

// ---- 0x02 ----

/** Reads a value strictly: it must read as its shape and write back to the same bytes. */
function strict<T>(codec: Codec<T>, item: CborItem): T {
  const v = codec.dec(item);
  if (!equal(encodeCbor(codec.enc(v)), rawOf(item))) throw new ShapeError(`${codec.name} not in its one encoding`);
  return v;
}

function uintKey(item: CborItem, max: bigint, what: string): bigint {
  if (item.type !== 'int' || item.value < 0n || item.value > max) malformed(`${what} isn't a uint up to ${max}`);
  return item.value;
}

const U32_MAX = 0xffff_ffffn;
const U32_MAX_N = 0xffff_ffff;
const U64_MAX = (1n << 64n) - 1n;

function decodeV2(body: Uint8Array): Op {
  let top: CborItem;
  try {
    top = decodeCbor(body, { maxNesting: 32 });
  } catch (e) {
    if (e instanceof CborError) malformed(`not deterministic CBOR: ${e.message}`);
    throw e;
  }
  if (top.type !== 'map') malformed('the op is not a map');
  const keys = new Map<bigint, CborItem>();
  for (const [k, v] of top.entries) keys.set(uintKey(k, U64_MAX, 'an op map key'), v);

  const hlcItem = keys.get(0n);
  const kindItem = keys.get(1n);
  const fieldsItem = keys.get(4n);
  if (hlcItem === undefined || kindItem === undefined || fieldsItem === undefined) malformed('key 0, 1 or 4 missing');
  const hlc = strict(hlcCodec, hlcItem);
  const kind = Number(uintKey(kindItem, U32_MAX, 'the kind'));
  const idItem = keys.get(2n);
  const parentItem = keys.get(3n);
  if (kind <= 1 && (idItem !== undefined || parentItem !== undefined)) malformed('a list op with key 2 or 3');
  if (kind >= 2 && idItem === undefined) malformed('no id (key 2)');
  if (kind >= 3 && parentItem !== undefined) malformed('a parent (key 3) on a kind other than 2');

  let id: Bytes | CborItem | null = null;
  if (idItem !== undefined) id = kind <= HIGHEST_KIND ? strict(uuid, idItem) : idItem;
  const parent = parentItem === undefined ? null : strict(uuid, parentItem);
  const headItem = keys.get(5n);
  let head: Head | null = null;
  if (headItem !== undefined) {
    if (headItem.type !== 'array' || headItem.items.length !== 2) malformed('head is not [len, hash]');
    const len = strict(u64, headItem.items[0]!);
    const hash = headItem.items[1]!;
    if (hash.type !== 'bytes' || hash.value.length !== 32) malformed('head hash is not 32 bytes');
    head = { len, hash: hash.value };
  }

  const table = fieldsOfKind(kind);
  const critItem = keys.get(6n);
  if (critItem !== undefined) {
    if (critItem.type !== 'array') malformed('crit is not an array');
    for (const c of critItem.items) {
      const n = uintKey(c, U64_MAX, 'a crit entry');
      const known = n < 1000n ? table !== null && n < BigInt(table.length) : n - 1000n <= BigInt(HIGHEST_KIND);
      if (!known) throw new OpDecodeError({ error: 'Critical', key: n });
    }
  }

  if (fieldsItem.type !== 'array') malformed('fields (key 4) is not an array');
  const fields = fieldsItem.items.map((e) => readEntry(e, table, kind));
  return { hlc, kind, id, parent, fields, head };
}

function readEntry(entry: CborItem, table: readonly FieldSpec[] | null, kind: number): FieldWrite {
  if (entry.type !== 'array' || entry.items.length < 2 || entry.items.length > 3) {
    malformed('an entry is not of 2 or 3 items');
  }
  const key = Number(uintKey(entry.items[0]!, U32_MAX, 'a field key'));
  const spec = table?.[key];
  const kept = (): KeptField => ({
    kept: true,
    key,
    id: entry.items.length === 3 ? entry.items[1]! : null,
    value: entry.items[entry.items.length - 1]!,
  });
  if (spec === undefined) return kept();
  const perId = spec.id !== undefined;
  if (entry.items.length !== (perId ? 3 : 2)) malformed(`${spec.name} in the wrong form`);
  try {
    const id = perId ? strict(spec.id!, entry.items[1]!) : undefined;
    const value = strict(spec.value, entry.items[entry.items.length - 1]!);
    return perId ? { kept: false, key, name: spec.name, id, value } : { kept: false, key, name: spec.name, value };
  } catch (e) {
    // 2.8.5: a well-formed zoned time in a zone this reader doesn't know is kept.
    if (e instanceof UnknownZone && (kind === 2 || kind === 3) && (key === 4 || key === 5)) return kept();
    if (e instanceof ShapeError) malformed(`${spec.name}: ${e.message}`);
    throw e;
  }
}

function encodeV2(op: Op): Uint8Array {
  const entries: [CborItem, CborItem][] = [
    [cbor.int(0), hlcCodec.enc(op.hlc as any)],
    [cbor.int(1), cbor.int(op.kind)],
  ];
  if (op.id !== null) entries.push([cbor.int(2), op.id instanceof Uint8Array ? cbor.bytes(op.id) : op.id]);
  if (op.parent !== null) entries.push([cbor.int(3), cbor.bytes(op.parent)]);
  const table = fieldsOfKind(op.kind);
  entries.push([cbor.int(4), cbor.array(op.fields.map((f) => writeEntry(f, table)))]);
  if (op.head !== null) entries.push([cbor.int(5), cbor.array([cbor.int(op.head.len), cbor.bytes(op.head.hash)])]);
  return new Uint8Array([0x02, ...encodeCbor(cbor.map(entries))]);
}

function writeEntry(f: FieldWrite, table: readonly FieldSpec[] | null): CborItem {
  if (f.kept) return cbor.array(f.id === null ? [cbor.int(f.key), f.value] : [cbor.int(f.key), f.id, f.value]);
  const spec = table?.[f.key];
  if (spec === undefined || spec.name !== f.name) throw new ShapeError(`no field ${f.key} ${f.name} here`);
  return cbor.array(
    spec.id !== undefined
      ? [cbor.int(f.key), spec.id.enc(f.id), spec.value.enc(f.value)]
      : [cbor.int(f.key), spec.value.enc(f.value)],
  );
}

// ---- 0x01 ----

/** The `0x01` variant of a record kind (`OpKind::Record`, 3-ops.md §3.5). */
const V1_RECORD = 6;

function decodeV1(body: Uint8Array): Op {
  const r = new Reader(body);
  try {
    const hlc = hlcCodec.read!(r);
    const variant = r.variant();
    if (variant > V1_RECORD) malformed(`0x01 kind ${variant}`);
    let kind = variant;
    let id: Bytes | CborItem | null = null;
    let parent: Bytes | null = null;
    let fields: FieldWrite[];
    if (variant === V1_RECORD) {
      // `kind: u32, id: bytes, fields: Vec<RawField>`.
      kind = r.varU32();
      if (kind <= HIGHEST_KIND) malformed(`a 0x01 record of kind ${kind}`);
      id = cborBytes.read!(r);
      fields = r.seq((x) => readV1Raw(x));
    } else {
      const table = fieldsOfKind(kind)!;
      if (kind >= 2) id = r.uuid();
      if (kind === 2) parent = r.option((x) => x.uuid());
      fields = r.seq((x) => readV1Field(x, table));
    }
    // `more`: a head if it parses; anything after it is ignored.
    const head =
      r.attempt((x) => x.option((y): Head => ({ len: y.varU64(), hash: y.fixed(32) }))) ?? null;
    return { hlc, kind, id, parent, fields, head };
  } catch (e) {
    if (e instanceof PostcardError || e instanceof ShapeError || e instanceof NotInV1) malformed(e.message);
    throw e;
  }
}

/** A `RawField` or an `Unknown` field's parts: `key: u32, id: Option<bytes>, value: bytes`. */
function readV1Raw(r: Reader): KeptField {
  const key = r.varU32();
  const id = r.option((x) => cborBytes.read!(x));
  return { kept: true, key, id, value: cborBytes.read!(r) };
}

function writeV1Raw(w: Writer, f: KeptField): void {
  w.varU32(f.key);
  w.option(f.id, (w2, i) => cborBytes.write!(w2, i));
  cborBytes.write!(w, f.value);
}

/**
 * One field in `0x01`: every variant of the table, `0x02`-only ones too,
 * and the `Unknown` variant after the last (3-ops.md §3.5 "What the
 * reference reads anyway"), which is kept under its key whatever it is.
 */
function readV1Field(r: Reader, table: readonly FieldSpec[]): FieldWrite {
  const key = r.variant();
  if (key === table.length) return readV1Raw(r);
  const spec = table[key];
  if (spec === undefined) malformed(`0x01 field variant ${key}`);
  const id = spec.id !== undefined ? pcRead(spec.id, r) : undefined;
  const value = pcRead(spec.v1Value ?? spec.value, r);
  return spec.id !== undefined ? { kept: false, key, name: spec.name, id, value } : { kept: false, key, name: spec.name, value };
}

/**
 * Writes an op in `0x01`. By default only what a writer may write there
 * ({@link v1Carries}); `anyLayout` writes every variant as the reference
 * reads it (to write back an op read from `0x01`).
 */
function encodeV1(op: Op, anyLayout = false): Uint8Array {
  if (!anyLayout && !v1Carries(op)) throw new CannotCarry(`${opName(op.kind)} with fields 0x01 can't carry`);
  const w = new Writer().u8(0x01);
  hlcCodec.write!(w, op.hlc as any);
  const table = fieldsOfKind(op.kind);
  if (table === null) {
    if (op.kind > U32_MAX_N) throw new CannotCarry(`kind ${op.kind}`);
    w.variant(V1_RECORD).varU32(op.kind);
    cborBytes.write!(w, op.id as CborItem);
    w.seq(op.fields, (w2, f) => {
      if (!f.kept) throw new CannotCarry(`a known field in a record of kind ${op.kind}`);
      writeV1Raw(w2, f);
    });
  } else {
    w.variant(op.kind);
    if (op.kind >= 2) w.uuid(idBytes(op)!);
    if (op.kind === 2) w.option(op.parent, (w2, p) => void w2.uuid(p));
    w.seq(op.fields, (w2, f) => {
      if (f.kept) {
        w2.variant(table.length);
        writeV1Raw(w2, f);
        return;
      }
      const spec = table[f.key]!;
      if (spec.name !== f.name) throw new CannotCarry(`field ${f.key}`);
      w2.variant(f.key);
      if (spec.id !== undefined) pcWrite(spec.id, w2, f.id);
      pcWrite(spec.v1Value ?? spec.value, w2, f.value);
    });
  }
  w.option(op.head, (w2, h) => void w2.varU64(h.len).fixed(h.hash, 32));
  return w.finish();
}


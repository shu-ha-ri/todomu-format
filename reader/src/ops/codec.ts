/**
 * Value codecs for ops: one description per type gives its `0x02` CBOR
 * shape (3-ops.md §3.3, "Value shapes") and its `0x01` postcard layout
 * (§3.5). Decoding is strict: a value that isn't exactly in its shape
 * throws {@link ShapeError}; the op decoder turns that into `Malformed`.
 *
 * Browser-safe: no Node APIs.
 */

import { CodecError } from '../bytes.ts';
import { cbor, decodeCbor, rawOf, CborError, type CborItem } from '../cbor.ts';
import type { Reader, Writer } from '../postcard.ts';

/** A value that isn't in the shape its type needs. */
export class ShapeError extends CodecError {
  constructor(detail: string) {
    super('shape', detail);
    this.name = 'ShapeError';
  }
}

/** A value its `0x01` encoding can't carry (a `0x02`-only field). */
export class NotInV1 extends CodecError {
  constructor(detail: string) {
    super('not-in-0x01', detail);
    this.name = 'NotInV1';
  }
}

/** One type's two encodings. `write`/`read` are absent for `0x02`-only types. */
export interface Codec<T> {
  readonly name: string;
  enc(v: T): CborItem;
  dec(item: CborItem): T;
  write?(w: Writer, v: T): void;
  read?(r: Reader): T;
}

function fail(want: string, item: CborItem): never {
  throw new ShapeError(`want ${want}, got ${item.type}`);
}

/** Writes `v` in `0x01`, or throws {@link NotInV1}. */
export function pcWrite<T>(c: Codec<T>, w: Writer, v: T): void {
  if (c.write === undefined) throw new NotInV1(c.name);
  c.write(w, v);
}

/** Reads a `c` from postcard, or throws {@link NotInV1}. */
export function pcRead<T>(c: Codec<T>, r: Reader): T {
  if (c.read === undefined) throw new NotInV1(c.name);
  return c.read(r);
}

export const text: Codec<string> = {
  name: 'text',
  enc: (v) => cbor.text(v),
  dec: (i) => (i.type === 'text' ? i.value : fail('text', i)),
  write: (w, v) => void w.text(v),
  read: (r) => r.text(),
};

export const bool: Codec<boolean> = {
  name: 'bool',
  enc: (v) => cbor.bool(v),
  dec: (i) => (i.type === 'bool' ? i.value : fail('bool', i)),
  write: (w, v) => void w.bool(v),
  read: (r) => r.bool(),
};

function uintDec(i: CborItem, max: bigint, name: string): bigint {
  if (i.type !== 'int') fail(name, i);
  if (i.value < 0n || i.value > max) throw new ShapeError(`${name} out of range: ${i.value}`);
  return i.value;
}

/** A `u8`: one raw byte in postcard. */
export const u8: Codec<number> = {
  name: 'u8',
  enc: (v) => cbor.int(v),
  dec: (i) => Number(uintDec(i, 0xffn, 'u8')),
  write: (w, v) => void w.u8(v),
  read: (r) => r.u8(),
};

/** A `u16`: a varint in postcard. */
export const u16: Codec<number> = {
  name: 'u16',
  enc: (v) => cbor.int(v),
  dec: (i) => Number(uintDec(i, 0xffffn, 'u16')),
  write: (w, v) => void w.varU16(v),
  read: (r) => r.varU16(),
};

/** A `u32`: a varint in postcard. */
export const u32: Codec<number> = {
  name: 'u32',
  enc: (v) => cbor.int(v),
  dec: (i) => Number(uintDec(i, 0xffff_ffffn, 'u32')),
  write: (w, v) => void w.varU32(v),
  read: (r) => r.varU32(),
};

/** A `u64`, as a bigint: a varint in postcard. */
export const u64: Codec<bigint> = {
  name: 'u64',
  enc: (v) => cbor.int(v),
  dec: (i) => uintDec(i, (1n << 64n) - 1n, 'u64'),
  write: (w, v) => void w.varU64(v),
  read: (r) => r.varU64(),
};

/** An `i8`: one byte, two's complement, in postcard. */
export const i8: Codec<number> = {
  name: 'i8',
  enc: (v) => cbor.int(v),
  dec: (i) => {
    if (i.type !== 'int') fail('i8', i);
    if (i.value < -128n || i.value > 127n) throw new ShapeError(`i8 out of range: ${i.value}`);
    return Number(i.value);
  },
  write: (w, v) => void w.i8(v),
  read: (r) => r.i8(),
};

/** A UUID id (16 bytes): a 16-byte bstr; in postcard `10 ‖ 16 bytes`. */
export const uuid: Codec<Uint8Array> = {
  name: 'uuid',
  enc: (v) => cbor.bytes(v),
  dec: (i) => {
    if (i.type !== 'bytes') fail('a 16-byte id', i);
    if (i.value.length !== 16) throw new ShapeError(`id of ${i.value.length} bytes`);
    return i.value;
  },
  write: (w, v) => void w.uuid(v),
  read: (r) => r.uuid(),
};

/** A fixed-size `[u8; n]`: an n-byte bstr; in postcard its bytes, no length. */
export function fixed(n: number): Codec<Uint8Array> {
  return {
    name: `[u8; ${n}]`,
    enc: (v) => {
      if (v.length !== n) throw new ShapeError(`want ${n} bytes, got ${v.length}`);
      return cbor.bytes(v);
    },
    dec: (i) => {
      if (i.type !== 'bytes') fail(`${n} bytes`, i);
      if (i.value.length !== n) throw new ShapeError(`want ${n} bytes, got ${i.value.length}`);
      return i.value;
    },
    write: (w, v) => void w.fixed(v, n),
    read: (r) => r.fixed(n),
  };
}

/** A `Vec<u8>`: a non-empty bstr, or `[]` when empty (never `h''`). */
export const blob: Codec<Uint8Array> = {
  name: 'blob',
  enc: (v) => (v.length === 0 ? cbor.array([]) : cbor.bytes(v)),
  dec: (i) => {
    if (i.type === 'bytes') {
      if (i.value.length === 0) throw new ShapeError("empty bytes written as h''");
      return i.value;
    }
    if (i.type === 'array') {
      if (i.items.length !== 0) throw new ShapeError('bytes written as a non-empty array');
      return new Uint8Array(0);
    }
    return fail('bytes', i);
  },
  write: (w, v) => void w.bytes(v),
  read: (r) => r.bytes(),
};

/** An `Option<T>`: `null`, or the value itself. */
export function option<T>(c: Codec<T>): Codec<T | null> {
  return {
    name: `Option<${c.name}>`,
    enc: (v) => (v === null ? cbor.null() : c.enc(v)),
    dec: (i) => (i.type === 'null' ? null : c.dec(i)),
    ...(c.write && c.read
      ? {
          write: (w: Writer, v: T | null) => void w.option(v, (w2, x) => c.write!(w2, x)),
          read: (r: Reader) => r.option((r2) => c.read!(r2)),
        }
      : {}),
  };
}

/** A `Vec<T>`: an array. */
export function vec<T>(c: Codec<T>): Codec<T[]> {
  return {
    name: `Vec<${c.name}>`,
    enc: (v) => cbor.array(v.map((x) => c.enc(x))),
    dec: (i) => (i.type === 'array' ? i.items.map((x) => c.dec(x)) : fail('an array', i)),
    ...(c.write && c.read
      ? {
          write: (w: Writer, v: T[]) => void w.seq(v, (w2, x) => c.write!(w2, x)),
          read: (r: Reader) => r.seq((r2) => c.read!(r2)),
        }
      : {}),
  };
}

type Fields = readonly (readonly [string, Codec<any>])[];

/** A struct: an array of its fields in order; in postcard, the fields in order. */
export function struct<T>(name: string, fields: Fields): Codec<T> {
  const v1 = fields.every(([, c]) => c.write && c.read);
  return {
    name,
    enc: (v) => cbor.array(fields.map(([k, c]) => c.enc((v as any)[k]))),
    dec: (i) => {
      if (i.type !== 'array') fail(`${name} (an array)`, i);
      if (i.items.length !== fields.length) {
        throw new ShapeError(`${name}: want ${fields.length} items, got ${i.items.length}`);
      }
      const out: Record<string, unknown> = {};
      fields.forEach(([k, c], n) => (out[k] = c.dec(i.items[n]!)));
      return out as T;
    },
    ...(v1
      ? {
          write: (w: Writer, v: T) => {
            for (const [k, c] of fields) c.write!(w, (v as any)[k]);
          },
          read: (r: Reader) => {
            const out: Record<string, unknown> = {};
            for (const [k, c] of fields) out[k] = c.read!(r);
            return out as T;
          },
        }
      : {}),
  };
}

/** One variant of an enum: its name and the fields it holds (none: a bare number). */
export interface Variant {
  readonly name: string;
  readonly fields: Fields;
}

/**
 * An enum whose value is `{type: name, ...fields}`. In CBOR a variant
 * that holds nothing is its bare number, one that holds something
 * `[number, …fields]`; in postcard its index (a varint) and its fields.
 */
export function enumOf<T extends { type: string }>(name: string, variants: readonly Variant[]): Codec<T> {
  const byName = new Map(variants.map((v, n) => [v.name, n] as const));
  const v1 = variants.every((v) => v.fields.every(([, c]) => c.write && c.read));
  return {
    name,
    enc: (v) => {
      const n = byName.get(v.type);
      if (n === undefined) throw new ShapeError(`${name}: no variant ${v.type}`);
      const fields = variants[n]!.fields;
      if (fields.length === 0) return cbor.int(n);
      return cbor.array([cbor.int(n), ...fields.map(([k, c]) => c.enc((v as any)[k]))]);
    },
    dec: (i) => {
      let n: bigint;
      let items: readonly CborItem[] = [];
      let bare: boolean;
      if (i.type === 'int') {
        n = i.value;
        bare = true;
      } else if (i.type === 'array' && i.items.length > 0 && i.items[0]!.type === 'int') {
        n = (i.items[0] as { value: bigint }).value;
        items = i.items.slice(1);
        bare = false;
      } else {
        return fail(`${name} (a number or [number, …])`, i);
      }
      if (n < 0n || n >= BigInt(variants.length)) throw new ShapeError(`${name}: no variant ${n}`);
      const variant = variants[Number(n)]!;
      if (bare !== (variant.fields.length === 0)) throw new ShapeError(`${name}::${variant.name} in the wrong form`);
      if (items.length !== variant.fields.length) throw new ShapeError(`${name}::${variant.name}: wrong item count`);
      const out: Record<string, unknown> = { type: variant.name };
      variant.fields.forEach(([k, c], j) => (out[k] = c.dec(items[j]!)));
      return out as T;
    },
    ...(v1
      ? {
          write: (w: Writer, v: T) => {
            const n = byName.get(v.type);
            if (n === undefined) throw new ShapeError(`${name}: no variant ${v.type}`);
            w.variant(n);
            for (const [k, c] of variants[n]!.fields) c.write!(w, (v as any)[k]);
          },
          read: (r: Reader) => {
            const n = r.variant();
            const variant = variants[n];
            if (variant === undefined) throw new ShapeError(`${name}: no variant ${n}`);
            const out: Record<string, unknown> = { type: variant.name };
            for (const [k, c] of variant.fields) out[k] = c.read!(r);
            return out as T;
          },
        }
      : {}),
  };
}

/** An enum of variants that hold nothing, as its variant names. */
export function unitEnum<T extends string>(name: string, names: readonly T[]): Codec<T> {
  const inner = enumOf<{ type: T }>(
    name,
    names.map((n) => ({ name: n, fields: [] })),
  );
  return {
    name,
    enc: (v) => inner.enc({ type: v }),
    dec: (i) => inner.dec(i).type,
    write: (w, v) => inner.write!(w, { type: v }),
    read: (r) => inner.read!(r).type,
  };
}

/** A text that must also pass `check` (a date, a sort key…). */
export function checkedText(name: string, check: (s: string) => boolean): Codec<string> {
  const ok = (s: string): string => {
    if (!check(s)) throw new ShapeError(`not a ${name}: ${JSON.stringify(s.slice(0, 40))}`);
    return s;
  };
  return {
    name,
    enc: (v) => cbor.text(v),
    dec: (i) => ok(text.dec(i)),
    write: (w, v) => void w.text(v),
    read: (r) => ok(r.text()),
  };
}

/** Any one CBOR item, kept as it came (`0x02` only). */
export const anyItem: Codec<CborItem> = {
  name: 'any',
  enc: (v) => v,
  dec: (i) => i,
};

/** `{* tstr => any}`, as `[name, item]` pairs in the map's order (`0x02` only). */
export const textMap: Codec<(readonly [string, CborItem])[]> = {
  name: 'map',
  enc: (v) => cbor.map(v.map(([k, x]) => [cbor.text(k), x] as const)),
  dec: (i) => {
    if (i.type !== 'map') fail('a map', i);
    return i.entries.map(([k, x]) => [text.dec(k), x] as const);
  },
  // 3-ops.md §3.5 "What the reference reads anyway": a varint count, then
  // each name as a text and its value as bytes; a name twice keeps its last value.
  write: (w, v) => void w.seq(v, (w2, [k, x]) => void w2.text(k).bytes(rawOf(x))),
  read: (r) => {
    const out = new Map<string, CborItem>();
    for (const [k, x] of r.seq((r2) => [r2.text(), cborBytes.read!(r2)] as const)) out.set(k, x);
    return [...out];
  },
};

/**
 * One CBOR item carried in `0x01` as a postcard byte string (3-ops.md
 * §3.5 "What the reference reads anyway"). Bytes that aren't one item in
 * the deterministic form don't refuse the op: they are kept as they came,
 * as a `raw` item, and written back unchanged.
 *
 * GAP: G7.6. Whether §3.3's nesting limit applies inside the byte string
 * isn't said; here it does (32 deep from the value), deeper is `raw`.
 */
export const cborBytes: Codec<CborItem> = {
  name: 'bytes (CBOR)',
  enc: (v) => v,
  dec: (i) => i,
  write: (w, v) => void w.bytes(rawOf(v)),
  read: (r) => {
    const b = r.bytes();
    try {
      return decodeCbor(b, { maxNesting: 32 });
    } catch (e) {
      if (e instanceof CborError) return { type: 'raw', raw: b };
      throw e;
    }
  },
};

/** A codec with no `0x01` form, whatever its parts. */
export function v2Only<T>(c: Codec<T>): Codec<T> {
  return { name: c.name, enc: c.enc, dec: c.dec };
}

/**
 * CBOR (RFC 8949) in the core deterministic form (§4.2.1), within what
 * section 3 (docs/spec/3-ops.md §3.3) lets ops use. The decoder refuses,
 * with a {@link CborError}, anything but:
 *
 * - integers (major types 0 and 1), byte strings, texts, arrays, maps,
 *   and the simple values `false`, `true`, `null`;
 * - integers, lengths and map sizes in their shortest form;
 * - definite lengths only;
 * - map keys unique, in increasing bytewise order of their encodings;
 * - text that is valid UTF-8;
 * - no tags, no floats, no other simple values (`undefined` included);
 * - items nested inside at most 32 arrays and maps (configurable);
 * - exactly one item, with no bytes after it.
 *
 * Because only the deterministic form is accepted, every decoded value has
 * exactly one encoding: encoding a decoded item gives back its input
 * bytes. Each decoded item also carries `raw`, the exact bytes it was read
 * from, for the places section 3 keeps bytes as they came (unknown
 * fields, record ids, extension values and their sizes).
 *
 * Browser-safe: no Node APIs.
 */

import { CodecError, compare, concat, equal, fromUtf8, utf8 } from './bytes.ts';

/** Why a CBOR read (or write) failed. */
export type CborReason =
  | 'eof' // ran out of bytes inside an item
  | 'trailing-bytes' // bytes after the one item
  | 'not-shortest' // an integer, length or map size not in its shortest form
  | 'indefinite-length' // additional info 31 (indefinite length, or a stray break)
  | 'reserved' // additional info 28–30
  | 'tag' // major type 6
  | 'float' // a half, single or double float
  | 'simple' // a simple value other than false, true, null
  | 'bad-utf8' // a text that isn't UTF-8
  | 'unsorted-keys' // map keys not in increasing order of their encodings
  | 'duplicate-key' // a map key twice
  | 'too-deep' // an item inside more than the allowed arrays and maps
  | 'shape' // an item isn't of the type or size the caller expected
  | 'out-of-range'; // a writer was given a value CBOR can't hold

/** A CBOR decoding (or encoding, or shape) error. */
export class CborError extends CodecError {
  override readonly reason: CborReason;

  constructor(reason: CborReason, detail?: string) {
    super(reason, detail);
    this.name = 'CborError';
    this.reason = reason;
  }
}

/**
 * One CBOR data item. `raw` is set on decoded items: the exact bytes the
 * item was read from (a view into the decoder's input, not a copy).
 * Items built in code have no `raw`; the encoder never looks at it,
 * except for `type: 'raw'`: bytes that aren't one item in the
 * deterministic form, kept as they came where `0x01` carries "one CBOR
 * item" as a byte string (3-ops.md §3.5); never decoded, written back as
 * they are.
 */
export type CborItem =
  | { readonly type: 'int'; readonly value: bigint; readonly raw?: Uint8Array }
  | { readonly type: 'bytes'; readonly value: Uint8Array; readonly raw?: Uint8Array }
  | { readonly type: 'text'; readonly value: string; readonly raw?: Uint8Array }
  | { readonly type: 'array'; readonly items: readonly CborItem[]; readonly raw?: Uint8Array }
  | { readonly type: 'map'; readonly entries: readonly CborEntry[]; readonly raw?: Uint8Array }
  | { readonly type: 'bool'; readonly value: boolean; readonly raw?: Uint8Array }
  | { readonly type: 'null'; readonly raw?: Uint8Array }
  | { readonly type: 'raw'; readonly raw: Uint8Array };

/** One key/value pair of a map. */
export type CborEntry = readonly [key: CborItem, value: CborItem];

/** The largest CBOR unsigned integer, 2⁶⁴−1. */
export const CBOR_UINT_MAX = (1n << 64n) - 1n;
/** The smallest CBOR negative integer, −2⁶⁴. */
export const CBOR_INT_MIN = -(1n << 64n);

/** Options for {@link decodeCbor}. */
export interface CborDecodeOptions {
  /**
   * How many arrays and maps an item may sit inside: 32 for ops (§3.3),
   * counting the op's own map. The top-level item sits inside none.
   */
  maxNesting?: number;
}

/**
 * Decodes exactly one deterministic CBOR item filling all of `bytes`.
 * Throws {@link CborError} on anything outside the rules above.
 */
export function decodeCbor(bytes: Uint8Array, options: CborDecodeOptions = {}): CborItem {
  const d = new Decoder(bytes, options.maxNesting ?? 32);
  const item = d.item(0);
  if (d.pos !== bytes.length) throw new CborError('trailing-bytes', `${bytes.length - d.pos} left`);
  return item;
}

class Decoder {
  readonly input: Uint8Array;
  readonly maxNesting: number;
  pos = 0;

  constructor(input: Uint8Array, maxNesting: number) {
    this.input = input;
    this.maxNesting = maxNesting;
  }

  item(depth: number): CborItem {
    if (depth > this.maxNesting) throw new CborError('too-deep', `inside ${depth}`);
    const start = this.pos;
    const initial = this.byte();
    const major = initial >> 5;
    const info = initial & 0x1f;

    if (major === 7) {
      this.pos = start + 1;
      const raw = this.input.subarray(start, this.pos);
      switch (info) {
        case 20:
          return { type: 'bool', value: false, raw };
        case 21:
          return { type: 'bool', value: true, raw };
        case 22:
          return { type: 'null', raw };
        case 25:
        case 26:
        case 27:
          throw new CborError('float');
        case 28:
        case 29:
        case 30:
          throw new CborError('reserved');
        case 31:
          throw new CborError('indefinite-length', 'stray break');
        default:
          throw new CborError('simple', `simple value info ${info}`);
      }
    }
    if (major === 6) throw new CborError('tag');

    const arg = this.argument(info);
    // Integers take the whole CBOR range, −2⁶⁴…2⁶⁴−1, also in items kept
    // without being understood (3-ops.md §3.3).
    switch (major) {
      case 0:
        return { type: 'int', value: arg, raw: this.input.subarray(start, this.pos) };
      case 1:
        return { type: 'int', value: -1n - arg, raw: this.input.subarray(start, this.pos) };
      case 2: {
        const value = this.take(arg).slice();
        return { type: 'bytes', value, raw: this.input.subarray(start, this.pos) };
      }
      case 3: {
        const body = this.take(arg);
        let value: string;
        try {
          value = fromUtf8(body);
        } catch {
          throw new CborError('bad-utf8');
        }
        return { type: 'text', value, raw: this.input.subarray(start, this.pos) };
      }
      case 4: {
        // Each item takes at least one byte; a count past the input is eof.
        if (arg > BigInt(this.input.length - this.pos)) throw new CborError('eof', 'array count');
        const items: CborItem[] = [];
        for (let i = 0n; i < arg; i++) items.push(this.item(depth + 1));
        return { type: 'array', items, raw: this.input.subarray(start, this.pos) };
      }
      default: {
        // major 5, a map
        if (arg * 2n > BigInt(this.input.length - this.pos)) throw new CborError('eof', 'map size');
        const entries: CborEntry[] = [];
        let previous: Uint8Array | undefined;
        for (let i = 0n; i < arg; i++) {
          const key = this.item(depth + 1);
          const keyRaw = key.raw!;
          if (previous !== undefined) {
            const order = compare(previous, keyRaw);
            if (order === 0) throw new CborError('duplicate-key');
            if (order > 0) throw new CborError('unsorted-keys');
          }
          previous = keyRaw;
          const value = this.item(depth + 1);
          entries.push([key, value]);
        }
        return { type: 'map', entries, raw: this.input.subarray(start, this.pos) };
      }
    }
  }

  /** The argument of a head, refusing indefinite, reserved and long forms. */
  argument(info: number): bigint {
    if (info < 24) return BigInt(info);
    if (info === 31) throw new CborError('indefinite-length');
    if (info > 27) throw new CborError('reserved');
    const size = 1 << (info - 24); // 1, 2, 4, 8 bytes
    const body = this.take(BigInt(size));
    let value = 0n;
    for (const b of body) value = (value << 8n) | BigInt(b);
    const min = size === 1 ? 24n : 1n << BigInt(4 * size); // 24, 2^8, 2^16, 2^32
    if (value < min) throw new CborError('not-shortest', `${value} in ${size} bytes`);
    return value;
  }

  byte(): number {
    if (this.pos >= this.input.length) throw new CborError('eof');
    return this.input[this.pos++]!;
  }

  take(n: bigint): Uint8Array {
    if (n > BigInt(this.input.length - this.pos)) throw new CborError('eof', `${n} bytes`);
    const out = this.input.subarray(this.pos, this.pos + Number(n));
    this.pos += Number(n);
    return out;
  }
}

/**
 * Encodes `item` in the deterministic form: shortest heads, definite
 * lengths, map entries sorted by their encoded keys. A duplicate map key
 * throws `duplicate-key`; an integer outside −2⁶⁴…2⁶⁴−1, `out-of-range`.
 */
export function encodeCbor(item: CborItem): Uint8Array {
  const out: Uint8Array[] = [];
  encodeInto(item, out);
  return concat(...out);
}

function encodeInto(item: CborItem, out: Uint8Array[]): void {
  switch (item.type) {
    case 'int':
      if (item.value > CBOR_UINT_MAX || item.value < CBOR_INT_MIN) {
        throw new CborError('out-of-range', `${item.value}`);
      }
      out.push(item.value >= 0n ? head(0, item.value) : head(1, -1n - item.value));
      return;
    case 'bytes':
      out.push(head(2, BigInt(item.value.length)), item.value.slice());
      return;
    case 'text': {
      let body: Uint8Array;
      try {
        body = utf8(item.value);
      } catch {
        throw new CborError('bad-utf8', 'lone surrogate');
      }
      out.push(head(3, BigInt(body.length)), body);
      return;
    }
    case 'array':
      out.push(head(4, BigInt(item.items.length)));
      for (const x of item.items) encodeInto(x, out);
      return;
    case 'map': {
      const pairs = item.entries.map(([k, v]) => [encodeCbor(k), v] as const);
      pairs.sort((a, b) => compare(a[0], b[0]));
      for (let i = 1; i < pairs.length; i++) {
        if (equal(pairs[i - 1]![0], pairs[i]![0])) throw new CborError('duplicate-key');
      }
      out.push(head(5, BigInt(pairs.length)));
      for (const [k, v] of pairs) {
        out.push(k);
        encodeInto(v, out);
      }
      return;
    }
    case 'bool':
      out.push(Uint8Array.of(item.value ? 0xf5 : 0xf4));
      return;
    case 'null':
      out.push(Uint8Array.of(0xf6));
      return;
    case 'raw':
      out.push(item.raw.slice());
      return;
  }
}

/** A head: major type and argument, in the shortest form. */
function head(major: number, arg: bigint): Uint8Array {
  const m = major << 5;
  if (arg < 24n) return Uint8Array.of(m | Number(arg));
  if (arg < 0x100n) return Uint8Array.of(m | 24, Number(arg));
  if (arg < 0x1_0000n) return Uint8Array.of(m | 25, Number(arg >> 8n), Number(arg & 0xffn));
  const size = arg < 0x1_0000_0000n ? 4 : 8;
  const out = new Uint8Array(1 + size);
  out[0] = m | (size === 4 ? 26 : 27);
  for (let i = size; i >= 1; i--) {
    out[i] = Number(arg & 0xffn);
    arg >>= 8n;
  }
  return out;
}

/** Builders for items to encode. */
export const cbor = {
  /** An integer (major type 0 or 1 by its sign). */
  int(n: bigint | number): CborItem {
    if (typeof n === 'number' && !Number.isSafeInteger(n)) throw new CborError('out-of-range', `${n}`);
    return { type: 'int', value: BigInt(n) };
  },
  bytes(value: Uint8Array): CborItem {
    return { type: 'bytes', value };
  },
  text(value: string): CborItem {
    return { type: 'text', value };
  },
  array(items: readonly CborItem[]): CborItem {
    return { type: 'array', items };
  },
  /** A map; the encoder sorts the entries, so their order here is free. */
  map(entries: readonly CborEntry[]): CborItem {
    return { type: 'map', entries };
  },
  bool(value: boolean): CborItem {
    return { type: 'bool', value };
  },
  null(): CborItem {
    return { type: 'null' };
  },
} as const;

// ---- Reading items of an expected shape. Each throws CborError("shape"). ----

/** The integer, as a bigint. */
export function asInt(item: CborItem): bigint {
  if (item.type !== 'int') throw new CborError('shape', `want an integer, got ${item.type}`);
  return item.value;
}

/** An unsigned integer of at most `max`, as a bigint (major type 0). */
export function asUintBig(item: CborItem, max: bigint = CBOR_UINT_MAX): bigint {
  const v = asInt(item);
  if (v < 0n || v > max) throw new CborError('shape', `want a uint up to ${max}, got ${v}`);
  return v;
}

/** An unsigned integer of at most `max` (≤ 2⁵³−1), as a number. */
export function asUint(item: CborItem, max: number = Number.MAX_SAFE_INTEGER): number {
  return Number(asUintBig(item, BigInt(max)));
}

/** A byte string, of exactly `length` bytes if given. */
export function asBytes(item: CborItem, length?: number): Uint8Array {
  if (item.type !== 'bytes') throw new CborError('shape', `want bytes, got ${item.type}`);
  if (length !== undefined && item.value.length !== length) {
    throw new CborError('shape', `want ${length} bytes, got ${item.value.length}`);
  }
  return item.value;
}

/** A text. */
export function asText(item: CborItem): string {
  if (item.type !== 'text') throw new CborError('shape', `want text, got ${item.type}`);
  return item.value;
}

/** An array's items, exactly `length` of them if given. */
export function asArray(item: CborItem, length?: number): readonly CborItem[] {
  if (item.type !== 'array') throw new CborError('shape', `want an array, got ${item.type}`);
  if (length !== undefined && item.items.length !== length) {
    throw new CborError('shape', `want ${length} items, got ${item.items.length}`);
  }
  return item.items;
}

/** A map's entries, in their (sorted) order. */
export function asMap(item: CborItem): readonly CborEntry[] {
  if (item.type !== 'map') throw new CborError('shape', `want a map, got ${item.type}`);
  return item.entries;
}

/** `false` or `true`. */
export function asBool(item: CborItem): boolean {
  if (item.type !== 'bool') throw new CborError('shape', `want a bool, got ${item.type}`);
  return item.value;
}

/** Whether the item is `null`. */
export function isNull(item: CborItem): boolean {
  return item.type === 'null';
}

/** The item's bytes: `raw` if it was decoded, else its encoding. */
export function rawOf(item: CborItem): Uint8Array {
  return item.raw ?? encodeCbor(item);
}

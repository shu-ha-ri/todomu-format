/**
 * Byte helpers shared by every section: hex, concatenation, comparison,
 * big-endian fixed-width integers and strict UTF-8.
 *
 * Browser-safe: Uint8Array, DataView, TextEncoder/TextDecoder only.
 */

/**
 * Base class of every decoding error in this reader. `reason` is a short,
 * stable code (e.g. `"eof"`, `"bad-utf8"`); the message adds detail.
 */
export class CodecError extends Error {
  readonly reason: string;

  constructor(reason: string, detail?: string) {
    super(detail === undefined ? reason : `${reason}: ${detail}`);
    this.name = 'CodecError';
    this.reason = reason;
  }
}

const HEX = '0123456789abcdef';

/** Lower-case hex of `bytes`. */
export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += HEX[b >> 4]! + HEX[b & 15]!;
  return out;
}

/** Bytes of a hex string (either case). Throws `CodecError("bad-hex")`. */
export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new CodecError('bad-hex', 'odd length');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi = hexDigit(hex.charCodeAt(2 * i));
    const lo = hexDigit(hex.charCodeAt(2 * i + 1));
    if (hi < 0 || lo < 0) throw new CodecError('bad-hex', `at ${2 * i}`);
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function hexDigit(c: number): number {
  if (c >= 48 && c <= 57) return c - 48; // 0-9
  if (c >= 97 && c <= 102) return c - 87; // a-f
  if (c >= 65 && c <= 70) return c - 55; // A-F
  return -1;
}

/** `a ‖ b ‖ …` as one new array. */
export function concat(...parts: readonly Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Whether `a` and `b` hold the same bytes. Not constant-time. */
export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Bytewise lexicographic order: negative if `a < b`, 0 if equal, positive
 * if `a > b`. A proper prefix sorts first.
 */
export function compare(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = a[i]! - b[i]!;
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

const U32_MAX = 0xffff_ffff;
const U64_MAX = (1n << 64n) - 1n;

/** 4 bytes, big-endian. */
export function u32be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > U32_MAX) throw new RangeError(`not a u32: ${n}`);
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}

/** 8 bytes, big-endian. */
export function u64be(n: bigint | number): Uint8Array {
  const v = BigInt(n);
  if (v < 0n || v > U64_MAX) throw new RangeError(`not a u64: ${n}`);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, false);
  return out;
}

/** The big-endian u32 at `offset`. Throws `CodecError("eof")` if short. */
export function readU32be(bytes: Uint8Array, offset = 0): number {
  if (offset < 0 || offset + 4 > bytes.length) throw new CodecError('eof', 'u32');
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(offset, false);
}

/** The big-endian u64 at `offset`. Throws `CodecError("eof")` if short. */
export function readU64be(bytes: Uint8Array, offset = 0): bigint {
  if (offset < 0 || offset + 8 > bytes.length) throw new CodecError('eof', 'u64');
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(offset, false);
}

const encoder = new TextEncoder();
// fatal: invalid UTF-8 throws. ignoreBOM: a leading U+FEFF is kept as a
// character, not silently dropped, so text round-trips byte for byte.
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * UTF-8 bytes of `text`. A string with a lone surrogate has no UTF-8 form
 * and throws `CodecError("bad-utf8")` (rather than becoming U+FFFD).
 */
export function utf8(text: string): Uint8Array {
  if (!text.isWellFormed()) throw new CodecError('bad-utf8', 'lone surrogate');
  return encoder.encode(text);
}

/** Strict UTF-8 decoding. Throws `CodecError("bad-utf8")`. */
export function fromUtf8(bytes: Uint8Array): string {
  try {
    return decoder.decode(bytes);
  } catch {
    throw new CodecError('bad-utf8');
  }
}

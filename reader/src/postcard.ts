/**
 * Postcard 1.x, as the spec's README "Conventions → Postcard" describes it.
 *
 * - `u8`/`i8`: one byte (`i8` two's complement).
 * - `bool`: `00` or `01`; anything else is an error.
 * - Wider integers: LEB128 varints (signed ones zig-zagged). Writers write
 *   the shortest form; readers accept longer forms up to the type's limit
 *   (3 bytes for u16, 5 for u32 and enum indexes, 10 for u64) and refuse a
 *   longer varint or a last byte holding more bits than the type has.
 * - Sequences, byte strings and texts: a count (a `usize` varint), then
 *   the items. Text must be UTF-8.
 * - Fixed-size arrays: their items, no count.
 * - UUID: a byte string of exactly 16 bytes (`10` ‖ 16 bytes).
 * - `Option`: `00`, or `01` and the value.
 * - Enum: its variant index (a u32 varint), then the variant's fields.
 *
 * Since a value can be written more than one way, re-encoding what was
 * read need not give the same bytes: keep the input where bytes matter.
 *
 * Browser-safe: no Node APIs.
 */

import { CodecError, concat, fromUtf8, utf8 } from './bytes.ts';

/** Why a postcard read (or write) failed. */
export type PostcardReason =
  | 'eof' // ran out of bytes (or a count larger than the bytes left)
  | 'varint-too-long' // more bytes than the type's limit
  | 'varint-overflow' // the last byte holds more bits than the type has
  | 'bad-bool' // a bool byte other than 00/01
  | 'bad-option' // an Option tag other than 00/01
  | 'bad-utf8' // a text that isn't UTF-8
  | 'bad-uuid' // a UUID whose length isn't 16
  | 'trailing-bytes' // bytes left where the value should have ended
  | 'out-of-range'; // a writer was given a value its type can't hold

/** A postcard decoding (or encoding) error. */
export class PostcardError extends CodecError {
  override readonly reason: PostcardReason;

  constructor(reason: PostcardReason, detail?: string) {
    super(reason, detail);
    this.name = 'PostcardError';
    this.reason = reason;
  }
}

/** Options for a {@link Reader}. */
export interface ReaderOptions {
  /**
   * Varint limit, in bytes, of a count (of a sequence, byte string or
   * text). A reader MUST read up to 5 and SHOULD refuse longer (README,
   * Conventions → Postcard; Known issues): 5 by default. 10 reads as
   * Todomu's native apps do.
   */
  countBytes?: 5 | 10;
}

const U64_MAX = (1n << 64n) - 1n;

/**
 * A cursor over postcard bytes. Each method reads one value and advances.
 * Errors are {@link PostcardError}; on an error the cursor's position is
 * unspecified (use {@link Reader.attempt} to try and roll back).
 */
export class Reader {
  /** The bytes being read. */
  readonly input: Uint8Array;
  #pos: number;
  readonly #countBytes: 5 | 10;

  constructor(input: Uint8Array, options: ReaderOptions = {}) {
    this.input = input;
    this.#pos = 0;
    this.#countBytes = options.countBytes ?? 5;
  }

  /** How many bytes have been read. */
  get offset(): number {
    return this.#pos;
  }

  /** How many bytes are left. */
  get remaining(): number {
    return this.input.length - this.#pos;
  }

  /** One raw byte. */
  u8(): number {
    if (this.#pos >= this.input.length) throw new PostcardError('eof', 'u8');
    return this.input[this.#pos++]!;
  }

  /** One byte, two's complement. */
  i8(): number {
    const b = this.u8();
    return b >= 0x80 ? b - 0x100 : b;
  }

  /** `00` → false, `01` → true, else `bad-bool`. */
  bool(): boolean {
    const b = this.u8();
    if (b === 0) return false;
    if (b === 1) return true;
    throw new PostcardError('bad-bool', `0x${b.toString(16)}`);
  }

  /** A u16 varint (at most 3 bytes). */
  varU16(): number {
    return Number(this.#varint(3, 16));
  }

  /** A u32 varint (at most 5 bytes). */
  varU32(): number {
    return Number(this.#varint(5, 32));
  }

  /** A u64 varint (at most 10 bytes), as a bigint. */
  varU64(): bigint {
    return this.#varint(10, 64);
  }

  /** A zig-zagged i16 varint. */
  varI16(): number {
    return Number(unzigzag(this.#varint(3, 16)));
  }

  /** A zig-zagged i32 varint. */
  varI32(): number {
    return Number(unzigzag(this.#varint(5, 32)));
  }

  /** A zig-zagged i64 varint, as a bigint. */
  varI64(): bigint {
    return unzigzag(this.#varint(10, 64));
  }

  /**
   * An enum's variant index (a u32 varint). Which indexes are known is the
   * caller's business: an unknown one is an error the caller raises.
   */
  variant(): number {
    return this.varU32();
  }

  /**
   * A count of a sequence, byte string or text: a `usize` varint (see
   * {@link ReaderOptions.countBytes}). A count larger than the bytes left
   * is `eof`: every item in this format takes at least one byte.
   */
  count(): number {
    const n = this.#varint(this.#countBytes, this.#countBytes === 10 ? 64 : 32);
    if (n > BigInt(this.remaining)) throw new PostcardError('eof', `count ${n} > ${this.remaining} bytes left`);
    return Number(n);
  }

  /** Exactly `n` raw bytes (a fixed-size array such as `[u8; 32]`). A copy. */
  fixed(n: number): Uint8Array {
    if (n > this.remaining) throw new PostcardError('eof', `fixed ${n}`);
    const out = this.input.slice(this.#pos, this.#pos + n);
    this.#pos += n;
    return out;
  }

  /** A byte string: count, then bytes. A copy. */
  bytes(): Uint8Array {
    return this.fixed(this.count());
  }

  /** A text: count, then UTF-8 bytes. */
  text(): string {
    const raw = this.bytes();
    try {
      return fromUtf8(raw);
    } catch {
      throw new PostcardError('bad-utf8');
    }
  }

  /**
   * A UUID: a byte string of exactly 16 bytes. Returns the 16 bytes.
   *
   * The length is a count like any other (README, Conventions → Postcard):
   * `90 00` is read, `10` written.
   */
  uuid(): Uint8Array {
    const n = this.count();
    if (n !== 16) throw new PostcardError('bad-uuid', `length ${n}`);
    return this.fixed(16);
  }

  /** An `Option`: `00` → null, `01` → `read(this)`, else `bad-option`. */
  option<T>(read: (r: Reader) => T): T | null {
    const tag = this.u8();
    if (tag === 0) return null;
    if (tag === 1) return read(this);
    throw new PostcardError('bad-option', `0x${tag.toString(16)}`);
  }

  /** A sequence: a count, then `read(this)` that many times. */
  seq<T>(read: (r: Reader) => T): T[] {
    const n = this.count();
    const out: T[] = [];
    for (let i = 0; i < n; i++) out.push(read(this));
    return out;
  }

  /** Every byte left, consumed. A copy. */
  rest(): Uint8Array {
    return this.fixed(this.remaining);
  }

  /** Throws `trailing-bytes` unless every byte has been read. */
  done(): void {
    if (this.remaining !== 0) throw new PostcardError('trailing-bytes', `${this.remaining} left`);
  }

  /**
   * Runs `read(this)`. If it throws a {@link PostcardError}, puts the
   * cursor back where it was and returns `undefined`; other errors pass.
   */
  attempt<T>(read: (r: Reader) => T): T | undefined {
    const start = this.#pos;
    try {
      return read(this);
    } catch (e) {
      if (!(e instanceof PostcardError)) throw e;
      this.#pos = start;
      return undefined;
    }
  }

  /**
   * LEB128, lowest group first, at most `maxBytes` bytes, for a type of
   * `bits` bits. The last allowed byte may hold only the type's remaining
   * `bits mod 7` bits (as the postcard crate checks).
   */
  #varint(maxBytes: number, bits: number): bigint {
    let out = 0n;
    for (let i = 0; i < maxBytes; i++) {
      const b = this.u8();
      out |= BigInt(b & 0x7f) << BigInt(7 * i);
      if ((b & 0x80) === 0) {
        if (i === maxBytes - 1 && b > (1 << bits % 7) - 1) {
          throw new PostcardError('varint-overflow', `u${bits}`);
        }
        return out;
      }
    }
    throw new PostcardError('varint-too-long', `u${bits} over ${maxBytes} bytes`);
  }
}

function unzigzag(n: bigint): bigint {
  return (n & 1n) === 0n ? n >> 1n : -(n >> 1n) - 1n;
}

function zigzag(n: bigint): bigint {
  return n >= 0n ? n << 1n : (-n << 1n) - 1n;
}

/**
 * Builds postcard bytes. Every method appends one value, always in the
 * shortest form, and returns `this`. Out-of-range input throws
 * `PostcardError("out-of-range")`.
 */
export class Writer {
  #chunks: Uint8Array[] = [];

  /** One raw byte, 0–255. */
  u8(n: number): this {
    checkInt(n, 0, 0xff, 'u8');
    return this.raw(Uint8Array.of(n));
  }

  /** One byte, two's complement, −128–127. */
  i8(n: number): this {
    checkInt(n, -0x80, 0x7f, 'i8');
    return this.raw(Uint8Array.of(n & 0xff));
  }

  /** `00` or `01`. */
  bool(b: boolean): this {
    return this.raw(Uint8Array.of(b ? 1 : 0));
  }

  /** A u16 varint. */
  varU16(n: number): this {
    checkInt(n, 0, 0xffff, 'u16');
    return this.#varint(BigInt(n));
  }

  /** A u32 varint. */
  varU32(n: number): this {
    checkInt(n, 0, 0xffff_ffff, 'u32');
    return this.#varint(BigInt(n));
  }

  /** A u64 varint. */
  varU64(n: bigint | number): this {
    const v = BigInt(n);
    if (v < 0n || v > U64_MAX) throw new PostcardError('out-of-range', `u64 ${n}`);
    return this.#varint(v);
  }

  /** A zig-zagged i16 varint. */
  varI16(n: number): this {
    checkInt(n, -0x8000, 0x7fff, 'i16');
    return this.#varint(zigzag(BigInt(n)));
  }

  /** A zig-zagged i32 varint. */
  varI32(n: number): this {
    checkInt(n, -0x8000_0000, 0x7fff_ffff, 'i32');
    return this.#varint(zigzag(BigInt(n)));
  }

  /** A zig-zagged i64 varint. */
  varI64(n: bigint | number): this {
    const v = BigInt(n);
    if (v < -(1n << 63n) || v >= 1n << 63n) throw new PostcardError('out-of-range', `i64 ${n}`);
    return this.#varint(zigzag(v));
  }

  /** An enum's variant index (a u32 varint). */
  variant(index: number): this {
    return this.varU32(index);
  }

  /** A count of a sequence, byte string or text. */
  count(n: number): this {
    checkInt(n, 0, Number.MAX_SAFE_INTEGER, 'count');
    return this.#varint(BigInt(n));
  }

  /** The bytes of a fixed-size array, no count; checks the length if given. */
  fixed(bytes: Uint8Array, length?: number): this {
    if (length !== undefined && bytes.length !== length) {
      throw new PostcardError('out-of-range', `fixed array of ${bytes.length}, want ${length}`);
    }
    return this.raw(bytes.slice());
  }

  /** A byte string: count, then bytes. */
  bytes(bytes: Uint8Array): this {
    return this.count(bytes.length).raw(bytes.slice());
  }

  /** A text: count, then its UTF-8. */
  text(text: string): this {
    let raw: Uint8Array;
    try {
      raw = utf8(text);
    } catch {
      throw new PostcardError('bad-utf8', 'lone surrogate');
    }
    return this.count(raw.length).raw(raw);
  }

  /** A UUID: `10` and its 16 bytes. */
  uuid(id: Uint8Array): this {
    if (id.length !== 16) throw new PostcardError('bad-uuid', `length ${id.length}`);
    return this.bytes(id);
  }

  /** An `Option`: `00` for null/undefined, else `01` and `write(this, value)`. */
  option<T>(value: T | null | undefined, write: (w: Writer, value: T) => void): this {
    if (value === null || value === undefined) return this.u8(0);
    this.u8(1);
    write(this, value);
    return this;
  }

  /** A sequence: its count, then `write(this, item)` for each item. */
  seq<T>(items: readonly T[], write: (w: Writer, item: T) => void): this {
    this.count(items.length);
    for (const item of items) write(this, item);
    return this;
  }

  /** Bytes as they are (already-encoded postcard, or a framing byte). */
  raw(bytes: Uint8Array): this {
    this.#chunks.push(bytes);
    return this;
  }

  /** Everything written so far, as one array. */
  finish(): Uint8Array {
    return concat(...this.#chunks);
  }

  #varint(v: bigint): this {
    const out: number[] = [];
    do {
      let b = Number(v & 0x7fn);
      v >>= 7n;
      if (v !== 0n) b |= 0x80;
      out.push(b);
    } while (v !== 0n);
    return this.raw(Uint8Array.from(out));
  }
}

function checkInt(n: number, min: number, max: number, type: string): void {
  if (!Number.isInteger(n) || n < min || n > max) throw new PostcardError('out-of-range', `${type} ${n}`);
}

/** Writes one value with `write` and returns its bytes. */
export function encodePostcard(write: (w: Writer) => void): Uint8Array {
  const w = new Writer();
  write(w);
  return w.finish();
}

/**
 * Reads one value with `read` and requires every byte to be used
 * (`trailing-bytes` otherwise). Where a section says to ignore bytes
 * after a value, use a {@link Reader} directly instead.
 */
export function decodePostcard<T>(bytes: Uint8Array, read: (r: Reader) => T, options?: ReaderOptions): T {
  const r = new Reader(bytes, options);
  const value = read(r);
  r.done();
  return value;
}

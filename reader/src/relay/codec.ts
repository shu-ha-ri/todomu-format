/**
 * The relay's bodies (6-relay.md §6.2): every request and response body
 * is `0x01 ‖ postcard(value)`, except a chunk upload's body and a chunk
 * download's `200` body, which are the raw chunk.
 *
 * Responses: {@link decodeResponse} / {@link encodeResponse}, with the
 * HTTP status each one mirrors ({@link statusOf}). Requests: see
 * `routes.ts`, which pairs each route's path with its body.
 *
 * Integers: every `varint` in a body is a `u64` but a web push `minute`
 * and enum indexes, `u32` (§6.2 Notation), and kept as a JS `number`. A value
 * past 2^53 − 1 can't be one and makes the body unreadable here: an
 * implementation limit, not a rule of the format.
 *
 * Browser-safe: no Node APIs.
 */

import { CodecError } from '../bytes.ts';
import { PostcardError, Reader, Writer } from '../postcard.ts';

/** `BODY_V1`, the first byte of every body. */
export const BODY_V1 = 0x01;

/** `Purpose`, by wire index (§6.3). */
export const PURPOSES = ['Register', 'Login', 'LinkAccess'] as const;
export type Purpose = (typeof PURPOSES)[number];

/** `ErrorCode`, by wire index (§6.2 Errors). */
export const ERROR_CODES = [
  'BadRequest',
  'Unauthenticated',
  'ChallengeFailed',
  'Unregistered',
  'NoAccess',
  'NotFound',
  'Conflict',
  'TooLarge',
  'QuotaExceeded',
  'RateLimited',
  'Internal',
  'Moved',
] as const;
export type ErrorCode = (typeof ERROR_CODES)[number];

/** The HTTP status that mirrors each error code (§6.2 Errors). */
export const ERROR_STATUS: Readonly<Record<ErrorCode, number>> = {
  BadRequest: 400,
  Unauthenticated: 401,
  ChallengeFailed: 401,
  Unregistered: 404,
  NoAccess: 403,
  NotFound: 404,
  Conflict: 409,
  TooLarge: 413,
  QuotaExceeded: 403,
  RateLimited: 429,
  Internal: 500,
  Moved: 403,
};

/** `PushService`, by wire index (§6.9). */
export const PUSH_SERVICES = ['Apns', 'ApnsSandbox', 'Fcm'] as const;
export type PushService = (typeof PUSH_SERVICES)[number];

/** `Response` variants, by wire index (§6.2 Responses). */
export const RESPONSE_VARIANTS = [
  'Challenge',
  'Session',
  'Lists',
  'Appended',
  'Entries',
  'Done',
  'Changed',
  'Error',
  'Pairing',
  'WebPushKey',
  'Moves',
  'Chunk',
  'Have',
  'Wanted',
  'Help',
] as const;

/** One list in a `Lists` answer. */
export interface ListInfo {
  /** The list id, 16 bytes. */
  readonly id: Uint8Array;
  /** Entries in the log (that this session may read), compacted ones counted. */
  readonly len: number;
  /** Who signed the genesis: a user id, 32 bytes. */
  readonly creator: Uint8Array;
  /** Where the newest invite for this member sits, if any. */
  readonly invite: number | null;
}

export interface Challenge {
  readonly variant: 'Challenge';
  readonly origin: string;
  readonly purpose: Purpose;
  readonly nonce: Uint8Array;
  readonly issuedAtMs: number;
  readonly powBits: number;
}

export interface SessionAnswer {
  readonly variant: 'Session';
  readonly token: string;
  readonly expiresInMs: number;
  /** A guest's list; `null` for a member. */
  readonly list: Uint8Array | null;
}

/** Every answer the relay gives, as this reader reads it. */
export type Response =
  | Challenge
  | SessionAnswer
  | { readonly variant: 'Lists'; readonly lists: readonly ListInfo[] }
  | { readonly variant: 'Appended'; readonly len: number }
  | {
      readonly variant: 'Entries';
      /** Stamped entries (`0x01 ‖ hour(4) ‖ entry`, see `stamp.ts`). */
      readonly entries: readonly Uint8Array[];
      readonly len: number;
      /** The log base, sent after the value; `null` if the relay sent none. */
      readonly base: number | null;
    }
  | { readonly variant: 'Done' }
  | { readonly variant: 'Changed'; readonly lists: readonly Uint8Array[] }
  | { readonly variant: 'Error'; readonly code: ErrorCode; readonly retryAfterMs: number | null }
  /**
   * `Error(NoAccess)` followed by the log base: a fetch from before the
   * base (§6.5 Snapshots and compaction). Not a wire variant of its own.
   */
  | { readonly variant: 'Compacted'; readonly base: number; readonly retryAfterMs: number | null }
  | { readonly variant: 'Pairing'; readonly blob: Uint8Array }
  | { readonly variant: 'WebPushKey'; readonly key: Uint8Array }
  | { readonly variant: 'Moves'; readonly statements: readonly Uint8Array[] }
  /** A chunk download's `200` body (raw), or a `01 0b ‖ bytes` body. */
  | { readonly variant: 'Chunk'; readonly chunk: Uint8Array }
  | { readonly variant: 'Have'; readonly have: readonly boolean[] }
  | {
      readonly variant: 'Wanted';
      readonly lists: readonly { readonly list: Uint8Array; readonly hashes: readonly Uint8Array[] }[];
    }
  | { readonly variant: 'Help'; readonly parts: readonly Uint8Array[] };

export type ResponseVariant = Response['variant'];

/**
 * A body that is not an answer (§6.2 Errors, §6.13 Versions a client
 * doesn't know): it doesn't start with `0x01`, holds a variant or error
 * code this reader doesn't know, or doesn't decode. A client treats it
 * like a network failure for that request and MUST NOT act on it.
 */
export class UnreadableResponse extends CodecError {
  constructor(detail: string) {
    super('unreadable', detail);
    this.name = 'UnreadableResponse';
  }
}

export interface DecodeResponseOptions {
  /**
   * Read like a reader from before the log base: stop after the first
   * value, so `Entries.base` is `null` and a `Compacted` is a plain
   * `Error(NoAccess)` (vectors: `older_reader`).
   */
  readonly olderReader?: boolean;
}

/** A `u64` varint as a safe JS number, or a postcard error. */
export function readU64(r: Reader): number {
  const v = r.varU64();
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new PostcardError('out-of-range', `u64 ${v} past 2^53`);
  return Number(v);
}

/** An `id`: a UUID, `0x10 ‖ [16]`. */
export function readId(r: Reader): Uint8Array {
  return r.uuid();
}

function readEnum<T extends string>(r: Reader, names: readonly T[], what: string): T {
  const i = r.variant();
  const name = names[i];
  if (name === undefined) throw new UnreadableResponse(`unknown ${what} ${i}`);
  return name;
}

/**
 * Decodes a response body. Bytes after the value are ignored (§6.13 "New
 * data after the end"), except that after `Entries` and after
 * `Error(NoAccess)` the first value after the end is the log base.
 *
 * For a chunk download answered `200`, the body is the raw chunk: use
 * {@link decodeChunkDownload} instead.
 *
 * Throws {@link UnreadableResponse}.
 */
export function decodeResponse(body: Uint8Array, options: DecodeResponseOptions = {}): Response {
  if (body.length === 0) throw new UnreadableResponse('empty body');
  if (body[0] !== BODY_V1) throw new UnreadableResponse(`body version 0x${body[0]!.toString(16)}`);
  const r = new Reader(body.subarray(1));
  try {
    return readResponse(r, options.olderReader === true);
  } catch (e) {
    if (e instanceof UnreadableResponse) throw e;
    if (e instanceof PostcardError) throw new UnreadableResponse(e.message);
    throw e;
  }
}

/**
 * The answer to `GET /v1/lists/{list}/files/{hash}`: a `200` body is the
 * raw chunk; any other status carries a `Response` error.
 */
export function decodeChunkDownload(status: number, body: Uint8Array): Response {
  if (status === 200) return { variant: 'Chunk', chunk: body.slice() };
  return decodeResponse(body);
}

/**
 * The log base after `Entries` or `Error(NoAccess)`: a `u64`; bytes that
 * don't read as one mean no base (§6.5 Fetching).
 */
function readBase(r: Reader, older: boolean): number | null {
  if (older || r.remaining === 0) return null;
  return r.attempt(readU64) ?? null;
}

function readResponse(r: Reader, older: boolean): Response {
  const variant = readEnum(r, RESPONSE_VARIANTS, 'Response variant');
  switch (variant) {
    case 'Challenge': {
      const origin = r.text();
      const purpose = readEnum(r, PURPOSES, 'Purpose');
      const nonce = r.fixed(32);
      const issuedAtMs = readU64(r);
      const powBits = r.u8();
      return { variant, origin, purpose, nonce, issuedAtMs, powBits };
    }
    case 'Session': {
      const token = r.text();
      const expiresInMs = readU64(r);
      const list = r.option(readId);
      return { variant, token, expiresInMs, list };
    }
    case 'Lists':
      return {
        variant,
        lists: r.seq((r) => ({
          id: readId(r),
          len: readU64(r),
          creator: r.fixed(32),
          invite: r.option(readU64),
        })),
      };
    case 'Appended':
      return { variant, len: readU64(r) };
    case 'Entries': {
      const entries = r.seq((r) => r.bytes());
      const len = readU64(r);
      return { variant, entries, len, base: readBase(r, older) };
    }
    case 'Done':
      return { variant };
    case 'Changed':
      return { variant, lists: r.seq(readId) };
    case 'Error': {
      const code = readEnum(r, ERROR_CODES, 'ErrorCode');
      const retryAfterMs = r.option(readU64);
      if (code === 'NoAccess') {
        const base = readBase(r, older);
        if (base !== null) return { variant: 'Compacted', base, retryAfterMs };
      }
      return { variant, code, retryAfterMs };
    }
    case 'Pairing':
      return { variant, blob: r.bytes() };
    case 'WebPushKey':
      return { variant, key: r.bytes() };
    case 'Moves':
      return { variant, statements: r.seq((r) => r.bytes()) };
    case 'Chunk':
      return { variant, chunk: r.bytes() };
    case 'Have':
      return { variant, have: r.seq((r) => r.bool()) };
    case 'Wanted':
      return {
        variant,
        lists: r.seq((r) => ({ list: readId(r), hashes: r.seq((r) => r.fixed(32)) })),
      };
    case 'Help':
      return { variant, parts: r.seq((r) => r.bytes()) };
  }
}

/** The HTTP status a response mirrors (§6.2). */
export function statusOf(response: Response): number {
  switch (response.variant) {
    case 'Error':
      return ERROR_STATUS[response.code];
    case 'Compacted':
      return ERROR_STATUS.NoAccess;
    default:
      return 200;
  }
}

function writeEnum<T extends string>(w: Writer, names: readonly T[], name: T): void {
  const i = names.indexOf(name);
  if (i < 0) throw new RangeError(`unknown name ${name}`);
  w.variant(i);
}

function variantIndex(name: Exclude<ResponseVariant, 'Compacted'>): number {
  return RESPONSE_VARIANTS.indexOf(name);
}

/**
 * Encodes a response body, as the relay would send it. A `Chunk` is its
 * raw bytes (the `200` body of a chunk download); a `Compacted` is
 * `Error(NoAccess)` and the base after it.
 */
export function encodeResponse(response: Response): Uint8Array {
  if (response.variant === 'Chunk') return response.chunk.slice();
  const w = new Writer().u8(BODY_V1);
  if (response.variant === 'Compacted') {
    w.variant(variantIndex('Error'));
    writeEnum(w, ERROR_CODES, 'NoAccess');
    w.option(response.retryAfterMs, (w, v) => w.varU64(v));
    w.varU64(response.base);
    return w.finish();
  }
  w.variant(variantIndex(response.variant));
  switch (response.variant) {
    case 'Challenge':
      w.text(response.origin);
      writeEnum(w, PURPOSES, response.purpose);
      w.fixed(response.nonce, 32).varU64(response.issuedAtMs).u8(response.powBits);
      break;
    case 'Session':
      w.text(response.token).varU64(response.expiresInMs);
      w.option(response.list, (w, id) => w.uuid(id));
      break;
    case 'Lists':
      w.seq(response.lists, (w, l) => {
        w.uuid(l.id).varU64(l.len).fixed(l.creator, 32);
        w.option(l.invite, (w, v) => w.varU64(v));
      });
      break;
    case 'Appended':
      w.varU64(response.len);
      break;
    case 'Entries':
      w.seq(response.entries, (w, e) => w.bytes(e)).varU64(response.len);
      if (response.base !== null) w.varU64(response.base);
      break;
    case 'Done':
      break;
    case 'Changed':
      w.seq(response.lists, (w, id) => w.uuid(id));
      break;
    case 'Error':
      writeEnum(w, ERROR_CODES, response.code);
      w.option(response.retryAfterMs, (w, v) => w.varU64(v));
      break;
    case 'Pairing':
      w.bytes(response.blob);
      break;
    case 'WebPushKey':
      w.bytes(response.key);
      break;
    case 'Moves':
      w.seq(response.statements, (w, s) => w.bytes(s));
      break;
    case 'Have':
      w.seq(response.have, (w, b) => w.bool(b));
      break;
    case 'Wanted':
      w.seq(response.lists, (w, l) => {
        w.uuid(l.list).seq(l.hashes, (w, h) => w.fixed(h, 32));
      });
      break;
    case 'Help':
      w.seq(response.parts, (w, p) => w.bytes(p));
      break;
  }
  return w.finish();
}

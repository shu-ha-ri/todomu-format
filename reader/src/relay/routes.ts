/**
 * The relay's routes and request bodies (6-relay.md §6.1 Paths, and each
 * route's section): {@link encodeRequest} turns a request into the method,
 * path and body a client sends; {@link parseRequest} reads one back the
 * way a relay does, refusing what a relay refuses.
 *
 * The route names (`Challenge`, `PutLink`, …) are §6.1's table's (the
 * reference's `Request` names); they are not on the wire.
 *
 * Browser-safe: no Node APIs.
 */

import { CodecError, fromHex, toHex } from '../bytes.ts';
import { PostcardError, Reader, Writer } from '../postcard.ts';
import { BODY_V1, PURPOSES, PUSH_SERVICES, readId, readU64, type Purpose, type PushService } from './codec.ts';

export type Method = 'GET' | 'POST' | 'PUT' | 'DELETE';

/** Every request a client can make, by route. Byte fields are raw bytes. */
export type Request =
  | { readonly route: 'Challenge'; readonly purpose: Purpose }
  | {
      readonly route: 'Register';
      readonly nonce: Uint8Array;
      readonly signKey: Uint8Array;
      readonly agreeKey: Uint8Array;
      readonly signature: Uint8Array;
      readonly pow: number;
    }
  | { readonly route: 'Login'; readonly nonce: Uint8Array; readonly user: Uint8Array; readonly signature: Uint8Array }
  | {
      readonly route: 'LinkLogin';
      readonly nonce: Uint8Array;
      readonly link: Uint8Array;
      readonly signature: Uint8Array;
      readonly pow: number;
    }
  | { readonly route: 'Lists' }
  | {
      readonly route: 'Append';
      readonly list: Uint8Array;
      readonly entries: readonly Uint8Array[];
      readonly device: Uint8Array | null;
    }
  | { readonly route: 'Fetch'; readonly list: Uint8Array; readonly after: number; readonly limit: number }
  | { readonly route: 'Watch'; readonly lists: readonly { readonly list: Uint8Array; readonly read: number }[] }
  | { readonly route: 'PutLink'; readonly list: Uint8Array; readonly link: Uint8Array; readonly authKey: Uint8Array }
  | { readonly route: 'PutChunk'; readonly list: Uint8Array; readonly hash: Uint8Array; readonly chunk: Uint8Array }
  | { readonly route: 'GetChunk'; readonly list: Uint8Array; readonly hash: Uint8Array }
  | { readonly route: 'HaveChunks'; readonly list: Uint8Array; readonly hashes: readonly Uint8Array[] }
  | { readonly route: 'WantChunks'; readonly list: Uint8Array; readonly hashes: readonly Uint8Array[] }
  | { readonly route: 'Wanted'; readonly lists: readonly Uint8Array[] }
  | {
      readonly route: 'PutPush';
      readonly device: Uint8Array;
      readonly service: PushService;
      readonly token: Uint8Array;
    }
  | { readonly route: 'WebPushKey' }
  | {
      readonly route: 'PutWebPush';
      readonly endpoint: string;
      readonly schedule: readonly { readonly minute: number; readonly payload: Uint8Array }[];
    }
  | { readonly route: 'DeleteWebPush'; readonly endpoint: string }
  | { readonly route: 'PutPairing'; readonly channel: Uint8Array; readonly blob: Uint8Array }
  | { readonly route: 'GetPairing'; readonly channel: Uint8Array }
  | { readonly route: 'PutHelp'; readonly request: Uint8Array; readonly blob: Uint8Array }
  | { readonly route: 'GetHelp'; readonly request: Uint8Array }
  | { readonly route: 'PutRecoveryPin'; readonly pin: Uint8Array }
  | { readonly route: 'PostMoved'; readonly statement: Uint8Array }
  | { readonly route: 'Moves' };

export type Route = Request['route'];

/** Routes that take no session (§6.3, §6.9, §6.10). */
const NO_SESSION: ReadonlySet<Route> = new Set<Route>([
  'Challenge',
  'Register',
  'Login',
  'LinkLogin',
  'WebPushKey',
  'GetPairing',
  'GetHelp',
  'PostMoved',
]);

/** Whether a route needs `Authorization: Bearer <token>`. */
export function needsSession(route: Route): boolean {
  return !NO_SESSION.has(route);
}

/** A request as it goes over HTTP. `body` is empty for a `GET`. */
export interface HttpRequestParts {
  readonly method: Method;
  /** The path and query, e.g. `/v1/lists/…/entries?after=0&limit=500`. */
  readonly path: string;
  readonly body: Uint8Array;
}

// ---------------------------------------------------------------- ids

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX32_RE = /^[0-9a-f]{32}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

/** A list or link id in its one path form: lowercase, hyphenated, 36 characters. */
export function uuidPath(id: Uint8Array): string {
  if (id.length !== 16) throw new RangeError(`a UUID is 16 bytes, not ${id.length}`);
  const h = toHex(id);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** 16 or 32 bytes as lowercase hex (a channel, help request, device id or hash). */
export function hexPath(bytes: Uint8Array, length: 16 | 32): string {
  if (bytes.length !== length) throw new RangeError(`want ${length} bytes, not ${bytes.length}`);
  return toHex(bytes);
}

// ------------------------------------------------------------- encode

function body(write: (w: Writer) => void): Uint8Array {
  const w = new Writer().u8(BODY_V1);
  write(w);
  return w.finish();
}

const EMPTY = new Uint8Array(0);

/** The method, path and body a client sends for `req`. */
export function encodeRequest(req: Request): HttpRequestParts {
  switch (req.route) {
    case 'Challenge':
      return post('/v1/auth/challenge', body((w) => w.variant(PURPOSES.indexOf(req.purpose))));
    case 'Register':
      return post(
        '/v1/auth/register',
        body((w) =>
          w
            .fixed(req.nonce, 32)
            .fixed(req.signKey, 32)
            .fixed(req.agreeKey, 32)
            .fixed(req.signature, 64)
            .varU64(req.pow),
        ),
      );
    case 'Login':
      return post(
        '/v1/auth/login',
        body((w) => w.fixed(req.nonce, 32).fixed(req.user, 32).fixed(req.signature, 64)),
      );
    case 'LinkLogin':
      return post(
        '/v1/auth/link',
        body((w) => w.fixed(req.nonce, 32).uuid(req.link).fixed(req.signature, 64).varU64(req.pow)),
      );
    case 'Lists':
      return get('/v1/lists');
    case 'Append': {
      const q = req.device === null ? '' : `?device=${hexPath(req.device, 16)}`;
      return post(
        `/v1/lists/${uuidPath(req.list)}/entries${q}`,
        body((w) => w.seq(req.entries, (w, e) => w.bytes(e))),
      );
    }
    case 'Fetch':
      checkU64(req.after, 'after');
      if (!Number.isInteger(req.limit) || req.limit < 0 || req.limit > 0xffff_ffff) {
        throw new RangeError(`limit is a u32: ${req.limit}`);
      }
      return get(`/v1/lists/${uuidPath(req.list)}/entries?after=${req.after}&limit=${req.limit}`);
    case 'Watch':
      return post(
        '/v1/watch',
        body((w) => w.seq(req.lists, (w, l) => w.uuid(l.list).varU64(l.read))),
      );
    case 'PutLink':
      return put(
        `/v1/lists/${uuidPath(req.list)}/links/${uuidPath(req.link)}`,
        body((w) => w.fixed(req.authKey, 32)),
      );
    case 'PutChunk':
      return put(`/v1/lists/${uuidPath(req.list)}/files/${hexPath(req.hash, 32)}`, req.chunk.slice());
    case 'GetChunk':
      return get(`/v1/lists/${uuidPath(req.list)}/files/${hexPath(req.hash, 32)}`);
    case 'HaveChunks':
      return post(
        `/v1/lists/${uuidPath(req.list)}/files/have`,
        body((w) => w.seq(req.hashes, (w, h) => w.fixed(h, 32))),
      );
    case 'WantChunks':
      return post(
        `/v1/lists/${uuidPath(req.list)}/files/wanted`,
        body((w) => w.seq(req.hashes, (w, h) => w.fixed(h, 32))),
      );
    case 'Wanted':
      return post(
        '/v1/files/wanted',
        body((w) => w.seq(req.lists, (w, id) => w.uuid(id))),
      );
    case 'PutPush':
      return put(
        '/v1/push',
        body((w) => {
          w.fixed(req.device, 16).variant(PUSH_SERVICES.indexOf(req.service));
          w.bytes(req.token);
        }),
      );
    case 'WebPushKey':
      return get('/v1/webpush/key');
    case 'PutWebPush':
      return put(
        '/v1/webpush',
        body((w) => w.text(req.endpoint).seq(req.schedule, (w, s) => w.varU32(s.minute).bytes(s.payload))),
      );
    case 'DeleteWebPush':
      return { method: 'DELETE', path: '/v1/webpush', body: body((w) => w.text(req.endpoint)) };
    case 'PutPairing':
      return put(`/v1/pair/${hexPath(req.channel, 16)}`, body((w) => w.bytes(req.blob)));
    case 'GetPairing':
      return get(`/v1/pair/${hexPath(req.channel, 16)}`);
    case 'PutHelp':
      return put(`/v1/help/${hexPath(req.request, 16)}`, body((w) => w.bytes(req.blob)));
    case 'GetHelp':
      return get(`/v1/help/${hexPath(req.request, 16)}`);
    case 'PutRecoveryPin':
      return put('/v1/recovery-key', body((w) => w.bytes(req.pin)));
    case 'PostMoved':
      return post('/v1/moved', body((w) => w.bytes(req.statement)));
    case 'Moves':
      return get('/v1/moved');
  }
}

function get(path: string): HttpRequestParts {
  return { method: 'GET', path, body: EMPTY };
}
function post(path: string, body: Uint8Array): HttpRequestParts {
  return { method: 'POST', path, body };
}
function put(path: string, body: Uint8Array): HttpRequestParts {
  return { method: 'PUT', path, body };
}

function checkU64(n: number, what: string): void {
  if (!Number.isSafeInteger(n) || n < 0) throw new RangeError(`${what} is a u64: ${n}`);
}

// -------------------------------------------------------------- parse

/** Why a relay refuses a request, as the vectors name it. */
export type RefusedBecause = 'method' | 'route' | 'path' | 'body';

/** A request the relay refuses: `NotFound` or `BadRequest`. */
export class RequestRefused extends CodecError {
  readonly error: 'NotFound' | 'BadRequest';
  readonly because: RefusedBecause;

  constructor(error: 'NotFound' | 'BadRequest', because: RefusedBecause, detail?: string) {
    super(`${error}/${because}`, detail);
    this.name = 'RequestRefused';
    this.error = error;
    this.because = because;
  }
}

const METHODS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'DELETE']);

function badPath(detail: string): never {
  throw new RequestRefused('BadRequest', 'path', detail);
}

function pathUuid(segment: string): Uint8Array {
  if (!UUID_RE.test(segment)) badPath(`not a lowercase hyphenated UUID: ${segment}`);
  return fromHex(segment.replaceAll('-', ''));
}

function pathHex(segment: string, re: RegExp, what: string): Uint8Array {
  if (!re.test(segment)) badPath(`not ${what}: ${segment}`);
  return fromHex(segment);
}

/**
 * The query of an `entries` route. Keys not in `known` are refused.
 *
 * As the reference relay reads them (§6.1 Paths): a repeated key's last
 * value wins; a number may have a leading `+` and leading zeros. A client
 * never sends those spellings.
 */
function readQuery(query: string | null, known: readonly string[]): Map<string, string> {
  const out = new Map<string, string>();
  if (query === null || query === '') return out;
  for (const pair of query.split('&')) {
    // §6.1 Paths: an empty pair (`a=1&&b=2`) is skipped, a pair without
    // `=` is BadRequest whatever its key, and nothing is percent-decoded.
    if (pair === '') continue;
    const eq = pair.indexOf('=');
    if (eq < 0) badPath(`a query pair without =: ${pair}`);
    const key = pair.slice(0, eq);
    if (!known.includes(key)) badPath(`unknown query key ${key}`);
    out.set(key, pair.slice(eq + 1));
  }
  return out;
}

function queryNumber(q: Map<string, string>, key: string, max: bigint): number {
  const v = q.get(key);
  if (v === undefined) badPath(`missing ${key}`);
  if (!/^\+?[0-9]+$/.test(v)) badPath(`${key} is not a decimal number: ${v}`);
  const n = BigInt(v.startsWith('+') ? v.slice(1) : v);
  if (n > max) badPath(`${key} out of range: ${v}`);
  if (n > BigInt(Number.MAX_SAFE_INTEGER)) badPath(`${key} past 2^53 (implementation limit)`);
  return Number(n);
}

const U64_MAX = (1n << 64n) - 1n;
const U32_MAX = (1n << 32n) - 1n;

/**
 * Reads a request body: `0x01`, then the route's value. Bytes after the
 * value are ignored (§6.13, "Versions the relay doesn't know").
 */
function readBody<T>(raw: Uint8Array, read: (r: Reader) => T): T {
  if (raw.length === 0 || raw[0] !== BODY_V1) {
    throw new RequestRefused('BadRequest', 'body', raw.length === 0 ? 'empty body' : `version 0x${raw[0]!.toString(16)}`);
  }
  try {
    return read(new Reader(raw.subarray(1)));
  } catch (e) {
    if (e instanceof PostcardError) throw new RequestRefused('BadRequest', 'body', e.message);
    throw e;
  }
}

function readEnumIndex<T extends string>(r: Reader, names: readonly T[], what: string): T {
  const i = r.variant();
  const name = names[i];
  if (name === undefined) throw new RequestRefused('BadRequest', 'body', `unknown ${what} ${i}`);
  return name;
}

const hashes = (r: Reader): Uint8Array[] => r.seq((r) => r.fixed(32));

/**
 * Parses a request as the relay does (§6.1, §6.13 "Versions the relay
 * doesn't know"). In order: the method (`NotFound`), the route
 * (`NotFound`), the ids and query (`BadRequest`), the body (`BadRequest`).
 * A `GET`'s body is ignored. Other routes ignore the query.
 * All of this comes before the session (§6.2 Errors).
 *
 * Throws {@link RequestRefused}.
 */
export function parseRequest(method: string, path: string, raw: Uint8Array): Request {
  if (!METHODS.has(method)) throw new RequestRefused('NotFound', 'method', method);
  const qi = path.indexOf('?');
  const pathname = qi < 0 ? path : path.slice(0, qi);
  const query = qi < 0 ? null : path.slice(qi + 1);
  if (!pathname.startsWith('/')) throw new RequestRefused('NotFound', 'route', pathname);
  const s = pathname.slice(1).split('/');
  const route = (): never => {
    throw new RequestRefused('NotFound', 'route', `${method} ${pathname}`);
  };
  if (s[0] !== 'v1') return route();
  const m = method as Method;
  const n = s.length;
  const at = (i: number): string => s[i] ?? '';

  switch (at(1)) {
    case 'auth':
      if (n !== 3 || m !== 'POST') return route();
      switch (at(2)) {
        case 'challenge':
          return readBody(raw, (r) => ({ route: 'Challenge', purpose: readEnumIndex(r, PURPOSES, 'Purpose') }));
        case 'register':
          return readBody(raw, (r) => ({
            route: 'Register',
            nonce: r.fixed(32),
            signKey: r.fixed(32),
            agreeKey: r.fixed(32),
            signature: r.fixed(64),
            pow: readU64(r),
          }));
        case 'login':
          return readBody(raw, (r) => ({ route: 'Login', nonce: r.fixed(32), user: r.fixed(32), signature: r.fixed(64) }));
        case 'link':
          return readBody(raw, (r) => ({
            route: 'LinkLogin',
            nonce: r.fixed(32),
            link: readId(r),
            signature: r.fixed(64),
            pow: readU64(r),
          }));
      }
      return route();
    case 'lists': {
      if (n === 2) return m === 'GET' ? { route: 'Lists' } : route();
      if (n === 4 && at(3) === 'entries') {
        if (m === 'POST') {
          const list = pathUuid(at(2));
          const q = readQuery(query, ['device']);
          const d = q.get('device');
          const device = d === undefined ? null : pathHex(d, HEX32_RE, '32 lowercase hex digits');
          return readBody(raw, (r) => ({ route: 'Append', list, entries: r.seq((r) => r.bytes()), device }));
        }
        if (m === 'GET') {
          const list = pathUuid(at(2));
          const q = readQuery(query, ['after', 'limit']);
          return { route: 'Fetch', list, after: queryNumber(q, 'after', U64_MAX), limit: queryNumber(q, 'limit', U32_MAX) };
        }
        return route();
      }
      if (n === 5 && at(3) === 'links') {
        if (m !== 'PUT') return route();
        const list = pathUuid(at(2));
        const link = pathUuid(at(4));
        return readBody(raw, (r) => ({ route: 'PutLink', list, link, authKey: r.fixed(32) }));
      }
      if (n === 5 && at(3) === 'files') {
        if (m === 'POST' && (at(4) === 'have' || at(4) === 'wanted')) {
          const list = pathUuid(at(2));
          const route = at(4) === 'have' ? ('HaveChunks' as const) : ('WantChunks' as const);
          return readBody(raw, (r) => ({ route, list, hashes: hashes(r) }));
        }
        if (m === 'PUT') {
          const list = pathUuid(at(2));
          const hash = pathHex(at(4), HEX64_RE, 'a SHA-256 as 64 lowercase hex digits');
          return { route: 'PutChunk', list, hash, chunk: raw.slice() };
        }
        if (m === 'GET') {
          const list = pathUuid(at(2));
          const hash = pathHex(at(4), HEX64_RE, 'a SHA-256 as 64 lowercase hex digits');
          return { route: 'GetChunk', list, hash };
        }
        return route();
      }
      return route();
    }
    case 'files':
      if (n === 3 && at(2) === 'wanted' && m === 'POST') {
        return readBody(raw, (r) => ({ route: 'Wanted', lists: r.seq(readId) }));
      }
      return route();
    case 'watch':
      if (n === 2 && m === 'POST') {
        return readBody(raw, (r) => ({ route: 'Watch', lists: r.seq((r) => ({ list: readId(r), read: readU64(r) })) }));
      }
      return route();
    case 'push':
      if (n === 2 && m === 'PUT') {
        return readBody(raw, (r) => ({
          route: 'PutPush',
          device: r.fixed(16),
          service: readEnumIndex(r, PUSH_SERVICES, 'PushService'),
          token: r.bytes(),
        }));
      }
      return route();
    case 'webpush':
      if (n === 3 && at(2) === 'key' && m === 'GET') return { route: 'WebPushKey' };
      if (n === 2 && m === 'PUT') {
        return readBody(raw, (r) => ({
          route: 'PutWebPush',
          endpoint: r.text(),
          schedule: r.seq((r) => ({ minute: r.varU32(), payload: r.bytes() })),
        }));
      }
      if (n === 2 && m === 'DELETE') return readBody(raw, (r) => ({ route: 'DeleteWebPush', endpoint: r.text() }));
      return route();
    case 'pair':
    case 'help': {
      if (n !== 3 || (m !== 'PUT' && m !== 'GET')) return route();
      const id = pathHex(at(2), HEX32_RE, '16 bytes as 32 lowercase hex digits');
      if (at(1) === 'pair') {
        return m === 'GET'
          ? { route: 'GetPairing', channel: id }
          : readBody(raw, (r) => ({ route: 'PutPairing', channel: id, blob: r.bytes() }));
      }
      return m === 'GET'
        ? { route: 'GetHelp', request: id }
        : readBody(raw, (r) => ({ route: 'PutHelp', request: id, blob: r.bytes() }));
    }
    case 'recovery-key':
      if (n === 2 && m === 'PUT') return readBody(raw, (r) => ({ route: 'PutRecoveryPin', pin: r.bytes() }));
      return route();
    case 'moved':
      if (n !== 2) return route();
      if (m === 'GET') return { route: 'Moves' };
      if (m === 'POST') return readBody(raw, (r) => ({ route: 'PostMoved', statement: r.bytes() }));
      return route();
  }
  return route();
}

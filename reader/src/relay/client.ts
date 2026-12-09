/**
 * A client of the relay (6-relay.md): signing in and keeping the session
 * (§6.3), listing lists, fetching and appending log entries (§6.5),
 * watching (§6.6), share link keys (§6.7), pairing (§6.10) and moves.
 *
 * HTTP goes through a {@link Transport}, so tests can use a fake; the
 * default is the global `fetch` ({@link fetchTransport}).
 *
 * Log entries are opaque bytes here: what they hold is 4-log.md's.
 *
 * Browser-safe: no Node APIs.
 */

import { equal } from '../bytes.ts';
import { authMessage, POW_MAX_BITS, solvePow, type Signer } from './auth.ts';
import {
  decodeResponse,
  statusOf,
  UnreadableResponse,
  type Challenge,
  type ErrorCode,
  type ListInfo,
  type Purpose,
  type Response,
} from './codec.ts';
import { CLIENT_DEFAULTS } from './limits.ts';
import { encodeRequest, needsSession, type Method, type Request, type Route } from './routes.ts';

// ------------------------------------------------------------ transport

/** One HTTP request as the client sends it. */
export interface HttpRequest {
  readonly method: Method;
  /** The origin, path and query. */
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  /** `null` for a `GET`. */
  readonly body: Uint8Array | null;
}

/** One HTTP answer: its status and its whole body. */
export interface HttpResponse {
  readonly status: number;
  readonly body: Uint8Array;
}

/**
 * Sends one request. Rejects on a network failure; any HTTP status
 * resolves.
 */
export type Transport = (request: HttpRequest) => Promise<HttpResponse>;

/** A transport over `fetch` (the global one by default). */
export function fetchTransport(fetchFn: typeof fetch = globalThis.fetch.bind(globalThis)): Transport {
  return async (req) => {
    const init: RequestInit = { method: req.method, headers: { ...req.headers } };
    if (req.body !== null) init.body = req.body as Uint8Array<ArrayBuffer>;
    const res = await fetchFn(req.url, init);
    return { status: res.status, body: new Uint8Array(await res.arrayBuffer()) };
  };
}

// --------------------------------------------------------------- errors

/** The relay answered with an `Error` (or `Compacted`). */
export class RelayError extends Error {
  readonly code: ErrorCode;
  /** How long to wait, for `RateLimited` (and any error that says). */
  readonly retryAfterMs: number | null;
  /** The log base, for a fetch from before it (`Compacted`). */
  readonly base: number | null;

  constructor(code: ErrorCode, retryAfterMs: number | null = null, base: number | null = null) {
    super(base === null ? `relay: ${code}` : `relay: ${code} (compacted, base ${base})`);
    this.name = 'RelayError';
    this.code = code;
    this.retryAfterMs = retryAfterMs;
    this.base = base;
  }
}

/**
 * An answer that is not one (§6.2, §6.13): a body that doesn't decode, a
 * version or variant this client doesn't know, a status that doesn't
 * mirror the body, or a variant the route doesn't answer with. The client
 * acts on nothing in it: treat it like a network failure, end the round
 * and try again later.
 */
export class RelayUnreadable extends Error {
  readonly status: number;

  constructor(status: number, detail: string) {
    super(`relay answer unreadable (HTTP ${status}): ${detail}`);
    this.name = 'RelayUnreadable';
    this.status = status;
  }
}

/**
 * This client refused what the relay sent, and stopped: a challenge for
 * another origin or purpose, more proof of work than 32 bits, a guest's
 * session for another list.
 */
export class RelayRefused extends Error {
  constructor(detail: string) {
    super(`refused the relay's answer: ${detail}`);
    this.name = 'RelayRefused';
  }
}

/** A call refused before it was sent: the relay asked to wait. */
export class WaitBeforeRetry extends Error {
  readonly waitMs: number;

  constructor(route: string, waitMs: number) {
    super(`${route}: the relay asked to wait ${waitMs} ms more`);
    this.name = 'WaitBeforeRetry';
    this.waitMs = waitMs;
  }
}

// -------------------------------------------------------------- session

/**
 * A sign-in session. The token is a secret: a client that keeps it
 * across launches MUST store it sealed (§6.3 Sessions).
 */
export interface Session {
  /** The relay it belongs to; never sent to another. */
  readonly origin: string;
  /** Whose it is: a member's user id (32 bytes) or a guest's link id (16). */
  readonly subject: Uint8Array;
  readonly kind: 'member' | 'guest';
  /** Opaque: nothing is read into it. */
  readonly token: string;
  /** When it ends by this client's clock: the answer's time plus `expires_in_ms`. */
  readonly expiresAtMs: number;
  /** A guest's one list. */
  readonly list: Uint8Array | null;
}

/** One page of a list's log. */
export type LogPage =
  | {
      readonly kind: 'entries';
      /** Stamped entries at `after`, `after + 1`, … (see `stamp.ts`). */
      readonly entries: readonly Uint8Array[];
      /** How many entries this session may read in all. */
      readonly len: number;
      /** The first position the relay still stores; `null` if it sent none. */
      readonly base: number | null;
    }
  /** A fetch from before the base: start again from the snapshot at `base`. */
  | { readonly kind: 'compacted'; readonly base: number };

export interface RelayClientOptions {
  /** The client's clock, Unix ms. Default `Date.now`. */
  readonly now?: () => number;
  /** A session kept from an earlier launch; used only for this origin. */
  readonly session?: Session | null;
  /** Log in again this long before the session ends. Default 5 minutes. */
  readonly renewBeforeMs?: number;
  /**
   * Allow a plain `http://` origin that isn't a local development host
   * (§6.1: a client SHOULD refuse those). Default false.
   */
  readonly allowInsecureHttp?: boolean;
}

export interface SignInOptions {
  /**
   * Whether this identity has had a session from this relay before. If
   * not, the client registers right away (§6.3 Log in: a client SHOULD
   * register without trying a login first). If so, it logs in, and
   * registers on `Unregistered`. Default false. Ignored for a guest.
   */
  readonly registered?: boolean;
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Checks an origin: scheme, host and port, no path, no trailing slash. */
export function checkOrigin(origin: string, allowInsecureHttp = false): void {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    throw new RangeError(`not an origin: ${origin}`);
  }
  if (origin.endsWith('/') || url.pathname !== '/' || url.search !== '' || url.hash !== '' || url.username !== '') {
    throw new RangeError(`an origin has no path, query or trailing slash: ${origin}`);
  }
  if (url.protocol === 'https:') return;
  if (url.protocol !== 'http:') throw new RangeError(`not http(s): ${origin}`);
  const local = LOCAL_HOSTS.has(url.hostname) || url.hostname.endsWith('.localhost');
  if (!local && !allowInsecureHttp) throw new RangeError(`plain http:// to a host that isn't local: ${origin}`);
}

// --------------------------------------------------------------- client

/** What a route answers with, when all is well. */
type Answer<V extends Response['variant']> = Extract<Response, { variant: V }>;

/**
 * A client of one relay.
 *
 * ```ts
 * const relay = new RelayClient('https://sync.todomu.app', fetchTransport());
 * await relay.signIn(memberSigner(seed));
 * for (const l of await relay.lists()) …
 * ```
 */
export class RelayClient {
  readonly origin: string;
  readonly #transport: Transport;
  readonly #now: () => number;
  readonly #renewBeforeMs: number;
  #session: Session | null;
  #signer: Signer | null = null;
  #registered = false;
  /** No call before this time (after `RateLimited`, §6.2). */
  #waitUntil = 0;

  constructor(origin: string, transport: Transport, options: RelayClientOptions = {}) {
    checkOrigin(origin, options.allowInsecureHttp ?? false);
    this.origin = origin;
    this.#transport = transport;
    this.#now = options.now ?? Date.now;
    this.#renewBeforeMs = options.renewBeforeMs ?? CLIENT_DEFAULTS.renewBeforeMs;
    const s = options.session ?? null;
    // A token belongs to one relay: never send it to another.
    this.#session = s !== null && s.origin === origin ? s : null;
  }

  /** The current session, to keep (sealed) across launches. */
  get session(): Session | null {
    return this.#session;
  }

  /** Forgets the session (the next call signs in again). */
  dropSession(): void {
    this.#session = null;
  }

  // ------------------------------------------------------------ sign in

  /**
   * Signs in: asks for a challenge, checks it (origin, purpose, at most
   * 32 bits of work), solves the proof of work, signs and answers it.
   * A member registers or logs in ({@link SignInOptions.registered}); a
   * guest logs in with its link and checks the session is for its list.
   *
   * Keeps the signer, so later calls sign in again when the session ends
   * or the relay answers `Unauthenticated`.
   */
  async signIn(signer: Signer, options: SignInOptions = {}): Promise<Session> {
    this.#signer = signer;
    if (options.registered !== undefined) this.#registered = options.registered;
    this.#session = null;
    let session: Session;
    if (signer.kind === 'guest') {
      session = await this.#authenticate(signer, 'LinkAccess');
    } else if (!this.#registered) {
      session = await this.#authenticate(signer, 'Register');
    } else {
      try {
        session = await this.#authenticate(signer, 'Login');
      } catch (e) {
        if (!(e instanceof RelayError) || e.code !== 'Unregistered') throw e;
        session = await this.#authenticate(signer, 'Register');
      }
    }
    if (signer.kind === 'member') this.#registered = true;
    this.#session = session;
    return session;
  }

  async #authenticate(signer: Signer, purpose: Purpose): Promise<Session> {
    const challenge = await this.#send({ route: 'Challenge', purpose }, null, 'Challenge');
    // §6.3: a hostile service may be relaying another relay's challenge.
    if (challenge.origin !== this.origin) {
      throw new RelayRefused(`challenge for origin ${challenge.origin}, not ${this.origin}`);
    }
    if (challenge.purpose !== purpose) throw new RelayRefused(`asked for ${purpose}, got ${challenge.purpose}`);
    if (challenge.powBits > POW_MAX_BITS) throw new RelayRefused(`${challenge.powBits} bits of proof of work`);
    const signature = await signer.sign(authMessage(challenge));
    const request = this.#answer(signer, challenge, signature);
    const answer = await this.#send(request, null, 'Session');
    const subject = signer.kind === 'member' ? signer.userId : signer.link;
    if (signer.kind === 'guest') {
      // 5-keys.md §5.6: share links pin their list.
      if (answer.list === null || !equal(answer.list, signer.list)) {
        throw new RelayRefused("a guest's session for another list");
      }
    }
    return {
      origin: this.origin,
      subject: subject.slice(),
      kind: signer.kind,
      token: answer.token,
      expiresAtMs: this.#now() + answer.expiresInMs,
      list: answer.list,
    };
  }

  #answer(signer: Signer, c: Challenge, signature: Uint8Array): Request {
    const pow = (): number => {
      const s = solvePow(c.nonce, c.powBits);
      if (s === null) throw new RelayRefused(`${c.powBits} bits of proof of work`);
      return s;
    };
    if (signer.kind === 'guest') {
      return { route: 'LinkLogin', nonce: c.nonce, link: signer.link, signature, pow: pow() };
    }
    if (c.purpose === 'Register') {
      return {
        route: 'Register',
        nonce: c.nonce,
        signKey: signer.signKey,
        agreeKey: signer.agreeKey,
        signature,
        pow: pow(),
      };
    }
    return { route: 'Login', nonce: c.nonce, user: signer.userId, signature };
  }

  /** A session good for a while yet, signing in again if needed. */
  async #currentSession(): Promise<Session> {
    const s = this.#session;
    if (s !== null && this.#now() < s.expiresAtMs - this.#renewBeforeMs) {
      const signer = this.#signer;
      // Another identity never gets the stored session.
      if (signer === null || equal(s.subject, signer.kind === 'member' ? signer.userId : signer.link)) return s;
    }
    if (this.#signer === null) throw new RelayError('Unauthenticated');
    return this.signIn(this.#signer);
  }

  // ------------------------------------------------------------ calls

  /** `GET /v1/lists`: every list this session may use (§6.5). */
  async lists(): Promise<readonly ListInfo[]> {
    return (await this.#authed({ route: 'Lists' }, 'Lists')).lists;
  }

  /**
   * One page of a list's log: the stamped entries from position `after`
   * (how many the client has read), at most `limit` (the relay caps it at
   * 1,000). `after + entries.length === len` means caught up; `len <
   * after` means the log went back (a rollback, 4-log.md).
   */
  async log(list: Uint8Array, after = 0, limit: number = CLIENT_DEFAULTS.fetchLimit): Promise<LogPage> {
    try {
      const a = await this.#authed({ route: 'Fetch', list, after, limit }, 'Entries');
      return { kind: 'entries', entries: a.entries, len: a.len, base: a.base };
    } catch (e) {
      if (e instanceof RelayError && e.base !== null) return { kind: 'compacted', base: e.base };
      throw e;
    }
  }

  /**
   * Fetches pages from `after` until caught up. Stops early (returning
   * what it has) at a page that brings nothing new.
   */
  async catchUp(list: Uint8Array, after = 0): Promise<LogPage> {
    const entries: Uint8Array[] = [];
    let base: number | null = null;
    for (;;) {
      const page = await this.log(list, after + entries.length);
      if (page.kind === 'compacted') return page;
      entries.push(...page.entries);
      base = page.base;
      if (page.entries.length === 0 || after + entries.length >= page.len) {
        return { kind: 'entries', entries, len: page.len, base };
      }
    }
  }

  /**
   * Appends entries (each one log entry as 4-log.md encodes it,
   * unstamped), in order, all or nothing. Answers the log's length after.
   * No deduplication: a call whose answer was lost and is sent again
   * lands twice. `device` is the sender's push device id (16 bytes).
   */
  async append(list: Uint8Array, entries: readonly Uint8Array[], options: { device?: Uint8Array } = {}): Promise<number> {
    const req: Request = { route: 'Append', list, entries, device: options.device ?? null };
    return (await this.#authed(req, 'Appended')).len;
  }

  /**
   * `POST /v1/watch`: waits (up to 25 s) until one of the lists is longer
   * than `read`, an invite arrives, or a file request; answers the lists
   * that need a round (none after 25 s).
   */
  async watch(lists: readonly { list: Uint8Array; read: number }[]): Promise<readonly Uint8Array[]> {
    return (await this.#authed({ route: 'Watch', lists }, 'Changed')).lists;
  }

  /** Registers a share link's public auth key (§6.7). */
  async putLink(list: Uint8Array, link: Uint8Array, authKey: Uint8Array): Promise<void> {
    await this.#authed({ route: 'PutLink', list, link, authKey }, 'Done');
  }

  /** Puts a pairing blob in the mailbox for a new device (§6.10, members only). */
  async sendPairing(channel: Uint8Array, blob: Uint8Array): Promise<void> {
    await this.#authed({ route: 'PutPairing', channel, blob }, 'Done');
  }

  /**
   * Takes the pairing blob from a channel (no session: the channel is the
   * capability). `null` if there is none yet (or it went, or was taken).
   */
  async takePairing(channel: Uint8Array): Promise<Uint8Array | null> {
    try {
      return (await this.#send({ route: 'GetPairing', channel }, null, 'Pairing')).blob;
    } catch (e) {
      if (e instanceof RelayError && e.code === 'NotFound') return null;
      throw e;
    }
  }

  /**
   * `GET /v1/moved`: the move statements whose new identity is this
   * session's, to tell which lists its predecessors created. The caller
   * MUST check each one's signatures. A relay without moves (`NotFound`,
   * `BadRequest`) gives none.
   */
  async moves(): Promise<readonly Uint8Array[]> {
    try {
      return (await this.#authed({ route: 'Moves' }, 'Moves')).statements;
    } catch (e) {
      if (e instanceof RelayError && (e.code === 'NotFound' || e.code === 'BadRequest')) return [];
      throw e;
    }
  }

  /**
   * Any request, answered with any `Response` (errors included, not
   * thrown). For routes this client has no method for; a session is
   * added when the route takes one.
   */
  async call(req: Request): Promise<Response> {
    const session = needsSession(req.route) ? await this.#currentSession() : null;
    return this.#exchange(req, session);
  }

  // ------------------------------------------------------------ plumbing

  /** A call with a session; on `Unauthenticated`, signs in again once. */
  async #authed<V extends Response['variant']>(req: Request, want: V): Promise<Answer<V>> {
    const session = await this.#currentSession();
    try {
      return await this.#send(req, session, want);
    } catch (e) {
      if (!(e instanceof RelayError) || e.code !== 'Unauthenticated' || this.#signer === null) throw e;
      // §6.3: on Unauthenticated a client drops its session and logs in again.
      this.#session = null;
      return this.#send(req, await this.signIn(this.#signer), want);
    }
  }

  async #send<V extends Response['variant']>(req: Request, session: Session | null, want: V): Promise<Answer<V>> {
    const res = await this.#exchange(req, session);
    if (res.variant === 'Error' || res.variant === 'Compacted') {
      const err =
        res.variant === 'Compacted'
          ? new RelayError('NoAccess', res.retryAfterMs, res.base)
          : new RelayError(res.code, res.retryAfterMs);
      if (err.code === 'Moved' && session !== null) this.#session = null;
      throw err;
    }
    if (res.variant !== want) throw new RelayUnreadable(200, `${req.route} answered ${res.variant}`);
    return res as Answer<V>;
  }

  async #exchange(req: Request, session: Session | null): Promise<Response> {
    // §6.2: after RateLimited, no call that takes from the same bucket
    // until the wait is over. Which bucket refused isn't always known, so,
    // as the reference does, no call at all: the round ends.
    const wait = this.#waitUntil - this.#now();
    if (wait > 0) throw new WaitBeforeRetry(req.route, wait);
    const parts = encodeRequest(req);
    const headers: Record<string, string> = {};
    if (parts.method !== 'GET') headers['Content-Type'] = 'application/octet-stream';
    if (session !== null) {
      if (session.origin !== this.origin) throw new Error('a session for another relay');
      headers['Authorization'] = `Bearer ${session.token}`;
    }
    const http = await this.#transport({
      method: parts.method,
      url: this.origin + parts.path,
      headers,
      body: parts.method === 'GET' ? null : parts.body,
    });
    let res: Response;
    try {
      res = decodeResponse(http.body);
    } catch (e) {
      if (e instanceof UnreadableResponse) throw new RelayUnreadable(http.status, e.message);
      throw e;
    }
    // §6.2 Responses: the body is the answer, whatever status came with it.
    if (res.variant === 'Error' && res.code === 'RateLimited' && res.retryAfterMs !== null) {
      this.#waitUntil = Math.max(this.#waitUntil, this.#now() + res.retryAfterMs);
    }
    return res;
  }
}

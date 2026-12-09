/**
 * The relay client (src/relay/client.ts) against a fake transport:
 * 6-relay.json `client-login`, and the session rules of §6.3.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fromHex, toHex } from '../src/bytes.ts';
import {
  encodeResponse,
  guestFromShareUrl,
  memberSigner,
  parseRequest,
  RelayClient,
  RelayError,
  RelayRefused,
  RelayUnreadable,
  statusOf,
  WaitBeforeRetry,
  type HttpRequest,
  type Response,
  type Transport,
} from '../src/relay/index.ts';
import { testVectors } from './vectors.ts';

const seedOf = (n: number): Uint8Array => new Uint8Array(32).fill(n);

interface Sent {
  method: string;
  path: string;
  body: string;
  bearer: string | null;
}

/** A transport that answers from a queue and records what was sent. */
function fakeRelay(origin: string, answers: (Response | { status: number; body: Uint8Array })[]) {
  const sent: Sent[] = [];
  const transport: Transport = async (req: HttpRequest) => {
    assert.ok(req.url.startsWith(origin), req.url);
    const auth = req.headers['Authorization'];
    sent.push({
      method: req.method,
      path: req.url.slice(origin.length),
      body: req.body === null ? '' : toHex(req.body),
      bearer: auth === undefined ? null : auth.replace(/^Bearer /, ''),
    });
    const a = answers.shift();
    if (a === undefined) throw new Error('the fake relay has no more answers');
    if ('variant' in a) return { status: statusOf(a), body: encodeResponse(a) };
    return a;
  };
  return { sent, transport };
}

const raw = (bodyHex: string) => ({ status: 200, body: fromHex(bodyHex) });
const EMPTY_LISTS: Response = { variant: 'Lists', lists: [] };

testVectors('6-relay', 'client-login', async (v) => {
  const i = v.input;
  const e = v.expect;
  const answers = [raw(i.challenge)];
  if (i.session !== undefined) answers.push(raw(i.session), { status: 200, body: encodeResponse(EMPTY_LISTS) });
  const { sent, transport } = fakeRelay(i.origin, answers);
  const client = new RelayClient(i.origin, transport);
  const signer = i.share_url !== undefined ? guestFromShareUrl(i.share_url) : memberSigner(seedOf(i.person));

  let signedIn = false;
  let refused: unknown = null;
  try {
    await client.signIn(signer, { registered: i.register_first !== true });
    signedIn = true;
  } catch (err) {
    refused = err;
  }

  assert.deepEqual(sent[0], e.challenge_request);
  if (!e.accepted) {
    assert.ok(refused instanceof RelayRefused, String(refused));
    assert.equal(sent.length, 1, 'sends nothing more');
    assert.equal(e.answer, null);
    return;
  }
  assert.deepEqual(sent[1], e.answer);
  // What we sent, the relay reads as the right route.
  const back = parseRequest(sent[1]!.method, sent[1]!.path, fromHex(sent[1]!.body));
  assert.equal(back.route, signer.kind === 'guest' ? 'LinkLogin' : i.register_first ? 'Register' : 'Login');
  if (e.session_accepted === undefined) return;
  assert.equal(signedIn, e.session_accepted);
  if (!e.session_accepted) {
    assert.ok(refused instanceof RelayRefused, String(refused));
    assert.equal(client.session, null);
    return;
  }
  await client.lists();
  assert.equal(sent[2]!.bearer, e.next_bearer);
  assert.equal(sent[2]!.path, '/v1/lists');
});

// -------------------------------------------------------- beyond the vectors

const ORIGIN = 'https://sync.example.org';
const challenge = (purpose: 'Register' | 'Login', powBits = 0): Response => ({
  variant: 'Challenge',
  origin: ORIGIN,
  purpose,
  nonce: new Uint8Array(32).fill(0x2a),
  issuedAtMs: 1_700_000_000_000,
  powBits,
});
const session = (token: string, ms = 86_400_000): Response => ({
  variant: 'Session',
  token,
  expiresInMs: ms,
  list: null,
});

test('6-relay client: a login answered Unregistered registers (§6.3 Log in)', async () => {
  const { sent, transport } = fakeRelay(ORIGIN, [
    challenge('Login'),
    { variant: 'Error', code: 'Unregistered', retryAfterMs: null },
    challenge('Register', 8),
    session('t'),
  ]);
  const client = new RelayClient(ORIGIN, transport);
  await client.signIn(memberSigner(seedOf(1)), { registered: true });
  assert.deepEqual(
    sent.map((s) => s.path),
    ['/v1/auth/challenge', '/v1/auth/login', '/v1/auth/challenge', '/v1/auth/register'],
  );
  const reg = parseRequest('POST', '/v1/auth/register', fromHex(sent[3]!.body));
  assert.equal(reg.route === 'Register' && reg.pow, 199);
});

test('6-relay client: the session is relative, renewed 5 minutes before its end, and dropped on Unauthenticated', async () => {
  let now = 1_000_000;
  const { sent, transport } = fakeRelay(ORIGIN, [
    challenge('Register'),
    session('t1', 3_600_000),
    EMPTY_LISTS,
    // 56 minutes later: within 5 minutes of the end, so it logs in again.
    challenge('Login'),
    session('t2'),
    EMPTY_LISTS,
    // The relay forgot it: Unauthenticated, log in again, repeat once.
    { variant: 'Error', code: 'Unauthenticated', retryAfterMs: null },
    challenge('Login'),
    session('t3'),
    EMPTY_LISTS,
  ]);
  const client = new RelayClient(ORIGIN, transport, { now: () => now });
  const s = await client.signIn(memberSigner(seedOf(2)));
  assert.equal(s.expiresAtMs, 1_000_000 + 3_600_000);
  await client.lists();
  now += 56 * 60_000;
  await client.lists();
  await client.lists();
  assert.deepEqual(
    sent.map((x) => `${x.path} ${x.bearer}`),
    [
      '/v1/auth/challenge null',
      '/v1/auth/register null',
      '/v1/lists t1',
      '/v1/auth/challenge null',
      '/v1/auth/login null',
      '/v1/lists t2',
      '/v1/lists t2',
      '/v1/auth/challenge null',
      '/v1/auth/login null',
      '/v1/lists t3',
    ],
  );
});

test('6-relay client: a stored session goes only to its own relay', async () => {
  const stored = {
    origin: 'https://other.example.org',
    subject: memberSigner(seedOf(1)).userId,
    kind: 'member' as const,
    token: 'secret',
    expiresAtMs: Date.now() + 86_400_000,
    list: null,
  };
  const { sent, transport } = fakeRelay(ORIGIN, [challenge('Login'), session('mine'), EMPTY_LISTS]);
  const client = new RelayClient(ORIGIN, transport, { session: stored });
  assert.equal(client.session, null);
  await client.signIn(memberSigner(seedOf(1)), { registered: true });
  await client.lists();
  assert.ok(sent.every((s) => s.bearer !== 'secret'));
});

test('6-relay client: a body that decodes is the answer, whatever the status (§6.2 Responses)', async () => {
  const { transport } = fakeRelay(ORIGIN, [{ status: 500, body: fromHex('01080101') }]);
  const client = new RelayClient(ORIGIN, transport);
  assert.deepEqual(await client.takePairing(new Uint8Array(16)), Uint8Array.of(1));
});

test('6-relay client: an unreadable body is like a network failure', async () => {
  for (const answer of [
    { status: 502, body: new TextEncoder().encode('<html>') },
    { status: 200, body: fromHex('0205') },
    { status: 200, body: fromHex('010f') },
  ]) {
    const { transport } = fakeRelay(ORIGIN, [answer]);
    const client = new RelayClient(ORIGIN, transport);
    await assert.rejects(client.takePairing(new Uint8Array(16)), RelayUnreadable);
  }
});

test('6-relay client: after RateLimited it waits before repeating the call (§6.2)', async () => {
  let now = 0;
  const { sent, transport } = fakeRelay(ORIGIN, [
    { variant: 'Error', code: 'RateLimited', retryAfterMs: 1500 },
    { variant: 'Pairing', blob: new Uint8Array([1]) },
  ]);
  const client = new RelayClient(ORIGIN, transport, { now: () => now });
  const ch = new Uint8Array(16);
  await assert.rejects(client.takePairing(ch), (e: unknown) => e instanceof RelayError && e.retryAfterMs === 1500);
  now = 1499;
  await assert.rejects(client.takePairing(ch), WaitBeforeRetry);
  assert.equal(sent.length, 1);
  now = 1500;
  assert.deepEqual(await client.takePairing(ch), new Uint8Array([1]));
});

test('6-relay client: a fetch before the base is Compacted; a relay without a base sends null', async () => {
  const list = fromHex('a1a1a1a1a1a141a1a1a1a1a1a1a1a1a1');
  const { sent, transport } = fakeRelay(ORIGIN, [
    challenge('Register'),
    session('t'),
    { status: 403, body: fromHex('0107040005') },
    { status: 200, body: fromHex('010400e807') },
  ]);
  const client = new RelayClient(ORIGIN, transport);
  await client.signIn(memberSigner(seedOf(3)));
  assert.deepEqual(await client.log(list, 0), { kind: 'compacted', base: 5 });
  assert.deepEqual(await client.log(list, 1000), { kind: 'entries', entries: [], len: 1000, base: null });
  assert.equal(sent[2]!.path, '/v1/lists/a1a1a1a1-a1a1-41a1-a1a1-a1a1a1a1a1a1/entries?after=0&limit=500');
});

test('6-relay client: origins', () => {
  const t: Transport = async () => ({ status: 200, body: new Uint8Array() });
  assert.throws(() => new RelayClient('https://sync.todomu.app/', t));
  assert.throws(() => new RelayClient('https://sync.todomu.app/v1', t));
  assert.throws(() => new RelayClient('http://sync.todomu.app', t));
  new RelayClient('http://127.0.0.1:8797', t);
  new RelayClient('http://localhost:8080', t);
  new RelayClient('https://sync.todomu.app', t);
});

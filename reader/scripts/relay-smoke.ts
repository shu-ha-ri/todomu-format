/**
 * A live check of src/relay against a running relay (6-relay.md).
 *
 *   node scripts/relay-smoke.ts [origin]       (default http://127.0.0.1:8797)
 *
 * With a fresh identity: registers, signs in again by login (on a new
 * client), lists its lists (none). Then a login for an identity the relay
 * has never seen (Unregistered, so the client registers), pairing through
 * the relay's mailbox, and person 1 of the vectors creating list A with
 * the genesis from 6-relay.json, fetching it back stamped, and watching.
 * Exits non-zero on the first disagreement.
 */

import { readFileSync } from 'node:fs';
import { concat, fromHex, toHex } from '../src/bytes.ts';
import { newPairingRequest, openPairing, sealPairing } from '../src/keys/index.ts';
import {
  memberSigner,
  parseRequest,
  parseServedEntry,
  RelayClient,
  RelayError,
  type HttpRequest,
  type Transport,
} from '../src/relay/index.ts';

const origin = process.argv[2] ?? 'http://127.0.0.1:8797';
const log: string[] = [];
let lastRetryAfter: string | null = null;

function check(ok: boolean, what: string): void {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
  if (!ok) {
    console.log(log.slice(-6).join('\n'));
    process.exit(1);
  }
}

/** fetch, plus checks of what every answer carries (§6.1). */
function checkedTransport(): Transport {
  return async (req: HttpRequest) => {
    const res = await fetch(req.url, {
      method: req.method,
      headers: req.headers,
      body: req.body === null ? null : (req.body as Uint8Array<ArrayBuffer>),
    });
    const body = new Uint8Array(await res.arrayBuffer());
    log.push(`${req.method} ${req.url.slice(origin.length)} -> ${res.status} ${toHex(body).slice(0, 80)}`);
    const ct = res.headers.get('content-type');
    const cc = res.headers.get('cache-control');
    if (ct !== 'application/octet-stream') check(false, `Content-Type ${ct} on ${req.url}`);
    if (cc !== 'no-store') check(false, `Cache-Control ${cc} on ${req.url}`);
    if (res.status === 429 && res.headers.get('retry-after') === null) check(false, 'Retry-After on a 429');
    lastRetryAfter = res.headers.get('retry-after');
    return { status: res.status, body };
  };
}

const transport = checkedTransport();

// The relay is up and speaks /v1.
const health = await fetch(`${origin}/health`);
check(health.status === 200 && (await health.text()) === 'ok', 'GET /health answers 200 ok');

// 1. A fresh identity registers (proof of work), and lists its lists.
const seed = crypto.getRandomValues(new Uint8Array(32));
const me = memberSigner(seed);
const a = new RelayClient(origin, transport);
const s1 = await a.signIn(me);
check(log.some((l) => l.startsWith('POST /v1/auth/register -> 200')), 'registered a fresh identity (Register challenge, proof of work)');
check(s1.list === null && s1.token.length > 0, 'a member session: a token and no list');
check(Math.abs(s1.expiresAtMs - Date.now() - 86_400_000) < 60_000, 'the session lasts 24 hours');
const lists = await a.lists();
check(lists.length === 0, `GET /v1/lists: ${lists.length} lists`);

// 2. The same identity on another client logs in (no proof of work).
const b = new RelayClient(origin, transport);
await b.signIn(me, { registered: true });
check(log.at(-1)!.startsWith('POST /v1/auth/login -> 200'), 'logged in again with a Login challenge');
check((await b.lists()).length === 0, 'and lists its lists again');

// 3. A login for an identity the relay never saw: Unregistered, then register.
const stranger = memberSigner(crypto.getRandomValues(new Uint8Array(32)));
const c = new RelayClient(origin, transport);
await c.signIn(stranger, { registered: true });
check(
  log.slice(-4).map((l) => l.split(' -> ')[0] + ' ' + l.split(' -> ')[1]!.slice(0, 3)).join(', ') ===
    'POST /v1/auth/challenge 200, POST /v1/auth/login 404, POST /v1/auth/challenge 200, POST /v1/auth/register 200',
  'a login for an unknown identity is Unregistered (404) and the client registers',
);

// 4. A stale token: Unauthenticated, and the client logs in again.
const e = new RelayClient(origin, transport, { session: { ...s1, token: 'not-a-token' } });
try {
  await e.lists();
  check(false, 'a bad token is refused');
} catch (err) {
  check(err instanceof RelayError && err.code === 'Unauthenticated', 'a bad token without a signer: Unauthenticated');
}

// 5. Pairing through the relay's mailbox.
const req = newPairingRequest();
check((await b.takePairing(req.channel)) === null, 'an empty pairing channel is NotFound');
await a.sendPairing(req.channel, sealPairing({ seed, recoverySecret: null, origin }, { channel: req.channel, public: req.public }));
const blob = await new RelayClient(origin, transport).takePairing(req.channel);
check(blob !== null, 'GET /v1/pair/{channel} without a session gives the blob');
const got = openPairing(concat(req.channel, req.secret), blob!);
check(toHex(got.seed) === toHex(seed) && got.origin === origin, 'the new device opens the identity');
check((await b.takePairing(req.channel)) === null, 'the blob is taken once');

// 6. Person 1 of the vectors creates list A with the vectors' genesis.
const vectors = JSON.parse(readFileSync(new URL('../../docs/spec/vectors/6-relay.json', import.meta.url), 'utf8'));
const exchange = vectors.vectors.find((v: { name: string }) => v.name === 'relay-appends-all-or-nothing');
const first = exchange.input.calls[0];
const parsed = parseRequest(first.method, first.path, fromHex(first.body));
if (parsed.route !== 'Append') throw new Error('expected an append');
const p1 = new RelayClient(origin, transport);
await p1.signIn(memberSigner(new Uint8Array(32).fill(1)), { registered: true });
const before = (await p1.lists()).find((l) => toHex(l.id) === toHex(parsed.list));
if (before === undefined) {
  const len = await p1.append(parsed.list, parsed.entries);
  check(len === 1, 'a genesis creates list A: Appended { len: 1 }');
} else {
  console.log('     (list A exists from an earlier run)');
}
const mine = (await p1.lists()).find((l) => toHex(l.id) === toHex(parsed.list));
check(mine !== undefined && toHex(mine.creator) === toHex(memberSigner(new Uint8Array(32).fill(1)).userId), 'list A is listed, its creator person 1');
const page = await p1.log(parsed.list, 0, 10);
check(page.kind === 'entries' && page.base === 0 && page.len >= 1, 'a fetch gives the entries, the length and base 0');
if (page.kind === 'entries') {
  const served = parseServedEntry(page.entries[0]!);
  check(toHex(served.entry) === toHex(parsed.entries[0]!), 'the genesis comes back as uploaded');
  check(Math.abs(served.hour - Math.floor(Date.now() / 3_600_000)) <= 1, `stamped with this hour (${served.hour})`);
}
const changed = await p1.watch([{ list: parsed.list, read: 0 }]);
check(changed.length === 1, 'a watch from 0 answers at once, naming list A');
try {
  await a.log(parsed.list, 0, 10);
  check(false, "someone else's list is refused");
} catch (err) {
  check(err instanceof RelayError && err.code === 'NoAccess', "someone else's list: NoAccess");
}
check((await a.lists()).length === 0, "and isn't in anyone else's listing");

// 7. Rate limits: the logins bucket (30 a minute per address) runs out,
// RateLimited carries retry_after_ms, and Retry-After in whole seconds,
// rounded up.
let limited = null;
for (let i = 0; i < 40 && limited === null; i++) {
  const r = await a.call({ route: 'Challenge', purpose: 'Login' });
  if (r.variant === 'Error' && r.code === 'RateLimited') limited = r;
}
check(limited !== null && limited.retryAfterMs !== null, `Login challenges run out: RateLimited, retry after ${limited?.retryAfterMs} ms`);
check(
  lastRetryAfter === String(Math.ceil(limited!.retryAfterMs! / 1000)),
  `Retry-After: ${lastRetryAfter} (whole seconds, rounded up)`,
);

console.log('all live checks passed');

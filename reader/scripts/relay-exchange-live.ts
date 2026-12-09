/**
 * Runs one of 6-relay.json's `relay-exchange` vectors through this
 * client against a live relay with a fresh data directory, and compares
 * every answer. Those vectors are for relays; a client can't run them on
 * its own, but against a real relay they check this client's requests
 * and its reading of the answers end to end.
 *
 *   node scripts/relay-exchange-live.ts <vector-name> [origin]
 *
 * Differences from the vector's own setting, allowed for: the relay's
 * clock (stamps carry the hour now, not the vector's `now_ms`), its proof
 * of work (the client solves whatever it asks) and its rate limits (the
 * vectors' calls stay within the default bursts).
 */

import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { fromHex } from '../src/bytes.ts';
import { fetchTransport, memberSigner, parseRequest, RelayClient, type Response } from '../src/relay/index.ts';
import { responseJson } from '../test/relay-json.ts';

const name = process.argv[2];
const origin = process.argv[3] ?? 'http://127.0.0.1:8797';
const file = JSON.parse(readFileSync(new URL('../../docs/spec/vectors/6-relay.json', import.meta.url), 'utf8'));
const v = file.vectors.find((x: { name: string; kind: string }) => x.name === name && x.kind === 'relay-exchange');
if (v === undefined) throw new Error(`no relay-exchange vector ${name}`);

const client = new RelayClient(origin, fetchTransport());
const session = await client.signIn(memberSigner(new Uint8Array(32).fill(v.input.person)));
let ok = Math.abs(session.expiresAtMs - Date.now() - v.expect.session_expires_in_ms) < 60_000;
console.log(`${ok ? 'ok  ' : 'FAIL'} session lasts ${v.expect.session_expires_in_ms} ms`);

/** A stamped entry with its hour blanked: the live relay's clock isn't the vector's. */
function unstamped(r: Response): Response {
  if (r.variant !== 'Entries') return r;
  return { ...r, entries: r.entries.map((e) => Uint8Array.of(e[0]!, 0, 0, 0, 0, ...e.subarray(5))) };
}
function unstampedJson(j: Record<string, unknown>): Record<string, unknown> {
  if (j['variant'] !== 'Entries') return j;
  return { ...j, entries: (j['entries'] as string[]).map((e) => e.slice(0, 2) + '00000000' + e.slice(10)) };
}

for (const [i, call] of (v.input.calls as { method: string; path: string; body: string }[]).entries()) {
  const req = parseRequest(call.method, call.path, fromHex(call.body));
  const got = await client.call(req);
  const want = v.expect.answers[i];
  const same = isDeepStrictEqual(responseJson(unstamped(got)), unstampedJson(want.response));
  console.log(`${same ? 'ok  ' : 'FAIL'} ${call.method} ${call.path} (${req.route}) -> ${got.variant}`);
  if (!same) {
    console.log('  want', JSON.stringify(want.response));
    console.log('  got ', JSON.stringify(responseJson(got)));
  }
  ok &&= same;
}
console.log(ok ? `${name}: every answer as the vector says` : `${name}: DIFFERS`);
process.exit(ok ? 0 : 1);

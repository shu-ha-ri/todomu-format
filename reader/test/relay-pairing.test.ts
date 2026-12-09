/**
 * Pairing through the relay's mailbox (6-relay.md §6.10), sealed with
 * src/keys (5-keys.md §5.3), end to end through a fake mailbox. The
 * pairing vectors themselves run in keys.test.ts.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { startPairing, takePairing } from '../src/account/index.ts';
import { concat, toHex } from '../src/bytes.ts';
import { formatPairingLink, newPairingRequest, openPairing, parsePairingLink, sealPairing } from '../src/keys/index.ts';
import {
  encodeResponse,
  memberSigner,
  parseRequest,
  RelayClient,
  statusOf,
  type Response,
  type Transport,
} from '../src/relay/index.ts';

test('relay pairing: a new device gets the identity through the mailbox', async () => {
  const origin = 'https://sync.example.org';
  const mailbox = new Map<string, Uint8Array>();
  const transport: Transport = async (req) => {
    const r = parseRequest(req.method, req.url.slice(origin.length), req.body ?? new Uint8Array());
    let a: Response;
    if (r.route === 'Challenge') {
      a = { variant: 'Challenge', origin, purpose: r.purpose, nonce: new Uint8Array(32), issuedAtMs: 0, powBits: 0 };
    } else if (r.route === 'Register') {
      a = { variant: 'Session', token: 't', expiresInMs: 86_400_000, list: null };
    } else if (r.route === 'PutPairing') {
      assert.equal(req.headers['Authorization'], 'Bearer t');
      mailbox.set(toHex(r.channel), r.blob);
      a = { variant: 'Done' };
    } else if (r.route === 'GetPairing') {
      assert.equal(req.headers['Authorization'], undefined);
      const blob = mailbox.get(toHex(r.channel));
      mailbox.delete(toHex(r.channel));
      a = blob === undefined ? { variant: 'Error', code: 'NotFound', retryAfterMs: null } : { variant: 'Pairing', blob };
    } else {
      throw new Error(r.route);
    }
    return { status: statusOf(a), body: encodeResponse(a) };
  };

  // The new device shows its link; it isn't signed in.
  const request = newPairingRequest();
  const fresh = new RelayClient(origin, transport);
  assert.equal(await fresh.takePairing(request.channel), null);
  const link = formatPairingLink('https://todomu.app', request);

  // The device holding the identity seals it to the link.
  const seed = new Uint8Array(32).fill(5);
  const old = new RelayClient(origin, transport);
  await old.signIn(memberSigner(seed));
  const target = parsePairingLink(link);
  await old.sendPairing(target.channel, sealPairing({ seed, recoverySecret: null, origin }, target));

  const blob = await fresh.takePairing(request.channel);
  assert.ok(blob !== null);
  const got = openPairing(concat(request.channel, request.secret), blob);
  assert.deepEqual(got.seed, seed);
  assert.equal(got.origin, origin);
  assert.deepEqual(memberSigner(got.seed).userId, memberSigner(seed).userId);
  assert.equal(await fresh.takePairing(request.channel), null, 'taken once');
});

// 5-keys.md §5.3: the link is on a base that names no relay; the new
// device asks the relay it is set to use, then syncs with the payload's
// origin, or with the relay it asked when that is empty.
test('account pairing: the link is on todomu.app; the device syncs with the payload origin', async () => {
  const asked = 'http://127.0.0.1:8796';
  for (const [payloadOrigin, want] of [
    ['https://sync.example.org', 'https://sync.example.org'],
    ['', asked],
  ] as const) {
    const { request, link } = startPairing();
    assert.ok(link.startsWith('https://todomu.app/pair#'), link);
    assert.ok(startPairing('https://example.org').link.startsWith('https://example.org/pair#'));
    const seed = new Uint8Array(32).fill(7);
    const blob = sealPairing({ seed, recoverySecret: null, origin: payloadOrigin }, parsePairingLink(link));
    const urls: string[] = [];
    const transport: Transport = async (req) => {
      urls.push(req.url);
      const r = parseRequest(req.method, req.url.slice(asked.length), req.body ?? new Uint8Array());
      assert.equal(r.route, 'GetPairing');
      const a: Response = { variant: 'Pairing', blob };
      return { status: statusOf(a), body: encodeResponse(a) };
    };
    const state = await takePairing(asked, transport, request);
    assert.ok(state !== null);
    assert.ok(urls.every((u) => u.startsWith(`${asked}/`)), 'asks the relay it is set to use');
    assert.equal(state.origin, want);
    assert.equal(state.seed, toHex(seed));
  }
});

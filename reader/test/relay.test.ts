/**
 * 6-relay.json: bodies, routes, signing in, proof of work, receive stamps
 * and limits (src/relay).
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sha256 } from '@noble/hashes/sha2.js';
import { equal, fromHex, toHex } from '../src/bytes.ts';
import {
  authMessage,
  decodeChunkDownload,
  decodeResponse,
  encodeRequest,
  encodeResponse,
  ERROR_STATUS,
  LIMITS,
  leadingZeroBits,
  linkSigner,
  memberSigner,
  needsSession,
  parseRequest,
  parseServedEntry,
  powInput,
  powValid,
  POW_MAX_BITS,
  RELAY_DEFAULTS,
  RequestRefused,
  ServedEntryRefused,
  signedPurpose,
  solvePow,
  stampEntry,
  hourOf,
  UnreadableResponse,
  verifyAuth,
  type Challenge,
  type Request,
  type Response,
} from '../src/relay/index.ts';
import { requestJson, responseJson } from './relay-json.ts';
import { testVectors, vectorsOf } from './vectors.ts';

const hex = toHex;
const seedOf = (n: number): Uint8Array => new Uint8Array(32).fill(n);

// ------------------------------------------------------------ responses

testVectors('6-relay', 'response-body', (v) => {
  const body = fromHex(v.input.body);
  const chunkStatus: number | undefined = v.input.get_chunk_status;
  const r = chunkStatus === undefined ? decodeResponse(body) : decodeChunkDownload(chunkStatus, body);
  assert.deepEqual(responseJson(r), v.expect.response);
  assert.equal(chunkStatus ?? statusOfJson(r), v.expect.status);
  const written = encodeResponse(r);
  if (v.expect.canonical === false) {
    // Our encoding, followed by bytes to ignore.
    assert.ok(body.length > written.length && equal(body.subarray(0, written.length), written), 'a prefix');
  } else {
    assert.equal(hex(written), v.input.body);
  }
  if (v.expect.older_reader !== undefined) {
    assert.deepEqual(responseJson(decodeResponse(body, { olderReader: true })), v.expect.older_reader);
  }
});

function statusOfJson(r: Response): number {
  if (r.variant === 'Error') return ERROR_STATUS[r.code];
  return r.variant === 'Compacted' ? 403 : 200;
}

testVectors('6-relay', 'response-unreadable', (v) => {
  assert.equal(v.expect.readable, false);
  assert.throws(() => decodeResponse(fromHex(v.input.body)), UnreadableResponse);
});

testVectors('6-relay', 'error-codes', (v) => {
  const codes = (v.input.bodies as string[]).map((b) => {
    const r = decodeResponse(fromHex(b));
    assert.equal(r.variant, 'Error');
    if (r.variant !== 'Error') throw new Error('unreachable');
    assert.equal(hex(encodeResponse(r)), b);
    return { code: r.code, status: ERROR_STATUS[r.code] };
  });
  assert.deepEqual(codes, v.expect.codes);
});

// ------------------------------------------------------------- requests

testVectors('6-relay', 'request-http', (v) => {
  const { method, path, body } = v.input;
  const req = parseRequest(method, path, fromHex(body));
  assert.deepEqual(requestJson(req), v.expect.request);
  assert.equal(needsSession(req.route), v.expect.needs_session);
  const back = encodeRequest(req);
  if (v.expect.canonical) {
    assert.deepEqual({ method: back.method, path: back.path, body: hex(back.body) }, { method, path, body });
  } else {
    // Not canonical: written back, it still reads as the same request.
    assert.deepEqual(requestJson(parseRequest(back.method, back.path, back.body)), v.expect.request);
  }
});

testVectors('6-relay', 'request-refused', (v) => {
  const { method, path, body } = v.input;
  assert.throws(
    () => parseRequest(method, path, fromHex(body)),
    (e: unknown) => {
      assert.ok(e instanceof RequestRefused, String(e));
      assert.deepEqual({ error: e.error, because: e.because }, v.expect);
      return true;
    },
  );
});

// -------------------------------------------------------------- signing

function challengeOf(bodyHex: string): Challenge {
  const r = decodeResponse(fromHex(bodyHex));
  assert.equal(r.variant, 'Challenge');
  return r as Challenge;
}

testVectors('6-relay', 'auth-signature', async (v) => {
  const c = challengeOf(v.input.challenge);
  const s = v.input.signer;
  const signer =
    s.person !== undefined
      ? memberSigner(seedOf(s.person))
      : linkSigner(fromHex(s.link_secret), fromHex(s.link), new Uint8Array(16));
  const publicKey = signer.kind === 'member' ? signer.signKey : signer.authKey;
  const signature = await signer.sign(authMessage(c));
  assert.deepEqual(
    { signed_purpose: signedPurpose(c.purpose), public_key: hex(publicKey), signature: hex(signature) },
    v.expect,
  );
  assert.ok(verifyAuth(c, publicKey, signature));
});

testVectors('6-relay', 'auth-verify', (v) => {
  const c = challengeOf(v.input.challenge);
  assert.equal(verifyAuth(c, fromHex(v.input.public_key), fromHex(v.input.signature)), v.expect.valid);
});

test('6-relay auth message layout (§6.3 The signature)', () => {
  const c = challengeOf(vectorsOf('6-relay', 'auth-verify')[0]!.input.challenge);
  const m = authMessage(c);
  const origin = 'https://sync.todomu.app';
  assert.equal(
    hex(m),
    hex(new TextEncoder().encode('todomu/v1/auth\0')) +
      '0102' +
      '0000018bcfe56800' +
      '2a'.repeat(32) +
      origin.length.toString(16).padStart(4, '0') +
      hex(new TextEncoder().encode(origin)),
  );
});

// --------------------------------------------------------- proof of work

testVectors('6-relay', 'pow', (v) => {
  const nonce = fromHex(v.input.nonce);
  const input = powInput(nonce, v.input.solution);
  const digest = sha256(input);
  assert.deepEqual(
    {
      hashed: hex(input),
      digest: hex(digest),
      zero_bits: leadingZeroBits(digest),
      valid: powValid(nonce, v.input.solution, v.input.bits),
    },
    v.expect,
  );
});

testVectors('6-relay', 'pow-solve', (v) => {
  assert.equal(POW_MAX_BITS, v.expect.max_bits);
  assert.equal(solvePow(fromHex(v.input.nonce), v.input.bits), v.expect.solution);
});

// --------------------------------------------------------------- stamps

testVectors('6-relay', 'receive-stamp', (v) => {
  const entry = fromHex(v.input.entry);
  const served = stampEntry(v.input.received_at_ms, entry);
  assert.equal(hourOf(v.input.received_at_ms), v.expect.hour);
  assert.equal(hex(served), v.expect.served);
  const back = parseServedEntry(served);
  assert.equal(back.hour, v.expect.hour);
  assert.equal(hex(back.entry), v.input.entry);
});

testVectors('6-relay', 'served-entry-refused', (v) => {
  assert.throws(
    () => parseServedEntry(fromHex(v.input.served)),
    (e: unknown) => e instanceof ServedEntryRefused && e.refusal === v.expect.refused,
  );
});

// --------------------------------------------------------------- limits

testVectors('6-relay', 'limits', (v) => {
  const e = v.expect;
  assert.deepEqual(
    {
      body_version: LIMITS.bodyVersion,
      received_version: LIMITS.receivedVersion,
      pow_max_bits: LIMITS.powMaxBits,
      max_chunk: LIMITS.maxChunk,
      max_chunk_hashes: LIMITS.maxChunkHashes,
      max_pairing_blob: LIMITS.maxPairingBlob,
      max_help_blob: LIMITS.maxHelpBlob,
      max_help_parts: LIMITS.maxHelpParts,
      max_help_parts_total: LIMITS.maxHelpPartsTotal,
      max_push_token: LIMITS.maxPushToken,
      max_sealed_invite: LIMITS.maxSealedInvite,
      max_snapshot_entry: LIMITS.maxSnapshotEntry,
      max_webpush_endpoint: LIMITS.maxWebPushEndpoint,
      max_webpush_entries: LIMITS.maxWebPushEntries,
      webpush_payload: LIMITS.webPushPayload,
      webpush_ahead_minutes: LIMITS.webPushAheadMinutes,
      file_stay_ms: LIMITS.fileStayMs,
      help_stay_ms: LIMITS.helpStayMs,
      relay: {
        challenge_ttl_ms: RELAY_DEFAULTS.challengeTtlMs,
        compact_at_bytes: RELAY_DEFAULTS.compactAtBytes,
        compact_at_entries: RELAY_DEFAULTS.compactAtEntries,
        link_pow_bits: RELAY_DEFAULTS.linkPowBits,
        max_batch: RELAY_DEFAULTS.maxBatch,
        max_entry_bytes: RELAY_DEFAULTS.maxEntryBytes,
        max_fetch: RELAY_DEFAULTS.maxFetch,
        max_list_bytes: RELAY_DEFAULTS.maxListBytes,
        max_list_entries: RELAY_DEFAULTS.maxListEntries,
        max_list_file_bytes: RELAY_DEFAULTS.maxListFileBytes,
        max_lists_per_user: RELAY_DEFAULTS.maxListsPerUser,
        max_snapshot_bytes: RELAY_DEFAULTS.maxSnapshotBytes,
        max_watch: RELAY_DEFAULTS.maxWatch,
        register_pow_bits: RELAY_DEFAULTS.registerPowBits,
        session_ttl_ms: RELAY_DEFAULTS.sessionTtlMs,
      },
    },
    e,
  );
});

// --------------------------------------------------- beyond the vectors

test('6-relay the spec\'s own examples (§6.2 Responses)', () => {
  assert.deepEqual(decodeResponse(fromHex('0105')), { variant: 'Done' });
  assert.deepEqual(responseJson(decodeResponse(fromHex('010600'))), { variant: 'Changed', lists: [] });
  assert.deepEqual(decodeResponse(fromHex('01070400')), { variant: 'Error', code: 'NoAccess', retryAfterMs: null });
  assert.deepEqual(decodeResponse(fromHex('01070901dc0b')), { variant: 'Error', code: 'RateLimited', retryAfterMs: 1500 });
});

test('6-relay a body cut short is unreadable', () => {
  assert.throws(() => decodeResponse(fromHex('0103')), UnreadableResponse);
  assert.throws(() => decodeResponse(new Uint8Array(0)), UnreadableResponse);
});

test('6-relay every request a client writes, the relay reads back', () => {
  const list = fromHex('a1a1a1a1a1a141a1a1a1a1a1a1a1a1a1');
  const reqs: Request[] = [
    { route: 'Challenge', purpose: 'LinkAccess' },
    { route: 'Fetch', list, after: 0, limit: 0 },
    { route: 'Append', list, entries: [], device: null },
    { route: 'Watch', lists: [] },
    { route: 'Wanted', lists: [list] },
    { route: 'PutPush', device: new Uint8Array(16), service: 'Fcm', token: new Uint8Array([1]) },
    { route: 'PutHelp', request: new Uint8Array(16).fill(3), blob: new Uint8Array([9]) },
    { route: 'GetChunk', list, hash: new Uint8Array(32).fill(7) },
    { route: 'WebPushKey' },
  ];
  for (const r of reqs) {
    const p = encodeRequest(r);
    assert.deepEqual(parseRequest(p.method, p.path, p.body), r);
  }
});

/**
 * Section 4 (docs/spec/4-log.md): stored entries, log entries, the sealed
 * envelope and the chain, against 4-log.json, plus the spec's own
 * examples and round trips.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { concat, fromHex, toHex } from '../src/bytes.ts';
import { chainOver, chainStart } from '../src/log/chain.ts';
import { ed25519Sign as edSign, paddedLen, pad, unpad } from '../src/keys/index.ts';
import {
  EntryError,
  capWallMs,
  decodeEntry,
  decodeReceived,
  encodeEntry,
  encodeReceived,
  latestMs,
  type LogEntry,
} from '../src/log/entry.ts';
import { EnvelopeError, OP_CONTEXT, openEnvelope, sealEnvelope, type SignerDirectory } from '../src/log/envelope.ts';
import { identityFromSeed } from '../src/log/keys.ts';
import { parseOwners, signOwners } from '../src/log/owners.ts';
import { parseSnapshot, writeSnapshot } from '../src/log/snapshot.ts';
import { testVectors } from './vectors.ts';

/** An entry as the vectors write it (vectors README, `log-entry`). */
function entryJson(e: LogEntry): Record<string, unknown> {
  switch (e.kind) {
    case 'Op':
      return { kind: 'Op', blob: toHex(e.blob) };
    case 'Snapshot':
      return { kind: 'Snapshot', snapshot: toHex(e.snapshot) };
    case 'KeyEpoch':
      return {
        kind: 'KeyEpoch',
        announcement: toHex(e.announcement),
        member_wraps: e.memberWraps.map(([u, w]) => [toHex(u), toHex(w)]),
        link_wraps: e.linkWraps.map(([l, w]) => [toHex(l), toHex(w)]),
      };
    case 'KeyGrant':
      return {
        kind: 'KeyGrant',
        to: 'member' in e.to ? { member: toHex(e.to.member) } : { link: toHex(e.to.link) },
        wraps: e.wraps.map(([n, w]) => [n, toHex(w)]),
        signer_sign: toHex(e.signerSign),
        signer_agree: toHex(e.signerAgree),
        signature: toHex(e.signature),
      };
    case 'Owners':
      return { kind: 'Owners', statement: toHex(e.statement) };
    case 'Invite':
      return { kind: 'Invite', to: toHex(e.to), sealed: toHex(e.sealed) };
    case 'Moved':
      return { kind: 'Moved', statement: toHex(e.statement) };
  }
}

function errorOf(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    if (e instanceof EntryError) return e.display;
    if (e instanceof EnvelopeError) return e.name;
    throw e;
  }
  assert.fail('expected an error');
}


testVectors('4-log', 'received', (v) => {
  const bytes = fromHex(v.input.bytes);
  if ('error' in v.expect) {
    assert.equal(errorOf(() => decodeReceived(bytes)), v.expect.error);
    return;
  }
  const r = decodeReceived(bytes);
  assert.equal(r.hour, v.expect.hour);
  assert.equal(latestMs(r.hour), v.expect.latest_ms);
  assert.deepEqual(entryJson(decodeEntry(r.entryBytes)), v.expect.entry);
  assert.equal(toHex(encodeReceived(r.hour, r.entryBytes)), v.input.bytes);
});

testVectors('4-log', 'log-entry', (v) => {
  const bytes = fromHex(v.input.bytes);
  if ('error' in v.expect) {
    assert.equal(errorOf(() => decodeEntry(bytes)), v.expect.error);
    return;
  }
  const entry = decodeEntry(bytes);
  assert.deepEqual(entryJson(entry), v.expect.entry);
  // Written again in the shortest form, it decodes the same.
  const again = encodeEntry(entry);
  assert.deepEqual(entryJson(decodeEntry(again)), v.expect.entry);
  if (v.name !== 'entry-trailing-bytes' && v.name !== 'entry-long-varint') assert.equal(toHex(again), v.input.bytes);
});

interface EnvelopeInput {
  list: string;
  context: string;
  keys: { epoch: number; key: string }[];
  members: { user: string; sign: string; agree: string }[];
  blob: string;
}

function directoryOf(members: EnvelopeInput['members']): SignerDirectory {
  return {
    member: (userId) => {
      const m = members.find((m) => m.user === toHex(userId));
      return m === undefined ? undefined : { sign: fromHex(m.sign), agree: fromHex(m.agree) };
    },
    link: () => undefined,
  };
}

testVectors<EnvelopeInput>('4-log', 'envelope-open', (v) => {
  const keys = new Map(v.input.keys.map((k) => [k.epoch, fromHex(k.key)]));
  const open = () =>
    openEnvelope(fromHex(v.input.blob), fromHex(v.input.list), v.input.context, (e) => keys.get(e), directoryOf(v.input.members));
  if ('error' in v.expect) {
    assert.equal(errorOf(open), v.expect.error);
    return;
  }
  const o = open();
  assert.equal(o.author.kind, 'member');
  assert.deepEqual({ member: o.author.kind === 'member' ? toHex(o.author.userId) : null }, v.expect.author);
  assert.equal(o.epoch, v.expect.epoch);
  assert.equal(toHex(o.payload), v.expect.payload);
});

testVectors<{ list: string; entries: string[] }>('4-log', 'log-chain', (v) => {
  const list = fromHex(v.input.list);
  const heads = chainOver(chainStart(list), 0, v.input.entries.map(fromHex));
  assert.deepEqual(heads.map(toHex), v.expect.heads);
});

// ---- The spec's examples and round trips

const LIST = fromHex('11111111111141119111111111111111');
const SEED = Uint8Array.from({ length: 32 }, (_, i) => i);

test('4.4.4: the example blob, sealed again with its nonce, is the same bytes', () => {
  const me = identityFromSeed(SEED);
  assert.equal(toHex(me.userId), 'ea9c82e274ec886eb8dbfb2d1c38dd75707660f60c1d9fdaff6db72b342b542a');
  const blob = sealEnvelope(
    new Uint8Array(32).fill(0x22),
    LIST,
    7,
    OP_CONTEXT,
    { kind: 'member', userId: me.userId, signSeed: me.signSeed },
    new TextEncoder().encode('hello'),
    new Uint8Array(24).fill(0x33),
  );
  assert.equal(blob.length, 301);
  assert.ok(toHex(blob).startsWith('0100000007' + '33'.repeat(24) + '93fbcef14726116a2876b170a5cbb71f'));
  assert.ok(toHex(blob).endsWith('8c321217330dad97f8fdba33aa'));
});

test('4.4.2: padded lengths and padding', () => {
  assert.equal(paddedLen(1), 256);
  assert.equal(paddedLen(256), 256);
  assert.equal(paddedLen(257), 272);
  assert.equal(paddedLen(513), 544);
  assert.equal(paddedLen(1000), 1024);
  const p = pad(Uint8Array.of(1, 2, 0));
  assert.equal(p.length, 256);
  assert.deepEqual(unpad(p), Uint8Array.of(1, 2, 0));
  assert.throws(() => unpad(new Uint8Array(256)));
  assert.throws(() => unpad(Uint8Array.of(1, 0x81, 0)));
  // The padded length isn't checked.
  assert.deepEqual(unpad(Uint8Array.of(7, 0x80, 0, 0)), Uint8Array.of(7));
});

test('4.3.3: a snapshot of 07 07 07 is the entry 01 00 04 fe 07 07 07', () => {
  assert.equal(toHex(encodeEntry({ kind: 'Snapshot', snapshot: Uint8Array.of(7, 7, 7) })), '010004fe070707');
});

test('4.2: the cap is the end of the hour plus 10 minutes', () => {
  assert.equal(capWallMs(10n ** 15n, 0), 4_200_000n);
  assert.equal(capWallMs(5n, 0), 5n);
});

test('4.7.1: the chain example', () => {
  assert.equal(toHex(chainStart(LIST)), '4bf327e028f8a0847c7144b89f97cd3df61d07b4f54140b676587502e22623d3');
});

test('4.8.1: the snapshot head example', () => {
  const me = identityFromSeed(SEED);
  const head = concat(
    Uint8Array.of(1),
    LIST,
    fromHex('0000000000000102'),
    new Uint8Array(32).fill(0xc0),
    new Uint8Array(32).fill(0xb0),
    me.sign,
    me.agree,
  );
  const sig = edSign(me.signSeed, concat(new TextEncoder().encode('todomu/v1/snapshot\0'), head));
  assert.equal(
    toHex(sig),
    '0f077d7d2a79ed9ed5666f9fe2879b6bd3f1984735f21a6c6c9a6d5deaa9ca0c' +
      '014db3363fecfa15c86f4979ff7e739b41d2a634bdbe2e6e3c2d27ae84d39604',
  );
  // A snapshot written whole parses back at its position, and only there.
  const snap = writeSnapshot(me, LIST, 0x0102, new Uint8Array(32).fill(0xc0), {
    framing: [],
    epoch: 0,
    memberWraps: [],
    linkWraps: [],
    sealed: new Uint8Array(0),
  });
  assert.equal(parseSnapshot(snap, LIST, 0x0102).body.epoch, 0);
  assert.throws(() => parseSnapshot(snap, LIST, 0x0103), { why: 'snapshot out of place' });
});

test('4.5.2: owner statements round-trip and refuse junk', () => {
  const me = identityFromSeed(SEED);
  const s = signOwners(me, LIST, 1, [me.userId]);
  assert.equal(s.length, 153 + 32);
  const p = parseOwners(s);
  assert.equal(p.number, 1);
  assert.equal(toHex(p.signerUserId), toHex(me.userId));
  const bad = s.slice();
  bad[s.length - 1]! ^= 1;
  assert.throws(() => parseOwners(bad), { name: 'BadSignature' });
  assert.throws(() => parseOwners(Uint8Array.of(2)), { name: 'UnsupportedVersion' });
  assert.throws(() => parseOwners(s.subarray(0, 100)), { name: 'Malformed' });
});

/**
 * src/account: the parts that don't need a relay (the e2e script covers
 * the rest against the reference relay).
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { newDeviceState, openSession, readDeviceState, sealSession, stateFromPhrase, whenText } from '../src/account/index.ts';
import { fromHex, toHex } from '../src/bytes.ts';
import { dateTimeAsUtcMs, parseDateLenient, parseDateTime, parseDateTimeLenient, formatDate, formatDateTime } from '../src/merge/calendar.ts';
import { encodePhrase } from '../src/keys/index.ts';

test('a When as text (1-model.md §1.1)', () => {
  assert.equal(whenText(null), null);
  assert.equal(whenText({ type: 'Date', date: '2026-12-05' }), '2026-12-05');
  assert.equal(whenText({ type: 'Floating', at: '2026-12-05T09:00:00' }), '2026-12-05T09:00');
  assert.equal(whenText({ type: 'Floating', at: '2026-12-05T09:00:30' }), '2026-12-05T09:00:30');
  assert.equal(whenText({ type: 'Floating', at: '2026-12-05T09:00:00.500' }), '2026-12-05T09:00:00.500');
  assert.equal(whenText({ type: 'Zoned', at: '2026-12-05T09:00:00', tz: 'Europe/Berlin' }), '2026-12-05T09:00[Europe/Berlin]');
});

test('a new device: a v4 device id, the clock at (0, 0), not registered', () => {
  const s = newDeviceState('http://127.0.0.1:8796', new Uint8Array(32).fill(1), null);
  const d = fromHex(s.device);
  assert.equal(d[6]! >> 4, 4);
  assert.equal(d[8]! >> 6, 2);
  assert.deepEqual(s.clock, { wallMs: '0', counter: 0 });
  assert.equal(s.registered, false);
  assert.deepEqual(readDeviceState(JSON.parse(JSON.stringify(s))), s);
});

test('a recovery phrase gives the seed and keeps the secret; a seed phrase keeps none', () => {
  const secret = new Uint8Array(32).fill(7);
  const s = stateFromPhrase('http://127.0.0.1:8796', `  ${encodePhrase('recovery', secret)!.toUpperCase()}\n`);
  assert.equal(s.recoverySecret, toHex(secret));
  const seed = fromHex(s.seed);
  const p = encodePhrase('seed', seed);
  if (p !== null) assert.equal(stateFromPhrase('http://127.0.0.1:8796', p).recoverySecret, null);
});

test('the session is kept sealed, and opens only with its seed', () => {
  const seed = new Uint8Array(32).fill(3);
  const session = {
    origin: 'http://127.0.0.1:8796',
    subject: new Uint8Array(32).fill(9),
    kind: 'member' as const,
    token: 'a-token',
    expiresAtMs: 1234,
    list: null,
  };
  const sealed = sealSession(seed, session);
  assert.ok(!sealed.includes(Buffer.from('a-token').toString('hex')));
  assert.deepEqual(openSession(seed, sealed), session);
  assert.equal(openSession(new Uint8Array(32).fill(4), sealed), null);
});

test('dates and times in 0x01 read leniently; in 0x02 in one spelling (3-ops.md §3.3)', () => {
  assert.equal(formatDate(parseDateLenient('2026-1-5')!), '2026-01-05');
  assert.equal(formatDate(parseDateLenient(' +2026 - 01 -05 ')!), '2026-01-05');
  assert.equal(formatDate(parseDateLenient('-1-01-01')!), '-0001-01-01');
  assert.equal(parseDateLenient('2026-02-30'), null);
  assert.equal(formatDateTime(parseDateTimeLenient('2026-1-5T8:0:7.1234567891')!), '2026-01-05T08:00:07.123456789');
  assert.equal(formatDateTime(parseDateTimeLenient('2026-01-05T08:00:60')!), '2026-01-05T08:00:60');
  assert.equal(parseDateTime('2026-1-5T08:00:00'), null);
  assert.equal(parseDateTime('2026-12-31T23:59:60.5'), null);
  const leap = parseDateTime('2026-12-31T23:59:60.500')!;
  assert.equal(formatDateTime(leap), '2026-12-31T23:59:60.500');
  assert.ok(dateTimeAsUtcMs(leap) > dateTimeAsUtcMs(parseDateTime('2026-12-31T23:59:59.999')!));
  assert.ok(dateTimeAsUtcMs(leap) < dateTimeAsUtcMs(parseDateTime('2027-01-01T00:00:01')!));
  assert.equal(parseDateTime('+2026-01-01T00:00:00'), null);
  assert.equal(parseDateTime('+262143-01-01T00:00:00'), null);
  assert.notEqual(parseDateTime('+262142-12-31T00:00:00'), null);
});

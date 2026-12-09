/**
 * The zone names the reader carries (2-merge.md §2.8.5):
 * src/merge/tz-names.ts must be what scripts/gen-tz-names.ts makes from
 * docs/spec/vectors/tz-names.json, and the host must take every name.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { readList, render } from '../scripts/gen-tz-names.ts';
import { zoneKnown } from '../src/merge/time.ts';
import { TZ_NAMES, TZ_RELEASE } from '../src/merge/tz-names.ts';

const file = readList();

test('src/merge/tz-names.ts is generated from vectors/tz-names.json', () => {
  const text = readFileSync(new URL('../src/merge/tz-names.ts', import.meta.url), 'utf8');
  assert.equal(text, render(file), 'run: node scripts/gen-tz-names.ts');
  assert.equal(TZ_RELEASE, file.release);
  assert.deepEqual(TZ_NAMES, file.names);
});

test('the list is the release 2025b list of 597 names, in byte order', () => {
  assert.equal(file.release, '2025b');
  assert.equal(file.names.length, 597);
  const bytes = (s: string) => Buffer.from(s, 'utf8');
  for (let i = 1; i < file.names.length; i++) {
    assert.ok(Buffer.compare(bytes(file.names[i - 1]!), bytes(file.names[i]!)) < 0, file.names[i]);
  }
});

test('the host takes every name on the list', () => {
  const missing = file.names.filter((n) => !zoneKnown(n));
  assert.deepEqual(missing, []);
});

test('names match exactly: case, offsets, backzone', () => {
  assert.ok(zoneKnown('US/Eastern'));
  assert.ok(zoneKnown('Asia/Calcutta'));
  assert.ok(zoneKnown('Asia/Kolkata'));
  for (const n of ['US/EASTERN', 'europe/berlin', '+05:00', 'Asia/Hanoi', ' UTC', 'Factory']) {
    assert.ok(!zoneKnown(n), n);
  }
});

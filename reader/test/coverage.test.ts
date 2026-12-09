/**
 * Which vector kinds the tests run. Scans the test sources for
 * `vectorsOf('<file>', '<kind>')` and `testVectors('<file>', '<kind>', …)`
 * calls and compares with every kind in every vector file.
 *
 * - A call naming a kind no file has, or a SKIPPED entry that is stale,
 *   fails.
 * - Kinds nobody handles are reported: as a TODO while the reader is being
 *   built, as a failure with VECTORS_STRICT=1.
 */

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { FILES, SKIPPED, kindsIn, type VectorFile } from './vectors.ts';

const TEST_DIR = fileURLToPath(new URL('./', import.meta.url));

function handledKinds(): Map<string, string[]> {
  const handled = new Map<string, string[]>(); // "file/kind" → test files
  const call = /\b(?:vectorsOf|testVectors)\b[^(]*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]/g;
  for (const rel of readdirSync(TEST_DIR, { recursive: true, encoding: 'utf8' })) {
    if (!rel.endsWith('.test.ts') || rel === 'coverage.test.ts') continue;
    const src = readFileSync(TEST_DIR + rel, 'utf8');
    for (const m of src.matchAll(call)) {
      const key = `${m[1]}/${m[2]}`;
      handled.set(key, [...(handled.get(key) ?? []), rel]);
    }
  }
  return handled;
}

const all = new Set<string>();
for (const file of FILES) for (const kind of kindsIn(file as VectorFile)) all.add(`${file}/${kind}`);
const handled = handledKinds();
const unhandled = [...all].filter((k) => !handled.has(k) && !(k in SKIPPED));

test('every handled kind exists in the vectors', () => {
  const stale = [...handled.keys()].filter((k) => !all.has(k));
  assert.deepEqual(stale, [], `tests name kinds no vector file has: ${stale.join(', ')}`);
});

test('every skipped kind exists and is not also handled', () => {
  for (const k of Object.keys(SKIPPED)) {
    assert.ok(all.has(k), `SKIPPED names ${k}, which no vector file has`);
    assert.ok(!handled.has(k), `${k} is both SKIPPED and handled`);
  }
});

const strict = process.env['VECTORS_STRICT'] === '1';
test(
  'every vector kind is handled or skipped',
  { todo: !strict && unhandled.length > 0 ? `${unhandled.length} of ${all.size} kinds not handled yet` : false },
  (t) => {
    for (const k of Object.keys(SKIPPED)) t.diagnostic(`skipped ${k}: ${SKIPPED[k]}`);
    assert.ok(unhandled.length === 0, `${unhandled.length} kinds not handled: ${unhandled.join(', ')}`);
  },
);

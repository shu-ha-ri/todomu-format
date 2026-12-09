/**
 * The spec's test vectors (docs/spec/vectors/*.json; shape in their
 * README), and helpers for the section tests.
 *
 * Every section test iterates its vectors with `testVectors(file, kind, fn)`
 * or `vectorsOf(file, kind)`. Call them with string literals: the
 * coverage test (test/coverage.test.ts) scans the test sources for those
 * calls to find which kinds are handled, and reports any kind that is
 * neither handled nor listed in `SKIPPED` below. `peekVectors` reads
 * vectors without claiming the kind (for codec tests that only borrow
 * some bytes).
 */

import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fromHex } from '../src/bytes.ts';

/** The vector files, by their name without `.json`. */
export const FILES = ['1-model', '2-merge', '3-ops', '4-log', '5-keys', '6-relay'] as const;
export type VectorFile = (typeof FILES)[number];

/** One vector. `input` and `expect` depend on `kind` (vectors README). */
export interface Vector<I = any, E = any> {
  readonly name: string;
  readonly kind: string;
  readonly spec: string;
  readonly description: string;
  readonly input: I;
  readonly expect: E;
}

export interface VectorFileContents {
  readonly format: number;
  readonly section: string;
  readonly title: string;
  readonly vectors: readonly Vector[];
}

/**
 * Kinds this reader deliberately doesn't run, with why. Anything not here
 * and not handled by a test is reported by the coverage test.
 */
export const SKIPPED: Readonly<Record<string, string>> = {
  '6-relay/relay-challenge': 'relays only: "a client skips them" (vectors README, 6-relay.json)',
  '6-relay/relay-exchange': 'relays only: "a client skips them" (vectors README, 6-relay.json)',
};

export const VECTORS_DIR = new URL('../../docs/spec/vectors/', import.meta.url);

const cache = new Map<VectorFile, VectorFileContents>();

/** Loads one vector file. Refuses a `format` other than 1 (vectors README). */
export function loadVectors(file: VectorFile): VectorFileContents {
  let contents = cache.get(file);
  if (contents === undefined) {
    const json = JSON.parse(readFileSync(new URL(`${file}.json`, VECTORS_DIR), 'utf8')) as VectorFileContents;
    if (json.format !== 1) throw new Error(`${file}.json: unknown vector file format ${json.format}`);
    if (json.section !== `${file}.md`) throw new Error(`${file}.json: section is ${json.section}`);
    const names = new Set<string>();
    for (const v of json.vectors) {
      if (names.has(v.name)) throw new Error(`${file}.json: duplicate vector name ${v.name}`);
      names.add(v.name);
    }
    contents = json;
    cache.set(file, contents);
  }
  return contents;
}

/** The kinds in a file, in first-seen order. */
export function kindsIn(file: VectorFile): string[] {
  return [...new Set(loadVectors(file).vectors.map((v) => v.kind))];
}

/** Vectors of one kind, without claiming the kind as handled. */
export function peekVectors<I = any, E = any>(file: VectorFile, kind: string): Vector<I, E>[] {
  return loadVectors(file).vectors.filter((v) => v.kind === kind) as Vector<I, E>[];
}

/**
 * The vectors of one kind; this test file handles that kind. Throws if the
 * file has no vector of that kind (a typo would otherwise pass silently).
 */
export function vectorsOf<I = any, E = any>(file: VectorFile, kind: string): Vector<I, E>[] {
  const found = peekVectors<I, E>(file, kind);
  if (found.length === 0) throw new Error(`${file}.json has no vectors of kind ${kind}`);
  return found;
}

/** Registers one `node:test` test per vector of `kind`, named `kind: name`. */
export function testVectors<I = any, E = any>(
  file: VectorFile,
  kind: string,
  fn: (v: Vector<I, E>) => void | Promise<void>,
): void {
  for (const v of vectorsOf<I, E>(file, kind)) {
    test(`${file} ${kind}: ${v.name}`, () => fn(v));
  }
}

/** A **text** value of 1-model.json: a string or `{repeat, times}`. */
export function expandText(v: string | { repeat: string; times: number }): string {
  return typeof v === 'string' ? v : v.repeat.repeat(v.times);
}

/** A **bytes** value of 1-model.json: hex or `{repeat: hex, times}`. */
export function expandBytes(v: string | { repeat: string; times: number }): Uint8Array {
  return fromHex(typeof v === 'string' ? v : v.repeat.repeat(v.times));
}

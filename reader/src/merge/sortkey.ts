/**
 * Fractional indexes, the sort keys of lists, tasks, documents and views
 * (2-merge.md §2.6.1): base-62 digits read as a fraction between 0 and 1.
 *
 * Browser-safe: no Node APIs.
 */

export const DIGITS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
export const MAX_KEY_LENGTH = 512;
/** The first key, and a never-written sort key's value. */
export const FIRST_KEY = 'V';

export type SortKeyError = 'invalid' | 'bounds-not-ordered' | 'too-long';

/** A sort key error (`invalid`, `bounds-not-ordered`, `too-long`). */
export class SortKeyFailure extends Error {
  readonly reason: SortKeyError;
  constructor(reason: SortKeyError) {
    super(reason);
    this.name = 'SortKeyFailure';
    this.reason = reason;
  }
}

/** A valid key: 1 to 512 base-62 digits, not ending in `0`. */
export function sortKeyValid(key: string): boolean {
  return /^[0-9A-Za-z]{1,512}$/.test(key) && !key.endsWith('0');
}

/** Keys compare as bytes (they are ASCII). */
export function compareKeys(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const digit = (c: string | undefined): number => (c === undefined ? 0 : DIGITS.indexOf(c));

/** The shortest key strictly between `a` and `b` (b null: 1), near the midpoint. */
function midpoint(a: string, b: string | null): string {
  if (b !== null) {
    let n = 0;
    while (n < b.length && (a[n] ?? '0') === b[n]) n++;
    if (n > 0) return b.slice(0, n) + midpoint(a.slice(n), b.slice(n));
  }
  const da = a === '' ? 0 : digit(a[0]);
  const db = b !== null ? digit(b[0]) : DIGITS.length;
  if (db - da > 1) return DIGITS[Math.round(0.5 * (da + db))]!;
  if (b !== null && b.length > 1) return b.slice(0, 1);
  return DIGITS[da]! + midpoint(a.slice(1), null);
}

function append(lower: string): string {
  let n = 0;
  while (n < lower.length && lower[n] === 'z') n++;
  return lower.slice(0, n) + DIGITS[digit(lower[n]) + 1]!;
}

function prepend(upper: string): string {
  let n = 0;
  while (n < upper.length && upper[n] === '0') n++;
  const d = digit(upper[n]);
  if (d > 1) return upper.slice(0, n) + DIGITS[d - 1]!;
  return midpoint('', upper);
}

function checked(key: string): string {
  if (key.length > MAX_KEY_LENGTH) throw new SortKeyFailure('too-long');
  return key;
}

/**
 * A key strictly between `lower` and `upper` (either may be null), as
 * the reference makes it (`between`). Throws {@link SortKeyFailure}.
 */
export function keyBetween(lower: string | null, upper: string | null): string {
  if ((lower !== null && !sortKeyValid(lower)) || (upper !== null && !sortKeyValid(upper))) {
    throw new SortKeyFailure('invalid');
  }
  if (lower === null && upper === null) return FIRST_KEY;
  if (upper === null) return checked(append(lower!));
  if (lower === null) return checked(prepend(upper));
  if (lower >= upper) throw new SortKeyFailure('bounds-not-ordered');
  return checked(midpoint(lower, upper));
}

/**
 * The jittered key (`between_jittered`, 2-merge.md §2.6.1): start from
 * `(lower, upper)`, or at an open end the next slots (`between(lower)` and
 * `between` of that; `between(none, between(none, upper))` and
 * `between(none, upper)`; `U` to `V` with no neighbours); then 16 times
 * set `lo` (bit i of `entropy` set, bit 0 first) or `hi` to
 * `between(lo, hi)`, and return a final `between(lo, hi)`.
 */
export function keyBetweenJittered(lower: string | null, upper: string | null, entropy: number): string {
  let lo: string;
  let hi: string;
  if (lower !== null && upper !== null) {
    lo = lower;
    hi = upper;
  } else if (lower !== null) {
    lo = keyBetween(lower, null);
    hi = keyBetween(lo, null);
  } else if (upper !== null) {
    hi = keyBetween(null, upper);
    lo = keyBetween(null, hi);
  } else {
    hi = FIRST_KEY;
    lo = keyBetween(null, hi);
  }
  let mid = keyBetween(lo, hi);
  for (let i = 0; i < 16; i++) {
    if ((entropy >> i) & 1) lo = mid;
    else hi = mid;
    mid = keyBetween(lo, hi);
  }
  return mid;
}

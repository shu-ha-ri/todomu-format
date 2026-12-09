/**
 * The data model's validity rules (1-model.md), each a pure check on a
 * value. Where a check fails, 1-model.md §1.16 says whether the write is
 * ignored or the op refused; that is the merge's and the judge's job.
 *
 * Browser-safe: no Node APIs.
 */

import { equal, utf8 } from '../bytes.ts';
import { areValidKeys, userIdOf } from '../keys/identity.ts';
import { encodeCbor, type CborItem } from '../cbor.ts';
import { byteLength, charCount, isAppearanceId, isTrimmed } from './text.ts';
import type { Attachment, Bytes, MemberKeys, Profile, Recurrence, SavedView } from './types.ts';

const KIB = 1024;
const MIB = 1024n * 1024n;

/** 1-model.md §1.10: whether an attachment record is valid. */
export function attachmentValid(a: Attachment): boolean {
  const nameChars = charCount(a.name);
  if (a.name === '' || !isTrimmed(a.name) || nameChars > 255) return false;
  if (!/^[\x21-\x7e]{1,127}$/.test(a.mediaType)) return false;
  if (a.thumbnail !== null && a.thumbnail.length > 16 * KIB) return false;
  if (a.places.length < 1 || a.places.length > 4) return false;
  const inline = a.places.filter((p) => p.type === 'Inline');
  if (inline.length > 0) {
    const p = inline[0]!;
    if (p.type !== 'Inline') return false;
    return (
      a.places.length === 1 && a.chunks.length === 0 && BigInt(p.bytes.length) === a.size && p.bytes.length <= 32 * KIB
    );
  }
  for (const p of a.places) {
    if (p.type === 'Link' && !linkUrlValid(p.url)) return false;
  }
  const allLinks = a.places.every((p) => p.type === 'Link');
  const max = allLinks ? 1024n * MIB : 10n * MIB;
  if (a.size > max) return false;
  const want = a.size === 0n ? 1n : (a.size + MIB - 1n) / MIB;
  return BigInt(a.chunks.length) === want;
}

/**
 * A `Link` place's url: starts with `https://` in any case, more than 8
 * and at most 1 024 bytes, each `0x21`–`0x7E` (no space; 1-model.md §1.10).
 */
export function linkUrlValid(url: string): boolean {
  if (!/^[\x21-\x7e]*$/.test(url)) return false;
  if (url.length <= 8 || url.length > 1024) return false;
  return url.slice(0, 8).toLowerCase() === 'https://';
}

/** 1-model.md §1.9: a comment's text is trimmed, not empty, at most 4 000 characters. */
export function commentTextValid(text: string): boolean {
  return text !== '' && isTrimmed(text) && charCount(text) <= 4000;
}

/** 1-model.md §1.12.1: a profile's name ≤ 60 characters, avatar none or an id, color an id. */
export function profileValid(p: Profile): boolean {
  return charCount(p.name) <= 60 && (p.avatar === null || isAppearanceId(p.avatar)) && isAppearanceId(p.color);
}

/** 1-model.md §1.11: a document title is 1 to 200 characters. */
export function documentTitleValid(title: string): boolean {
  const n = charCount(title);
  return n >= 1 && n <= 200;
}

/** 1-model.md §1.11: a file's read text is at most 32 KiB of UTF-8. */
export function fileTextValid(text: string): boolean {
  return byteLength(text) <= 32 * KIB;
}

/** 1-model.md §1.12.2: an all-day reminder time below 1 440 minutes. */
export function allDayReminderTimeValid(minutes: number): boolean {
  return minutes < 1440;
}

// ---- Extension fields (3-ops.md §3.6) ----

/** Limits of extension fields, per record (or per saved view). */
export const EXTENSION_LIMITS = { valueBytes: 4096, names: 32, totalBytes: 16384, nameBytes: 128 } as const;

/**
 * An extension name: `domain/field`, exactly one `/`, each side not empty
 * and only of `a`–`z`, `0`–`9`, `.`, `-`, `_`; at most 128 bytes.
 */
export function extensionNameValid(name: string): boolean {
  return name.length <= EXTENSION_LIMITS.nameBytes && /^[a-z0-9._-]+\/[a-z0-9._-]+$/.test(name);
}

/** The bytes a set of live extension fields counts: names (UTF-8) and values (CBOR). */
export function extensionBytes(fields: Iterable<readonly [string, CborItem]>): { names: number; bytes: number } {
  let names = 0;
  let bytes = 0;
  for (const [name, value] of fields) {
    names++;
    bytes += utf8(name).length + encodeCbor(value).length;
  }
  return { names, bytes };
}

/** Whether a set of live extension fields is within the per-record limits. */
export function extensionsWithinLimits(fields: readonly (readonly [string, CborItem])[]): boolean {
  for (const [name, value] of fields) {
    if (!extensionNameValid(name) || encodeCbor(value).length > EXTENSION_LIMITS.valueBytes) return false;
    if (value.type === 'null') return false;
  }
  const { names, bytes } = extensionBytes(fields);
  return names <= EXTENSION_LIMITS.names && bytes <= EXTENSION_LIMITS.totalBytes;
}

// ---- Saved views (1-model.md §1.12.6) ----

/**
 * `saved_view_ok`: a name of 1–50 characters, trimmed; extensions within
 * the limits, each value one CBOR item in the deterministic form (a `raw`
 * one, from `0x01`, isn't).
 */
export function savedViewOk(v: SavedView): boolean {
  const n = charCount(v.name);
  return (
    n >= 1 &&
    n <= 50 &&
    isTrimmed(v.name) &&
    v.extensions.every(([, x]) => x.type !== 'raw') &&
    extensionsWithinLimits(v.extensions)
  );
}

/** A saved view number as read: one the reader doesn't know reads as 0. */
export function viewNumber(n: bigint, known: number): number {
  return n < BigInt(known) ? Number(n) : 0;
}

// ---- Recurrence (2-merge.md §2.8.1) ----

/** Whether a recurrence is valid; an invalid one reads as none. */
export function recurrenceValid(r: Recurrence): boolean {
  const rule = r.rule;
  if (rule.interval < 1) return false;
  if (rule.type === 'Yearly' && (rule.month < 1 || rule.month > 12)) return false;
  if (rule.type === 'Monthly' || rule.type === 'Yearly') {
    const d = rule.day;
    if (d.type === 'Day' && (d.n < 1 || d.n > 31)) return false;
    if (d.type === 'Nth' && !((d.n >= 1 && d.n <= 4) || d.n === -1)) return false;
  }
  if (r.ends?.type === 'Count' && (r.ends.n < 1 || r.anchor !== 'FromSchedule')) return false;
  return true;
}

// ---- Identities (5-keys.md §5.2) ----

export { userIdOf };

/** Whether `keys` give `user`. */
export function keysGiveUser(keys: MemberKeys, user: Bytes): boolean {
  return equal(userIdOf(keys), user);
}

/**
 * Whether bytes read as a recovery helper's part (5-keys.md §5.13): 84
 * bytes, version `0x01`, `k` the threshold for `n`, `1 ≤ x ≤ n`.
 */
export function helperPartReads(part: Bytes): boolean {
  if (part.length !== 84 || part[0] !== 0x01) return false;
  const k = part[49]!;
  const n = part[50]!;
  const x = part[51]!;
  const threshold = n === 2 || n === 3 ? 2 : n === 4 || n === 5 ? 3 : -1;
  return k === threshold && x >= 1 && x <= n;
}

/** The owner user id inside a helper part (bytes 17..49). */
export function helperPartOwner(part: Bytes): Bytes {
  return part.subarray(17, 49);
}

/**
 * Whether public keys are valid (5-keys.md §5.1): the Ed25519 key decodes
 * (as ed25519-dalek decodes, 4-log.md §4.4.3) not of small order, and the
 * X25519 key is contributory.
 */
export function memberKeysValid(keys: MemberKeys): boolean {
  return keys.sign.length === 32 && keys.agree.length === 32 && areValidKeys(keys);
}

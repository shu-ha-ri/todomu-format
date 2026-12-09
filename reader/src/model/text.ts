/**
 * Text rules of the data model (1-model.md §1.1, §1.7): characters,
 * trimming by Unicode `White_Space`, tag names, ids as text.
 *
 * Browser-safe: no Node APIs.
 */

import { toHex } from '../bytes.ts';

/**
 * Unicode `White_Space` (what Rust's `char::is_whitespace` and `trim`
 * use). Not JavaScript's `\s`, which adds U+FEFF and leaves out U+0085.
 */
const WS = '\\u0009-\\u000D\\u0020\\u0085\\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000';
const WS_RE = new RegExp(`[${WS}]`, 'u');
const WS_RUNS = new RegExp(`[${WS}]+`, 'gu');
const LEADING_WS = new RegExp(`^[${WS}]+`, 'u');
const TRAILING_WS = new RegExp(`[${WS}]+$`, 'u');
const LEADING_TAG_JUNK = new RegExp(`^[#${WS}]+`, 'u');
const CONTROL = /\p{Cc}/u;

/** Whether `c` (one character) is Unicode White_Space. */
export function isWhiteSpace(c: string): boolean {
  return WS_RE.test(c);
}

/** `text` without White_Space at either end. */
export function trim(text: string): string {
  return text.replace(LEADING_WS, '').replace(TRAILING_WS, '');
}

/** Whether `text` is trimmed. */
export function isTrimmed(text: string): boolean {
  return trim(text) === text;
}

/** Unicode scalar values in `text` (what Rust's `chars().count()` counts). */
export function charCount(text: string): number {
  let n = 0;
  for (const _ of text) n++;
  return n;
}

/** UTF-8 bytes in `text`. */
export function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

/** Whether `text` holds a control character (general category Cc). */
export function hasControl(text: string): boolean {
  return CONTROL.test(text);
}

/**
 * The stored form of a tag name (`tag_name`, 1-model.md §1.7), or null if
 * it isn't one: leading `#`s and white space dropped until neither leads,
 * the end trimmed, every run of white space one space; 1 to 50
 * characters; no control characters.
 */
export function tagName(name: string): string | null {
  const stored = name.replace(LEADING_TAG_JUNK, '').replace(TRAILING_WS, '').replace(WS_RUNS, ' ');
  const n = charCount(stored);
  if (n < 1 || n > 50 || hasControl(stored)) return null;
  return stored;
}

/** A tag's key: its name in lower case (`tag_key`). */
export function tagKey(name: string): string {
  return name.toLowerCase();
}

/** An icon, color or avatar id: 1 to 24 bytes of `a`–`z`, `0`–`9`, `-`. */
export function isAppearanceId(id: string): boolean {
  return /^[a-z0-9-]{1,24}$/.test(id);
}

/** A UUID's text form (RFC 9562, 2-merge.md §2.1): lower case, hyphenated. */
export function uuidText(id: Uint8Array): string {
  const h = toHex(id);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

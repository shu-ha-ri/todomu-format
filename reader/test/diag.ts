/**
 * CBOR diagnostic notation (RFC 8949 §8), the subset the vectors use:
 * integers, `h'hex'`, `"text"` (JSON escapes), arrays, maps, `true`,
 * `false`, `null`. For comparing decoded items with vectors and for
 * building items from them. Test-only.
 */

import { fromHex, toHex } from '../src/bytes.ts';
import type { CborItem } from '../src/cbor.ts';

/** An item in diagnostic notation, as the vectors write it. */
export function toDiag(item: CborItem): string {
  switch (item.type) {
    case 'int':
      return item.value.toString();
    case 'bytes':
      return `h'${toHex(item.value)}'`;
    case 'text':
      return JSON.stringify(item.value);
    case 'array':
      return `[${item.items.map(toDiag).join(', ')}]`;
    case 'map':
      return `{${item.entries.map(([k, v]) => `${toDiag(k)}: ${toDiag(v)}`).join(', ')}}`;
    case 'bool':
      return item.value ? 'true' : 'false';
    case 'null':
      return 'null';
    case 'raw':
      return `<not one item: h'${toHex(item.raw)}'>`;
  }
}

/** Parses diagnostic notation into an item. Throws on anything else. */
export function parseDiag(text: string): CborItem {
  const p = { s: text, i: 0 };
  const item = parseItem(p);
  skipSpace(p);
  if (p.i !== p.s.length) throw new SyntaxError(`diag: trailing text at ${p.i} in ${text}`);
  return item;
}

interface P {
  s: string;
  i: number;
}

function skipSpace(p: P): void {
  while (p.i < p.s.length && /\s/.test(p.s[p.i]!)) p.i++;
}

function expect(p: P, c: string): void {
  skipSpace(p);
  if (p.s[p.i] !== c) throw new SyntaxError(`diag: want ${c} at ${p.i} in ${p.s}`);
  p.i++;
}

function parseItem(p: P): CborItem {
  skipSpace(p);
  const c = p.s[p.i];
  if (c === '[') {
    p.i++;
    const items: CborItem[] = [];
    skipSpace(p);
    if (p.s[p.i] === ']') {
      p.i++;
      return { type: 'array', items };
    }
    for (;;) {
      items.push(parseItem(p));
      skipSpace(p);
      if (p.s[p.i] === ',') {
        p.i++;
        continue;
      }
      expect(p, ']');
      return { type: 'array', items };
    }
  }
  if (c === '{') {
    p.i++;
    const entries: [CborItem, CborItem][] = [];
    skipSpace(p);
    if (p.s[p.i] === '}') {
      p.i++;
      return { type: 'map', entries };
    }
    for (;;) {
      const k = parseItem(p);
      expect(p, ':');
      const v = parseItem(p);
      entries.push([k, v]);
      skipSpace(p);
      if (p.s[p.i] === ',') {
        p.i++;
        continue;
      }
      expect(p, '}');
      return { type: 'map', entries };
    }
  }
  if (c === '"') {
    // A JSON string literal: find its end, honouring backslash escapes.
    let j = p.i + 1;
    while (j < p.s.length && p.s[j] !== '"') j += p.s[j] === '\\' ? 2 : 1;
    const lit = p.s.slice(p.i, j + 1);
    p.i = j + 1;
    return { type: 'text', value: JSON.parse(lit) as string };
  }
  if (p.s.startsWith("h'", p.i)) {
    const end = p.s.indexOf("'", p.i + 2);
    if (end < 0) throw new SyntaxError(`diag: unterminated h'' in ${p.s}`);
    const value = fromHex(p.s.slice(p.i + 2, end).replace(/\s+/g, ''));
    p.i = end + 1;
    return { type: 'bytes', value };
  }
  for (const [word, item] of [
    ['true', { type: 'bool', value: true }],
    ['false', { type: 'bool', value: false }],
    ['null', { type: 'null' }],
  ] as const) {
    if (p.s.startsWith(word, p.i)) {
      p.i += word.length;
      return item;
    }
  }
  const m = /^-?\d+/.exec(p.s.slice(p.i));
  if (m) {
    p.i += m[0].length;
    return { type: 'int', value: BigInt(m[0]) };
  }
  throw new SyntaxError(`diag: unexpected ${c ?? 'end'} at ${p.i} in ${p.s}`);
}

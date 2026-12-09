/**
 * The recovery phrase and the seed phrase (5-keys.md §5.2): 24 BIP39
 * English words spelling 32 bytes of data and one checksum byte, the
 * checksum's domain telling the two kinds apart.
 */

import { wordlist } from '@scure/bip39/wordlists/english.js';
import { KeyError, hkdf, label, random as osRandom, sha256, type Random } from './primitives.ts';

export const RECOVERY_PHRASE_DOMAIN = label('todomu/v1/recovery-phrase\0');
export const SEED_PHRASE_DOMAIN = label('todomu/v1/seed-phrase\0');

export type PhraseKind = 'recovery' | 'seed';

/** The BIP39 English list; a word's index is its line number, from 0. */
export const WORDS: readonly string[] = wordlist;
const WORD_INDEX = new Map(WORDS.map((w, i) => [w, i]));

function checksum(kind: PhraseKind, data: Uint8Array): number {
  return sha256(kind === 'recovery' ? RECOVERY_PHRASE_DOMAIN : SEED_PHRASE_DOMAIN, data)[0]!;
}

/** Whether `data`'s two checksums are the same byte. */
export function checksumsAgree(data: Uint8Array): boolean {
  return checksum('recovery', data) === checksum('seed', data);
}

/** The seed from a recovery secret: `HKDF(secret, ∅, "todomu/v1/identity-from-recovery")`. */
export function seedFromRecoverySecret(secret: Uint8Array): Uint8Array {
  if (secret.length !== 32) throw new KeyError('bad-length', 'recovery secret');
  return hkdf(secret, undefined, label('todomu/v1/identity-from-recovery'));
}

/**
 * A new recovery secret: `random(32)`, drawn again while its two
 * checksums agree, so its phrase never reads as a seed phrase.
 */
export function newRecoverySecret(rng: Random = osRandom): Uint8Array {
  for (;;) {
    const s = rng(32);
    if (!checksumsAgree(s)) return s;
  }
}

/** The 11-bit indexes of the 264 bits `bytes(33)`, most significant first. */
function indexes(bytes: Uint8Array): number[] {
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    if (bits >= 11) {
      bits -= 11;
      out.push((acc >> bits) & 0x7ff);
      acc &= (1 << bits) - 1;
    }
  }
  return out;
}

/**
 * Spells `data` (32 bytes) with that kind's checksum. A seed whose two
 * checksums agree has no seed phrase: null.
 */
export function encodePhrase(kind: PhraseKind, data: Uint8Array): string | null {
  if (data.length !== 32) throw new KeyError('bad-length', 'phrase data');
  if (kind === 'seed' && checksumsAgree(data)) return null;
  const bytes = new Uint8Array(33);
  bytes.set(data);
  bytes[32] = checksum(kind, data);
  return indexes(bytes)
    .map((i) => WORDS[i]!)
    .join(' ');
}

/** A phrase read as typed. */
export interface ReadPhrase {
  readonly kind: PhraseKind;
  /** The recovery secret (`recovery`) or the seed itself (`seed`). */
  readonly data: Uint8Array;
  /** The identity's seed. */
  readonly seed: Uint8Array;
}

/** A refused phrase. `firstUnknownWord` is 1-based, or null when every word is known. */
export class PhraseError extends KeyError {
  readonly firstUnknownWord: number | null;
  constructor(reason: string, firstUnknownWord: number | null, detail?: string) {
    super(reason, detail);
    this.name = 'PhraseError';
    this.firstUnknownWord = firstUnknownWord;
  }
}

function wordOf(piece: string): number | undefined {
  const exact = WORD_INDEX.get(piece);
  if (exact !== undefined) return exact;
  if (piece.length < 4) return undefined;
  let found: number | undefined;
  for (let i = 0; i < WORDS.length; i++) {
    if (WORDS[i]!.startsWith(piece)) {
      if (found !== undefined) return undefined; // the start of more than one word
      found = i;
    }
  }
  return found;
}

/**
 * Reads a phrase as typed (§5.2, "Reading a phrase as typed"). Throws
 * `PhraseError`.
 */
export function readPhrase(text: string): ReadPhrase {
  const pieces = text
    .split(/[^A-Za-z]+/)
    .filter((p) => p.length > 0)
    .map((p) => p.toLowerCase());
  if (pieces.length !== 24) throw new PhraseError('word-count', null, `${pieces.length} words`);
  const idx: number[] = [];
  for (let i = 0; i < 24; i++) {
    const w = wordOf(pieces[i]!);
    if (w === undefined) throw new PhraseError('unknown-word', i + 1, JSON.stringify(pieces[i]));
    idx.push(w);
  }
  const bytes = new Uint8Array(33);
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (const w of idx) {
    acc = (acc << 11) | w;
    bits += 11;
    while (bits >= 8) {
      bits -= 8;
      bytes[o++] = (acc >> bits) & 255;
    }
    acc &= (1 << bits) - 1;
  }
  const data = bytes.slice(0, 32);
  const sum = bytes[32]!;
  if (sum === checksum('seed', data)) return { kind: 'seed', data, seed: data };
  if (sum === checksum('recovery', data)) return { kind: 'recovery', data, seed: seedFromRecoverySecret(data) };
  throw new PhraseError('bad-checksum', null, 'the checksum fits neither kind');
}


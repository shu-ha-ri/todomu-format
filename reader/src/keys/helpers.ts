/**
 * Recovery helpers (5-keys.md §5.13): Shamir's scheme over GF(2⁸), the
 * parts, combining them, the help link and its five words, and a part
 * sealed to a help request.
 */

import { concat, equal } from '../bytes.ts';
import { Identity } from './identity.ts';
import { trimmedFragment } from './links.ts';
import { WORDS } from './phrase.ts';
import {
  KeyError,
  NONCE_LEN,
  aeadOpen,
  aeadSeal,
  base64url,
  fromBase64url,
  hkdf,
  isContributory,
  label,
  random as osRandom,
  sha256,
  x25519Agree,
  x25519Public,
  type Random,
} from './primitives.ts';

// ---------------------------------------------------------------- GF(2⁸), polynomial 0x11B

export function gfMul(a: number, b: number): number {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

/** The multiplicative inverse (`a^254`); 0 has none. */
export function gfInv(a: number): number {
  if (a === 0) throw new KeyError('gf-zero');
  let r = 1;
  let x = a;
  for (let e = 254; e > 0; e >>= 1) {
    if (e & 1) r = gfMul(r, x);
    x = gfMul(x, x);
  }
  return r;
}

// ---------------------------------------------------------------- parts

/** The threshold for `n` helpers: 2 for 2 or 3, 3 for 4 or 5. */
export function thresholdFor(n: number): number {
  if (n === 2 || n === 3) return 2;
  if (n === 4 || n === 5) return 3;
  throw new KeyError('bad-part', `n is ${n}`);
}

export const PART_LEN = 84;

export interface HelperPart {
  readonly splitId: Uint8Array;
  /** The user id the secret makes. */
  readonly owner: Uint8Array;
  readonly k: number;
  readonly n: number;
  readonly x: number;
  readonly y: Uint8Array;
  readonly bytes: Uint8Array;
}

/** Parses a part: 84 bytes, version `0x01`, `k` the threshold for `n`, `1 ≤ x ≤ n`. */
export function readPart(bytes: Uint8Array): HelperPart {
  if (bytes.length !== PART_LEN) throw new KeyError('bad-length', `${bytes.length} bytes`);
  if (bytes[0] !== 0x01) throw new KeyError('unknown-version', 'part');
  const k = bytes[49]!;
  const n = bytes[50]!;
  const x = bytes[51]!;
  if (n < 2 || n > 5 || k !== thresholdFor(n)) throw new KeyError('bad-part', "k isn't the threshold for n");
  if (x < 1 || x > n) throw new KeyError('bad-part', `x is ${x}`);
  return { splitId: bytes.slice(1, 17), owner: bytes.slice(17, 49), k, n, x, y: bytes.slice(52, 84), bytes: bytes.slice() };
}

/**
 * Splits a recovery secret among `n` (2 to 5) helpers under a new
 * `random(16)` split id; part `x` goes to helper `x`.
 */
export function splitSecret(secret: Uint8Array, n: number, rng: Random = osRandom): Uint8Array[] {
  if (secret.length !== 32) throw new KeyError('bad-length', 'recovery secret');
  const k = thresholdFor(n);
  const owner = Identity.fromRecoverySecret(secret).userId;
  const splitId = rng(16);
  const coeffs = Array.from({ length: k - 1 }, () => rng(32));
  const parts: Uint8Array[] = [];
  for (let x = 1; x <= n; x++) {
    const y = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      let acc = 0; // Horner: secret ⊕ c1·x ⊕ … ⊕ c_(k-1)·x^(k-1)
      for (let j = k - 2; j >= 0; j--) acc = gfMul(acc, x) ^ coeffs[j]![i]!;
      y[i] = gfMul(acc, x) ^ secret[i]!;
    }
    parts.push(concat(Uint8Array.of(0x01), splitId, owner, Uint8Array.of(k, n, x), y));
  }
  return parts;
}

/**
 * Combines parts of one split: the same split id, owner, `k` and `n`, no
 * `x` twice, at least `k`; interpolates `k` of them at 0. The result MUST
 * make the owner's user id.
 * With more than `k`, the first `k` in the order given count, and no
 * other choice is tried (§5.13 "Parts"; README Known issues).
 */
export function combineParts(parts: readonly Uint8Array[]): { recoverySecret: Uint8Array; owner: Uint8Array } {
  const ps = parts.map(readPart);
  if (ps.length === 0) throw new KeyError('bad-part', 'no parts');
  const first = ps[0]!;
  for (const p of ps) {
    if (!equal(p.splitId, first.splitId) || !equal(p.owner, first.owner) || p.k !== first.k || p.n !== first.n) {
      throw new KeyError('bad-part', 'different splits');
    }
  }
  const xs = new Set(ps.map((p) => p.x));
  if (xs.size !== ps.length) throw new KeyError('bad-part', 'x twice');
  if (ps.length < first.k) throw new KeyError('bad-part', 'fewer than k');
  const use = ps.slice(0, first.k);
  const secret = new Uint8Array(32);
  for (let j = 0; j < use.length; j++) {
    // Lagrange basis at 0: Π_{m≠j} x_m / (x_m − x_j); in GF(2⁸) − is ⊕.
    let num = 1;
    let den = 1;
    for (let m = 0; m < use.length; m++) {
      if (m === j) continue;
      num = gfMul(num, use[m]!.x);
      den = gfMul(den, use[m]!.x ^ use[j]!.x);
    }
    const l = gfMul(num, gfInv(den));
    for (let i = 0; i < 32; i++) secret[i] = secret[i]! ^ gfMul(l, use[j]!.y[i]!);
  }
  if (!equal(Identity.fromRecoverySecret(secret).userId, first.owner)) {
    throw new KeyError('bad-part', "not the owner's secret");
  }
  return { recoverySecret: secret, owner: first.owner };
}

/**
 * What a new device does with the parts that arrived (§5.13): parts of
 * several owners recover nothing; of one owner's splits, the first that
 * combines, in the order the parts arrived. Parts that don't parse are
 * left out.
 * Splits are ordered by the arrival of their first part (§5.13 "Parts").
 */
export function recoverFromParts(parts: readonly Uint8Array[]): { recoverySecret: Uint8Array; owner: Uint8Array } {
  const read: HelperPart[] = [];
  for (const b of parts) {
    try {
      read.push(readPart(b));
    } catch {
      /* not a part */
    }
  }
  if (read.length === 0) throw new KeyError('bad-part', 'no parts');
  const owner = read[0]!.owner;
  if (read.some((p) => !equal(p.owner, owner))) throw new KeyError('bad-part', 'parts of several owners');
  const splits: HelperPart[][] = [];
  for (const p of read) {
    const s = splits.find((g) => equal(g[0]!.splitId, p.splitId) && g[0]!.k === p.k && g[0]!.n === p.n);
    if (s === undefined) splits.push([p]);
    else if (!s.some((q) => q.x === p.x)) s.push(p);
  }
  for (const s of splits) {
    try {
      return combineParts(s.map((p) => p.bytes));
    } catch {
      /* try the next split */
    }
  }
  throw new KeyError('bad-part', 'no split combines');
}

// ---------------------------------------------------------------- asking for help

export interface HelpRequest {
  readonly requestId: Uint8Array;
  readonly public: Uint8Array;
}

/** A new help request: a `random(16)` id and a one-time X25519 secret. */
export function newHelpRequest(rng: Random = osRandom): HelpRequest & { secret: Uint8Array } {
  const secret = rng(32);
  return { requestId: rng(16), secret, public: x25519Public(secret) };
}

/** `<base>/help#base64url(request_id(16) ‖ X25519(s, 9)(32))`. */
export function formatHelpLink(base: string, r: HelpRequest): string {
  return `${base.endsWith('/') ? base.slice(0, -1) : base}/help#${base64url(concat(r.requestId, r.public))}`;
}

/**
 * Reads a help link (§5.13): trimmed, split at the first `#`; the fragment
 * alone, or after an empty text or one ending in `/help` (trailing `/`
 * removed, a query refused); 64 characters; the key contributory.
 */
export function parseHelpLink(text: string): HelpRequest {
  const fragment = trimmedFragment(text, '/help', true);
  if (fragment.length !== 64) throw new KeyError('bad-link', `fragment of ${fragment.length} characters`);
  const b = fromBase64url(fragment);
  const pk = b.slice(16, 48);
  if (!isContributory(pk)) throw new KeyError('bad-key', 'low-order key');
  return { requestId: b.slice(0, 16), public: pk };
}

/** The five words both devices show: the first 55 bits of `h`, 11 bits a word. */
export function helpWords(r: HelpRequest): string[] {
  const h = sha256(label('todomu/v1/help-words'), r.requestId, r.public);
  let v = 0n;
  for (let i = 0; i < 7; i++) v = (v << 8n) | BigInt(h[i]!);
  v >>= 1n; // 56 → 55 bits
  const out: string[] = [];
  for (let i = 4; i >= 0; i--) out.push(WORDS[Number((v >> BigInt(11 * i)) & 0x7ffn)]!);
  return out;
}

export const HELP_BLOB_LEN = 157;

function helpKey(shared: Uint8Array, ephPk: Uint8Array, requestPk: Uint8Array, requestId: Uint8Array): Uint8Array {
  return hkdf(shared, concat(ephPk, requestPk), concat(label('todomu/v1/help'), requestId));
}

function helpAad(requestId: Uint8Array): Uint8Array {
  return concat(label('todomu/v1/help\0'), Uint8Array.of(0x01), requestId);
}

/** A helper seals their part (84 bytes) to a request: 157 bytes. */
export function sealHelp(
  part: Uint8Array,
  to: HelpRequest,
  rnd: { eph?: Uint8Array; nonce?: Uint8Array } = {},
  rng: Random = osRandom,
): Uint8Array {
  readPart(part);
  const eph = rnd.eph ?? rng(32);
  const ephPk = x25519Public(eph);
  const nonce = rnd.nonce ?? rng(NONCE_LEN);
  const key = helpKey(x25519Agree(eph, to.public), ephPk, to.public, to.requestId);
  return concat(Uint8Array.of(0x01), ephPk, nonce, aeadSeal(key, nonce, helpAad(to.requestId), part));
}

/**
 * Opens a sealed part with the stored request (`request_id(16) ‖ X25519
 * secret(32)`). A blob that isn't exactly 157 bytes is refused.
 */
export function openHelp(request: Uint8Array, blob: Uint8Array): Uint8Array {
  if (request.length !== 48) throw new KeyError('bad-length', 'help request');
  if (blob.length !== HELP_BLOB_LEN) throw new KeyError('bad-length', `${blob.length} bytes`);
  if (blob[0] !== 0x01) throw new KeyError('unknown-version', 'sealed part');
  const requestId = request.subarray(0, 16);
  const secret = request.subarray(16, 48);
  const ephPk = blob.subarray(1, 33);
  let shared: Uint8Array;
  try {
    shared = x25519Agree(secret, ephPk);
  } catch {
    throw new KeyError('decryption-failed');
  }
  return aeadOpen(helpKey(shared, ephPk, x25519Public(secret), requestId), blob.subarray(33, 57), helpAad(requestId), blob.subarray(57));
}

/**
 * The primitives of 5-keys.md §5.1, as this section uses them: SHA-256,
 * HKDF-SHA256, HMAC-SHA256, XChaCha20-Poly1305, X25519 (refusing an
 * all-zero shared secret), Ed25519 with strict verification, ML-KEM-768
 * from `d ‖ z`, and canonical base64url.
 *
 * Browser-safe: only @noble/* and web APIs.
 */

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf as nobleHkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 as nobleSha256, sha512 } from '@noble/hashes/sha2.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { CodecError, concat, utf8 } from '../bytes.ts';

/**
 * Why something in section 5 was refused. `reason` is a short code; the
 * message adds detail. Every check of this section throws one.
 */
export class KeyError extends CodecError {
  constructor(reason: string, detail?: string) {
    super(reason, detail);
    this.name = 'KeyError';
  }
}

/** An ASCII label as bytes (`\0` written explicitly where the spec shows it). */
export const label = (text: string): Uint8Array => utf8(text);

export function sha256(...parts: Uint8Array[]): Uint8Array {
  return nobleSha256(concat(...parts));
}

/**
 * `HKDF(ikm, salt, info)[0..length]`, extract then expand. `salt`
 * undefined is `∅` (RFC 5869: 32 zero bytes).
 */
export function hkdf(ikm: Uint8Array, salt: Uint8Array | undefined, info: Uint8Array, length = 32): Uint8Array {
  return nobleHkdf(nobleSha256, ikm, salt, info, length);
}

export function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  return hmac(nobleSha256, key, message);
}

/** Constant-time equality of two byte strings (length is not secret). */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

/** `random(n)`: `n` bytes from the platform CSPRNG (web crypto). */
export type Random = (n: number) => Uint8Array;
export const random: Random = (n) => {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
};

export function u32be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) throw new KeyError('out-of-range', `not a u32: ${n}`);
  return Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
}

export function readU32(b: Uint8Array, at: number): number {
  return ((b[at]! << 24) >>> 0) + (b[at + 1]! << 16) + (b[at + 2]! << 8) + b[at + 3]!;
}

// ---------------------------------------------------------------- AEAD

export const NONCE_LEN = 24;
export const TAG_LEN = 16;

export function aeadSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  return xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
}

/** Opens or throws `KeyError("decryption-failed")`, saying nothing of why. */
export function aeadOpen(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  try {
    return xchacha20poly1305(key, nonce, aad).decrypt(ciphertext);
  } catch {
    throw new KeyError('decryption-failed');
  }
}

// ---------------------------------------------------------------- X25519

/** `X25519(secret, 9)`: the public key of a 32-byte secret (clamped when used). */
export function x25519Public(secret: Uint8Array): Uint8Array {
  return x25519.getPublicKey(secret);
}

/**
 * `X25519(secret, pk)`. An all-zero result (a low-order `pk`) throws
 * `KeyError("non-contributory")`: §5.1, sealing fails, and opening fails
 * as if the AEAD had (callers opening map it to their AEAD failure).
 */
export function x25519Agree(secret: Uint8Array, pk: Uint8Array): Uint8Array {
  if (pk.length !== 32) throw new KeyError('bad-key', 'X25519 key length');
  let out: Uint8Array;
  try {
    out = x25519.getSharedSecret(secret, pk);
  } catch {
    throw new KeyError('non-contributory');
  }
  let any = 0;
  for (const b of out) any |= b;
  if (any === 0) throw new KeyError('non-contributory');
  return out;
}

const FIXED_SCALAR = new Uint8Array(32).fill(0x5c);

/** §5.1: `X25519(s, pk)` for a fixed scalar isn't all zeros. */
export function isContributory(pk: Uint8Array): boolean {
  if (pk.length !== 32) return false;
  try {
    x25519Agree(FIXED_SCALAR, pk);
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- Ed25519

const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const Point = ed25519.Point;

/** The Ed25519 public key of a 32-byte seed (RFC 8032 §5.1.5). */
export function ed25519Public(seed: Uint8Array): Uint8Array {
  return ed25519.getPublicKey(seed);
}

/** Ed25519 signature (deterministic) by the key made from `seed`. */
export function ed25519Sign(seed: Uint8Array, message: Uint8Array): Uint8Array {
  return ed25519.sign(message, seed);
}

function leToBig(b: Uint8Array): bigint {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]!);
  return n;
}

/**
 * Decodes a point as curve25519-dalek's `decompress` does (the y
 * coordinate taken mod p, `-0` allowed), or null.
 * (§5.1, "Checking keys and signatures").
 */
function decodePoint(bytes: Uint8Array) {
  if (bytes.length !== 32) return null;
  try {
    return Point.fromBytes(bytes, true);
  } catch {
    return null;
  }
}

/**
 * §5.1: an Ed25519 public key MUST decode as a point and MUST NOT be of
 * small order.
 */
export function isValidEd25519Public(pk: Uint8Array): boolean {
  const p = decodePoint(pk);
  return p !== null && !p.isSmallOrder();
}

/**
 * Strict Ed25519 verification, as ed25519-dalek's `verify_strict`
 * (§5.1): `S` canonical (< L); `A` and `R` decode and aren't of small
 * order; cofactorless: the encoding of `[S]B − [k]A` equals `R`'s bytes,
 * `k = SHA-512(R ‖ A ‖ M) mod L` over the bytes as given.
 */
export function verifyStrict(pk: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== 64 || pk.length !== 32) return false;
  const rBytes = sig.subarray(0, 32);
  const s = leToBig(sig.subarray(32, 64));
  if (s >= ED_L) return false;
  const A = decodePoint(pk);
  const R = decodePoint(rBytes);
  if (A === null || R === null || A.isSmallOrder() || R.isSmallOrder()) return false;
  const k = leToBig(sha512(concat(rBytes, pk, message))) % ED_L;
  const expected = Point.BASE.multiplyUnsafe(s).subtract(A.multiplyUnsafe(k));
  const enc = expected.toBytes();
  for (let i = 0; i < 32; i++) if (enc[i] !== rBytes[i]) return false;
  return true;
}

// ---------------------------------------------------------------- ML-KEM-768

export const KEM_EK_LEN = 1184;
export const KEM_DK_LEN = 2400;
export const KEM_CT_LEN = 1088;

/** `ML-KEM.KeyGen_internal(d, z)` from 64 bytes `d ‖ z`. */
export function kemKeyPair(dz: Uint8Array): { ek: Uint8Array; dk: Uint8Array } {
  if (dz.length !== 64) throw new KeyError('bad-key', 'ML-KEM seed length');
  const { publicKey, secretKey } = ml_kem768.keygen(dz);
  return { ek: publicKey, dk: secretKey };
}

/**
 * FIPS 203 §7.2 input check of an encapsulation key: 1184 bytes, and
 * every 12-bit coefficient of its first 1152 bytes is below q = 3329.
 */
export function isValidKemEk(ek: Uint8Array): boolean {
  if (ek.length !== KEM_EK_LEN) return false;
  for (let i = 0; i < 1152; i += 3) {
    const b0 = ek[i]!, b1 = ek[i + 1]!, b2 = ek[i + 2]!;
    if ((b0 | ((b1 & 0x0f) << 8)) >= 3329) return false;
    if (((b1 >> 4) | (b2 << 4)) >= 3329) return false;
  }
  return true;
}

/** `ML-KEM-768.Encaps_internal(ek, m)`: `(ct, ss)`. Refuses an `ek` failing the check. */
export function kemEncaps(ek: Uint8Array, m: Uint8Array): { ct: Uint8Array; ss: Uint8Array } {
  if (!isValidKemEk(ek)) throw new KeyError('bad-key', 'ML-KEM encapsulation key');
  if (m.length !== 32) throw new KeyError('bad-key', 'ML-KEM randomness length');
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(ek, m);
  return { ct: cipherText, ss: sharedSecret };
}

/** Decapsulation (implicit rejection: a tampered `ct` gives a random secret). */
export function kemDecaps(dk: Uint8Array, ct: Uint8Array): Uint8Array {
  if (ct.length !== KEM_CT_LEN) throw new KeyError('bad-length', 'ML-KEM ciphertext');
  return ml_kem768.decapsulate(ct, dk);
}

// ---------------------------------------------------------------- base64url

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64_INDEX = new Map([...B64].map((c, i) => [c, i]));

/** base64url without padding. */
export function base64url(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 3 <= bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += B64[n >> 18]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + B64[n & 63]!;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i]! << 16;
    out += B64[n >> 18]! + B64[(n >> 12) & 63]!;
  } else if (rest === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += B64[n >> 18]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]!;
  }
  return out;
}

/**
 * Canonical base64url without padding (§5.1): only the URL-safe alphabet,
 * no `=`, no length ≡ 1 (mod 4), and the unused trailing bits zero.
 * Throws `KeyError("bad-base64url")`.
 */
export function fromBase64url(text: string): Uint8Array {
  if (text.length % 4 === 1) throw new KeyError('bad-base64url', 'length');
  const out = new Uint8Array(Math.floor((text.length * 3) / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (const c of text) {
    const v = B64_INDEX.get(c);
    if (v === undefined) throw new KeyError('bad-base64url', `character ${JSON.stringify(c)}`);
    acc = ((acc << 6) | v) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 255;
    }
  }
  if ((acc & ((1 << bits) - 1)) !== 0) throw new KeyError('bad-base64url', 'non-zero trailing bits');
  return out;
}

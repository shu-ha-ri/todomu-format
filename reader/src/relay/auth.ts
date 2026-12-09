/**
 * Signing in (6-relay.md §6.3): the signed challenge message, proof of
 * work, and signers. Keys come from src/keys (5-keys.md §5.2, §5.6); a
 * caller may also pass any {@link Signer} of its own (a callback over a
 * key held elsewhere).
 *
 * Browser-safe: no Node APIs.
 */

import { concat, u64be, utf8 } from '../bytes.ts';
import {
  authMessage as keysAuthMessage,
  ed25519Sign,
  Identity,
  linkKeys,
  parseShareUrl,
  sha256,
  verifyAuth as keysVerifyAuth,
} from '../keys/index.ts';
import { PURPOSES, type Challenge, type Purpose } from './codec.ts';

/** `pow::MAX_BITS`: a client refuses a challenge asking for more. */
export const POW_MAX_BITS = 32;

const POW_DOMAIN = utf8('todomu/v1/pow\0');

/**
 * `AuthPurpose`, the purpose byte in the signed message: `1` register,
 * `2` login, `3` link access. Not the wire index of `Purpose`.
 */
export function signedPurpose(purpose: Purpose): 1 | 2 | 3 {
  return (PURPOSES.indexOf(purpose) + 1) as 1 | 2 | 3;
}

/** The fields of a challenge the signature covers. */
export type ChallengeFields = Pick<Challenge, 'origin' | 'purpose' | 'nonce' | 'issuedAtMs'>;

/**
 * The message a device signs for a challenge (5-keys.md §5.2), with the
 * purpose byte {@link signedPurpose} gives.
 */
export function authMessage(c: ChallengeFields): Uint8Array {
  return keysAuthMessage({ purpose: signedPurpose(c.purpose), issuedAtMs: c.issuedAtMs, nonce: c.nonce, origin: c.origin });
}

/** Verifies a challenge signature strictly (5-keys.md §5.1). */
export function verifyAuth(c: ChallengeFields, publicKey: Uint8Array, signature: Uint8Array): boolean {
  return keysVerifyAuth(publicKey, { purpose: signedPurpose(c.purpose), issuedAtMs: c.issuedAtMs, nonce: c.nonce, origin: c.origin }, signature);
}

// -------------------------------------------------------- proof of work

/** What SHA-256 takes: `"todomu/v1/pow\0" ‖ nonce(32) ‖ solution(8, BE)`. */
export function powInput(nonce: Uint8Array, solution: number | bigint): Uint8Array {
  if (nonce.length !== 32) throw new RangeError('a nonce is 32 bytes');
  return concat(POW_DOMAIN, nonce, u64be(solution));
}

/** Leading zero bits, from the most significant bit of the first byte. */
export function leadingZeroBits(digest: Uint8Array): number {
  let n = 0;
  for (const b of digest) {
    if (b === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(b) - 24;
  }
  return n;
}

/** Whether `solution` meets `bits` for `nonce`. */
export function powValid(nonce: Uint8Array, solution: number | bigint, bits: number): boolean {
  return leadingZeroBits(sha256(powInput(nonce, solution))) >= bits;
}

/**
 * The first solution 0, 1, 2, … that meets `bits`, as the reference
 * client finds it. `null` for more than {@link POW_MAX_BITS}: such a
 * relay is broken or hostile. With 0 bits the answer is 0.
 */
export function solvePow(nonce: Uint8Array, bits: number): number | null {
  if (!Number.isInteger(bits) || bits < 0 || bits > POW_MAX_BITS) return null;
  if (bits === 0) return 0;
  const input = powInput(nonce, 0);
  const tail = new DataView(input.buffer, input.byteOffset + input.length - 8, 8);
  for (let s = 0; s <= Number.MAX_SAFE_INTEGER; s++) {
    tail.setBigUint64(0, BigInt(s), false);
    if (leadingZeroBits(sha256(input)) >= bits) return s;
  }
  return null;
}

// --------------------------------------------- signers (minimal §5)

/** Signs a sign-in message with an Ed25519 key held somewhere. */
export type SignFn = (message: Uint8Array) => Uint8Array | Promise<Uint8Array>;

/** A member: an identity, which registers and logs in. */
export interface MemberSigner {
  readonly kind: 'member';
  /** The user id, 32 bytes. */
  readonly userId: Uint8Array;
  /** The Ed25519 public key (`sign`), 32 bytes. */
  readonly signKey: Uint8Array;
  /** The X25519 public key (`agree`), 32 bytes. */
  readonly agreeKey: Uint8Array;
  readonly sign: SignFn;
}

/** A guest: a share link, whose auth key logs in to its one list. */
export interface GuestSigner {
  readonly kind: 'guest';
  /** The link id, 16 bytes. */
  readonly link: Uint8Array;
  /** The list the share URL names, 16 bytes: the session must be for it. */
  readonly list: Uint8Array;
  /** The link's Ed25519 auth public key, 32 bytes. */
  readonly authKey: Uint8Array;
  readonly sign: SignFn;
}

export type Signer = MemberSigner | GuestSigner;

/** An identity's signer (5-keys.md §5.2), from its seed or its {@link Identity}. */
export function memberSigner(seedOrIdentity: Uint8Array | Identity): MemberSigner {
  const id = seedOrIdentity instanceof Identity ? seedOrIdentity : new Identity(seedOrIdentity);
  return { kind: 'member', userId: id.userId, signKey: id.sign, agreeKey: id.agree, sign: (m) => id.signBytes(m) };
}

/** A share link's signer from its secret (5-keys.md §5.6, Link keys). */
export function linkSigner(secret: Uint8Array, link: Uint8Array, list: Uint8Array): GuestSigner {
  if (list.length !== 16) throw new RangeError('a list id is 16 bytes');
  const keys = linkKeys(secret, link);
  return { kind: 'guest', link: keys.linkId, list: list.slice(), authKey: keys.auth, sign: (m) => ed25519Sign(keys.authSeed, m) };
}

/** A guest's signer for a share URL (5-keys.md §5.6). */
export function guestFromShareUrl(url: string): GuestSigner {
  const s = parseShareUrl(url);
  return linkSigner(s.secret, s.linkId, s.listId);
}

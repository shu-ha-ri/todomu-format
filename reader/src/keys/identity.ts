/**
 * The identity (5-keys.md §5.2): keys from the seed, the user id, the
 * signed ML-KEM key, the sign-in challenge, My Inbox; and the recovery key
 * a recovery secret makes (§5.12).
 */

import { concat, equal, utf8 } from '../bytes.ts';
import { seedFromRecoverySecret } from './phrase.ts';
import {
  KEM_EK_LEN,
  KeyError,
  ed25519Public,
  ed25519Sign,
  hkdf,
  isContributory,
  isValidEd25519Public,
  isValidKemEk,
  kemKeyPair,
  label,
  sha256,
  verifyStrict,
  x25519Public,
} from './primitives.ts';

/** A person's public keys, `sign ‖ agree` (`PublicIdentity`). */
export interface PublicIdentity {
  /** Ed25519 public key. */
  readonly sign: Uint8Array;
  /** X25519 public key. */
  readonly agree: Uint8Array;
}

/** `user_id = SHA-256("todomu/v1/user-id" ‖ sign(32) ‖ agree(32))`. */
export function userIdOf(keys: PublicIdentity): Uint8Array {
  if (keys.sign.length !== 32 || keys.agree.length !== 32) throw new KeyError('bad-key', 'public key length');
  return sha256(label('todomu/v1/user-id'), keys.sign, keys.agree);
}

/**
 * §5.1: an identity's keys are valid if the Ed25519 key decodes and isn't
 * of small order and the X25519 key is contributory.
 */
export function areValidKeys(keys: PublicIdentity): boolean {
  return isValidEd25519Public(keys.sign) && isContributory(keys.agree);
}

/** Throws `KeyError("bad-key")` unless {@link areValidKeys}. */
export function checkKeys(keys: PublicIdentity, what = 'keys'): void {
  if (!isValidEd25519Public(keys.sign)) throw new KeyError('bad-key', `${what}: Ed25519 key`);
  if (!isContributory(keys.agree)) throw new KeyError('bad-key', `${what}: low-order X25519 key`);
}

/**
 * §5.7: a member record (or `Person`, statement…) is usable only if its
 * keys give its user id and are valid.
 */
export function keysGiveUserId(keys: PublicIdentity, userId: Uint8Array): boolean {
  return userId.length === 32 && equal(userIdOf(keys), userId) && areValidKeys(keys);
}

const SIGN_INFO = label('todomu/v1/identity/sign');
const AGREE_INFO = label('todomu/v1/identity/agree');
const KEM_INFO = label('todomu/v1/identity/kem');

/** Everything a device derives from the 32-byte seed. */
export class Identity implements PublicIdentity {
  readonly seed: Uint8Array;
  /** The Ed25519 signing key's 32-byte seed. */
  readonly signSeed: Uint8Array;
  readonly sign: Uint8Array;
  /** The X25519 secret (clamped when used). */
  readonly agreeSecret: Uint8Array;
  readonly agree: Uint8Array;
  readonly userId: Uint8Array;
  #kem: { ek: Uint8Array; dk: Uint8Array } | undefined;

  constructor(seed: Uint8Array) {
    if (seed.length !== 32) throw new KeyError('bad-length', 'identity seed');
    this.seed = seed.slice();
    this.signSeed = hkdf(seed, undefined, SIGN_INFO);
    this.sign = ed25519Public(this.signSeed);
    this.agreeSecret = hkdf(seed, undefined, AGREE_INFO);
    this.agree = x25519Public(this.agreeSecret);
    this.userId = userIdOf(this);
  }

  /** The identity a recovery secret makes (its seed is derived, §5.2). */
  static fromRecoverySecret(secret: Uint8Array): Identity {
    return new Identity(seedFromRecoverySecret(secret));
  }

  /** The ML-KEM-768 key pair: `KeyGen_internal(k[0..32], k[32..64])`, `k = HKDF(seed, ∅, "…/kem")[0..64]`. */
  get kem(): { readonly ek: Uint8Array; readonly dk: Uint8Array } {
    this.#kem ??= kemKeyPair(hkdf(this.seed, undefined, KEM_INFO, 64));
    return this.#kem;
  }

  get publicIdentity(): PublicIdentity {
    return { sign: this.sign, agree: this.agree };
  }

  /** Ed25519 signature by `sign` over `message` (the caller adds the domain). */
  signBytes(message: Uint8Array): Uint8Array {
    return ed25519Sign(this.signSeed, message);
  }

  /** The signed ML-KEM key, 1313 bytes (deterministic). */
  signedKemKey(): Uint8Array {
    return makeSignedKemKey(this);
  }
}

// ---------------------------------------------------------------- the signed ML-KEM key

export const KEM_KEY_DOMAIN = label('todomu/v1/kem-key\0');
export const SIGNED_KEM_KEY_LEN = 1313;

/** A verified signed ML-KEM key (`SignedKemKey`). */
export interface SignedKemKey extends PublicIdentity {
  readonly ek: Uint8Array;
  readonly userId: Uint8Array;
  readonly bytes: Uint8Array;
}

/** `body = 0x01 ‖ sign ‖ agree ‖ ek`, then `Ed25519(sign, "todomu/v1/kem-key\0" ‖ body)`. */
export function makeSignedKemKey(id: Identity): Uint8Array {
  const body = concat(Uint8Array.of(0x01), id.sign, id.agree, id.kem.ek);
  return concat(body, id.signBytes(concat(KEM_KEY_DOMAIN, body)));
}

/**
 * Reads and verifies a signed ML-KEM key: exactly 1313 bytes, version
 * `0x01`, `ek` passes the FIPS 203 check, the keys are valid (§5.1, a
 * statement's keys) and the signature verifies by `sign`.
 */
export function readSignedKemKey(bytes: Uint8Array): SignedKemKey {
  if (bytes.length !== SIGNED_KEM_KEY_LEN) throw new KeyError('bad-length', `${bytes.length} bytes`);
  if (bytes[0] !== 0x01) throw new KeyError('unknown-version', `0x${bytes[0]!.toString(16)}`);
  const sign = bytes.slice(1, 33);
  const agree = bytes.slice(33, 65);
  const ek = bytes.slice(65, 65 + KEM_EK_LEN);
  if (!isValidKemEk(ek)) throw new KeyError('bad-key', 'ML-KEM key fails the FIPS 203 check');
  checkKeys({ sign, agree });
  const body = bytes.subarray(0, 65 + KEM_EK_LEN);
  if (!verifyStrict(sign, concat(KEM_KEY_DOMAIN, body), bytes.subarray(65 + KEM_EK_LEN))) {
    throw new KeyError('bad-signature');
  }
  return { sign, agree, ek, userId: userIdOf({ sign, agree }), bytes: bytes.slice() };
}

// ---------------------------------------------------------------- signing in

export const AUTH_DOMAIN = label('todomu/v1/auth\0');

/** Sign-in purposes (§5.2). */
export const AuthPurpose = { Register: 1, SignIn: 2, Guest: 3 } as const;
export type AuthPurpose = (typeof AuthPurpose)[keyof typeof AuthPurpose];

export interface AuthChallenge {
  readonly purpose: number;
  readonly issuedAtMs: bigint | number;
  /** 32 bytes. */
  readonly nonce: Uint8Array;
  readonly origin: string;
}

/**
 * The signed sign-in message: `"todomu/v1/auth\0" ‖ 0x01 ‖ purpose(1) ‖
 * issued_at_ms(u64) ‖ nonce(32) ‖ origin_len(u16) ‖ origin`.
 */
export function authMessage(c: AuthChallenge): Uint8Array {
  if (c.nonce.length !== 32) throw new KeyError('bad-length', 'challenge nonce');
  if (!Number.isInteger(c.purpose) || c.purpose < 0 || c.purpose > 255) throw new KeyError('out-of-range', 'purpose');
  const origin = utf8(c.origin);
  if (origin.length > 0xffff) throw new KeyError('out-of-range', 'origin length');
  const t = new Uint8Array(8);
  new DataView(t.buffer).setBigUint64(0, BigInt(c.issuedAtMs), false);
  return concat(AUTH_DOMAIN, Uint8Array.of(0x01, c.purpose), t, c.nonce, Uint8Array.of(origin.length >> 8, origin.length & 255), origin);
}

/** Signs a challenge with an identity (purposes 1, 2). Guests sign with their link's auth key (links.ts). */
export function signAuth(id: Identity, c: AuthChallenge): Uint8Array {
  return id.signBytes(authMessage(c));
}

/** Verifies a challenge signature strictly. */
export function verifyAuth(publicKey: Uint8Array, c: AuthChallenge, signature: Uint8Array): boolean {
  return verifyStrict(publicKey, authMessage(c), signature);
}

// ---------------------------------------------------------------- My Inbox

/** `UUIDv4(b)`: sets the version and variant bits of 16 bytes. */
export function uuidV4(b: Uint8Array): Uint8Array {
  if (b.length !== 16) throw new KeyError('bad-length', 'UUID');
  const out = b.slice();
  out[6] = (out[6]! & 0x0f) | 0x40;
  out[8] = (out[8]! & 0x3f) | 0x80;
  return out;
}

/** My Inbox's id and epoch-0 key, from the seed. */
export function inboxOf(seed: Uint8Array): { listId: Uint8Array; epoch: 0; key: Uint8Array } {
  if (seed.length !== 32) throw new KeyError('bad-length', 'identity seed');
  return {
    listId: uuidV4(hkdf(seed, undefined, label('todomu/v1/inbox/id')).subarray(0, 16)),
    epoch: 0,
    key: hkdf(seed, undefined, label('todomu/v1/inbox/key')),
  };
}

// ---------------------------------------------------------------- the recovery key (§5.12)

/** The recovery key's Ed25519 seed: `HKDF(recovery secret, ∅, "todomu/v1/recovery-authority")`. */
export function recoveryKeySeed(secret: Uint8Array): Uint8Array {
  if (secret.length !== 32) throw new KeyError('bad-length', 'recovery secret');
  return hkdf(secret, undefined, label('todomu/v1/recovery-authority'));
}

/** The recovery key's public half. */
export function recoveryPublicKey(secret: Uint8Array): Uint8Array {
  return ed25519Public(recoveryKeySeed(secret));
}


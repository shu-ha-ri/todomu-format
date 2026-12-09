/**
 * List keys wrapped to members and links (5-keys.md §5.4 "Member wraps",
 * §5.5 hybrid wraps, §5.6 "Link wraps"), and the key commitment.
 *
 * The epoch isn't in a wrap: it travels beside it and is bound in the KDF.
 */

import { concat } from '../bytes.ts';
import type { Identity } from './identity.ts';
import type { LinkKeys } from './links.ts';
import {
  KEM_CT_LEN,
  KEM_EK_LEN,
  KeyError,
  NONCE_LEN,
  aeadOpen,
  aeadSeal,
  hkdf,
  kemDecaps,
  kemEncaps,
  label,
  random as osRandom,
  u32be,
  x25519Agree,
  x25519Public,
  type Random,
} from './primitives.ts';

export const WRAP_V1_LEN = 105;
export const WRAP_V2_LEN = 1193;
export type WrapVersion = 1 | 2;

/** `HKDF(key, salt = list_id, info = "todomu/v1/key-commitment" ‖ epoch(4))`. */
export function keyCommitment(listId: Uint8Array, epoch: number, key: Uint8Array): Uint8Array {
  checkLen(listId, 16, 'list id');
  checkLen(key, 32, 'list key');
  return hkdf(key, listId, concat(label('todomu/v1/key-commitment'), u32be(epoch)));
}

function checkLen(b: Uint8Array, n: number, what: string): void {
  if (b.length !== n) throw new KeyError('bad-length', `${what}: ${b.length} bytes`);
}

/** The version a wrap claims (its first byte), or throws for one this reader doesn't know. */
export function wrapVersion(wrap: Uint8Array): WrapVersion {
  if (wrap.length === 0) throw new KeyError('bad-length', 'empty wrap');
  const v = wrap[0]!;
  if (v === 1 || v === 2) return v;
  throw new KeyError('unknown-version', `version 0x${v.toString(16).padStart(2, '0')}`);
}

/** Public keys a wrap is made to. `ek` is needed for a hybrid wrap. */
export interface WrapRecipient {
  readonly agree: Uint8Array;
  readonly ek?: Uint8Array;
}

/** Secret keys a wrap is opened with. */
export interface WrapOpener {
  readonly agreeSecret: Uint8Array;
  readonly agree: Uint8Array;
  /** The ML-KEM key pair, for a hybrid wrap. */
  readonly kem?: { readonly ek: Uint8Array; readonly dk: Uint8Array };
}

/** Randomness a wrap uses: given for reproducible tests, else drawn. */
export interface WrapRandomness {
  readonly eph?: Uint8Array;
  readonly nonce?: Uint8Array;
  /** ML-KEM's `m`. */
  readonly m?: Uint8Array;
}

function seal(
  version: WrapVersion,
  to: WrapRecipient,
  info: Uint8Array,
  key: Uint8Array,
  rnd: WrapRandomness,
  rng: Random,
): Uint8Array {
  checkLen(key, 32, 'list key');
  checkLen(to.agree, 32, 'X25519 key');
  const eph = rnd.eph ?? rng(32);
  const ephPk = x25519Public(eph);
  const nonce = rnd.nonce ?? rng(NONCE_LEN);
  const ssX = x25519Agree(eph, to.agree); // throws on a non-contributory key: sealing fails
  if (version === 1) {
    const kek = hkdf(ssX, concat(ephPk, to.agree), info);
    return concat(Uint8Array.of(0x01), ephPk, nonce, aeadSeal(kek, nonce, Uint8Array.of(0x01), key));
  }
  if (to.ek === undefined) throw new KeyError('bad-key', 'a hybrid wrap needs the ML-KEM key');
  const { ct, ss } = kemEncaps(to.ek, rnd.m ?? rng(32));
  const kek = hkdf(concat(ss, ssX), concat(ephPk, to.agree, ct, to.ek), info);
  return concat(Uint8Array.of(0x02), ephPk, ct, nonce, aeadSeal(kek, nonce, Uint8Array.of(0x02), key));
}

/**
 * Opens a wrap. Every failure after the version and length checks is
 * `KeyError("decryption-failed")` (a non-contributory ephemeral key
 * included, §5.1).
 */
function open(me: WrapOpener, wrap: Uint8Array, info: (v: WrapVersion) => Uint8Array): Uint8Array {
  const version = wrapVersion(wrap);
  if (version === 1) {
    if (wrap.length !== WRAP_V1_LEN) throw new KeyError('bad-length', `a 0x01 wrap of ${wrap.length} bytes`);
    const ephPk = wrap.subarray(1, 33);
    const nonce = wrap.subarray(33, 57);
    const ss = agreeOrFail(me.agreeSecret, ephPk);
    const kek = hkdf(ss, concat(ephPk, me.agree), info(1));
    return aeadOpen(kek, nonce, Uint8Array.of(0x01), wrap.subarray(57));
  }
  if (wrap.length !== WRAP_V2_LEN) throw new KeyError('bad-length', `a 0x02 wrap of ${wrap.length} bytes`);
  if (me.kem === undefined) throw new KeyError('decryption-failed', 'no ML-KEM key to open a hybrid wrap');
  const ephPk = wrap.subarray(1, 33);
  const ct = wrap.subarray(33, 33 + KEM_CT_LEN);
  const nonce = wrap.subarray(1121, 1145);
  const ssX = agreeOrFail(me.agreeSecret, ephPk);
  const ssM = kemDecaps(me.kem.dk, ct);
  if (me.kem.ek.length !== KEM_EK_LEN) throw new KeyError('bad-key', 'ML-KEM key');
  const kek = hkdf(concat(ssM, ssX), concat(ephPk, me.agree, ct, me.kem.ek), info(2));
  return aeadOpen(kek, nonce, Uint8Array.of(0x02), wrap.subarray(1145));
}

function agreeOrFail(secret: Uint8Array, pk: Uint8Array): Uint8Array {
  try {
    return x25519Agree(secret, pk);
  } catch {
    throw new KeyError('decryption-failed', 'non-contributory ephemeral key');
  }
}

// ---------------------------------------------------------------- member wraps

function memberInfo(version: WrapVersion, listId: Uint8Array, epoch: number): Uint8Array {
  checkLen(listId, 16, 'list id');
  const l = version === 1 ? 'todomu/v1/member-wrap' : 'todomu/v1/member-wrap-hybrid';
  return concat(label(l), listId, u32be(epoch));
}

/**
 * Wraps a list key to a member: `0x01` (classic, 105 bytes) or `0x02`
 * (hybrid, 1193 bytes; needs the member's published ML-KEM key).
 */
export function makeMemberWrap(
  version: WrapVersion,
  to: WrapRecipient,
  listId: Uint8Array,
  epoch: number,
  key: Uint8Array,
  rnd: WrapRandomness = {},
  rng: Random = osRandom,
): Uint8Array {
  return seal(version, to, memberInfo(version, listId, epoch), key, rnd, rng);
}

/** Opens a member wrap (either version) addressed to `me`, read at `listId`/`epoch`. */
export function openMemberWrap(me: Identity | WrapOpener, listId: Uint8Array, epoch: number, wrap: Uint8Array): Uint8Array {
  return open(me, wrap, (v) => memberInfo(v, listId, epoch));
}

// ---------------------------------------------------------------- link wraps

function linkInfo(version: WrapVersion, linkId: Uint8Array, listId: Uint8Array, epoch: number): Uint8Array {
  checkLen(linkId, 16, 'link id');
  checkLen(listId, 16, 'list id');
  const l = version === 1 ? 'todomu/v1/link-wrap' : 'todomu/v1/link-wrap-hybrid';
  return concat(label(l), linkId, listId, u32be(epoch));
}

/**
 * Wraps a list key to a link's public keys (§5.6). Members send `0x01`
 * only for now (§5.5 "Links").
 */
export function makeLinkWrap(
  version: WrapVersion,
  to: WrapRecipient,
  linkId: Uint8Array,
  listId: Uint8Array,
  epoch: number,
  key: Uint8Array,
  rnd: WrapRandomness = {},
  rng: Random = osRandom,
): Uint8Array {
  return seal(version, to, linkInfo(version, linkId, listId, epoch), key, rnd, rng);
}

/** Opens a link wrap (either version; guests MUST read `0x02`) with the link's keys. */
export function openLinkWrap(link: LinkKeys, listId: Uint8Array, epoch: number, wrap: Uint8Array): Uint8Array {
  return open(link, wrap, (v) => linkInfo(v, link.linkId, listId, epoch));
}

/**
 * Section 5 as the log judges it: src/keys' statements and wraps, with
 * their failures named as a refusal carries them (4-log.md §4.6.9).
 *
 * src/keys throws a {@link KeyError} with a short reason; the log names
 * the error `UnsupportedVersion` for a first byte other than `0x01`,
 * `Malformed` for other bytes that don't parse, and `BadSignature` for a
 * signature that doesn't check out. A move whose identities' keys aren't
 * valid, or that moves to itself, is `Malformed` (§4.6.9's table).
 *
 * Browser-safe: no Node APIs.
 */

import {
  Identity,
  KeyError,
  areValidKeys,
  keyCommitment,
  openLinkWrap,
  openMemberWrap,
  parseMove as keysParseMove,
  readKeyAnnouncement,
  readRecoveryPin,
  readSignedKemKey,
  userIdOf as keysUserIdOf,
  verifyKeyGrant,
  verifyMove as keysVerifyMove,
  type LinkKeys,
  type PublicIdentity,
} from '../keys/index.ts';

export { Identity, keyCommitment, type LinkKeys, type PublicIdentity };
export { linkKeys } from '../keys/index.ts';

/** The error a statement's parsing or checking gave. */
export type StatementErrorName = 'UnsupportedVersion' | 'Malformed' | 'BadSignature';

export class StatementError extends Error {
  override readonly name: StatementErrorName;

  constructor(name: StatementErrorName, detail?: string) {
    super(detail === undefined ? name : `${name}: ${detail}`);
    this.name = name;
  }
}

/** Names a src/keys failure as the log does. */
function named(e: unknown, keysAre: StatementErrorName = 'BadSignature'): StatementError {
  if (!(e instanceof KeyError)) throw e;
  switch (e.reason) {
    case 'unknown-version':
      return new StatementError('UnsupportedVersion', e.message);
    case 'bad-signature':
      return new StatementError('BadSignature', e.message);
    case 'bad-key':
      return new StatementError(keysAre, e.message);
    default:
      return new StatementError('Malformed', e.message);
  }
}

/** The log's order of checks: empty is `Malformed`, then the version, then the rest. */
function versionFirst(wire: Uint8Array, what: string): void {
  if (wire.length === 0) throw new StatementError('Malformed', `empty ${what}`);
  if (wire[0] !== 0x01) throw new StatementError('UnsupportedVersion');
}

/** An identity from its seed (5-keys.md §5.2). */
export function identityFromSeed(seed: Uint8Array): Identity {
  return new Identity(seed);
}

/** `user_id = SHA-256("todomu/v1/user-id" ‖ sign ‖ agree)`. */
export function userIdOf(sign: Uint8Array, agree: Uint8Array): Uint8Array {
  return keysUserIdOf({ sign, agree });
}

/** Whether a public identity's keys are valid (5-keys.md §5.1). */
export function identityKeysValid(sign: Uint8Array, agree: Uint8Array): boolean {
  return areValidKeys({ sign, agree });
}

// ---------------------------------------------------------------------------
// Key announcements

export interface Announcement {
  readonly listId: Uint8Array;
  readonly epoch: number;
  readonly commitment: Uint8Array;
  readonly reason: number;
  readonly signer: PublicIdentity;
  readonly signerUserId: Uint8Array;
  readonly recipients: readonly Uint8Array[];
  readonly links: readonly Uint8Array[];
}

/** Parses and verifies a signed key announcement. Throws a {@link StatementError}. */
export function parseAnnouncement(wire: Uint8Array): Announcement {
  versionFirst(wire, 'announcement');
  try {
    return readKeyAnnouncement(wire);
  } catch (e) {
    throw named(e);
  }
}

// ---------------------------------------------------------------------------
// Wraps

/** Whom a wrap is to, with what that recipient needs to open it. */
export type WrapOpener =
  | { readonly kind: 'member'; readonly identity: Identity }
  | { readonly kind: 'link'; readonly link: LinkKeys };

/** Opens a member or link wrap; the 32-byte key, or null if it doesn't open. */
export function openWrap(to: WrapOpener, listId: Uint8Array, epoch: number, wrap: Uint8Array): Uint8Array | null {
  try {
    const key = to.kind === 'member' ? openMemberWrap(to.identity, listId, epoch, wrap) : openLinkWrap(to.link, listId, epoch, wrap);
    return key.length === 32 ? key : null;
  } catch (e) {
    if (e instanceof KeyError) return null;
    throw e;
  }
}

// ---------------------------------------------------------------------------
// Key grants

export type GrantTarget = { readonly member: Uint8Array } | { readonly link: Uint8Array };

/** Verifies a grant's signature. Throws `BadSignature`. */
export function verifyGrant(
  listId: Uint8Array,
  to: GrantTarget,
  wraps: readonly (readonly [number, Uint8Array])[],
  signer: PublicIdentity,
  signature: Uint8Array,
): void {
  try {
    verifyKeyGrant({
      listId,
      target: to,
      wraps: wraps.map(([epoch, wrap]) => ({ epoch, wrap })),
      signerSign: signer.sign,
      signerAgree: signer.agree,
      signature,
    });
  } catch (e) {
    throw named(e);
  }
}

// ---------------------------------------------------------------------------
// Recovery pins and moves

export interface RecoveryPin {
  readonly identity: PublicIdentity;
  readonly userId: Uint8Array;
  readonly recovery: Uint8Array;
}

/** Parses and verifies a 225-byte recovery pin. Throws a {@link StatementError}. */
export function parseRecoveryPin(pin: Uint8Array): RecoveryPin {
  versionFirst(pin, 'pin');
  try {
    const p = readRecoveryPin(pin);
    return { identity: { sign: p.sign, agree: p.agree }, userId: p.userId, recovery: p.recovery };
  } catch (e) {
    throw named(e);
  }
}

export interface Move {
  readonly old: PublicIdentity;
  readonly oldUserId: Uint8Array;
  readonly new: PublicIdentity;
  readonly newUserId: Uint8Array;
  readonly newRecovery: Uint8Array;
  readonly bytes: Uint8Array;
}

/** Parses a 289-byte move, without checking it. Throws a {@link StatementError}. */
export function parseMove(moved: Uint8Array): Move {
  versionFirst(moved, 'move');
  try {
    return keysParseMove(moved);
  } catch (e) {
    throw named(e);
  }
}

/**
 * Checks a parsed move against the old identity's pinned recovery key
 * (5-keys.md §5.12). Invalid keys or a move to itself are `Malformed`
 * (4-log.md §4.6.9), a signature that fails `BadSignature`.
 */
export function verifyMove(move: Move, pinnedRecovery: Uint8Array): void {
  try {
    keysVerifyMove(move.bytes, pinnedRecovery);
  } catch (e) {
    throw named(e, 'Malformed');
  }
}

// ---------------------------------------------------------------------------
// Signed ML-KEM keys (§5.2)

/** Parses and verifies a 1313-byte signed ML-KEM key; null if it doesn't check out. */
export function parseSignedKemKey(wire: Uint8Array): { userId: Uint8Array; ek: Uint8Array } | null {
  try {
    const k = readSignedKemKey(wire);
    return { userId: k.userId, ek: k.ek };
  } catch (e) {
    if (e instanceof KeyError) return null;
    throw e;
  }
}

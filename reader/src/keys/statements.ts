/**
 * The signed statements of 5-keys.md: key announcements and owner
 * statements (§5.4), key grants (§5.4), recovery pins and moves (§5.12).
 *
 * Each `read…` parses the bytes exactly as given and verifies the
 * signature(s) strictly; any failure throws a `KeyError`.
 */

import { compare, concat, equal } from '../bytes.ts';
import { Identity, type PublicIdentity, checkKeys, recoveryKeySeed, userIdOf } from './identity.ts';
import { keyCommitment } from './wraps.ts';
import { KeyError, ed25519Public, ed25519Sign, label, readU32, u32be, verifyStrict } from './primitives.ts';

/** Ascending by bytes and without duplicates. */
function strictlyAscending(items: readonly Uint8Array[]): boolean {
  for (let i = 1; i < items.length; i++) if (compare(items[i - 1]!, items[i]!) >= 0) return false;
  return true;
}

function sortedUnique(items: readonly Uint8Array[]): Uint8Array[] {
  const out = [...items].sort(compare);
  return out.filter((x, i) => i === 0 || !equal(out[i - 1]!, x));
}

/**
 * A statement's signer. Only its `sign` key is checked, and only by the
 * signature check (4-log.md §4.4.3): its `agree` key only goes into its
 * user id.
 */
function signer(bytes: Uint8Array, at: number): PublicIdentity & { userId: Uint8Array } {
  const keys = { sign: bytes.slice(at, at + 32), agree: bytes.slice(at + 32, at + 64) };
  return { ...keys, userId: userIdOf(keys) };
}

// ---------------------------------------------------------------- key announcements

export const ANNOUNCEMENT_DOMAIN = label('todomu/v1/key-announcement\0');

/** Why a key was announced. */
export const Reason = { Created: 1, MemberRemoved: 2, LinkRevoked: 3, Scheduled: 4 } as const;
export type Reason = (typeof Reason)[keyof typeof Reason];

export interface KeyAnnouncement {
  readonly listId: Uint8Array;
  readonly epoch: number;
  readonly commitment: Uint8Array;
  readonly reason: Reason;
  readonly signer: PublicIdentity;
  readonly signerUserId: Uint8Array;
  /** User ids the key was wrapped to, ascending. */
  readonly recipients: readonly Uint8Array[];
  /** Link ids the key was wrapped to, ascending. */
  readonly links: readonly Uint8Array[];
  /** The whole announcement, as given. */
  readonly bytes: Uint8Array;
}

/** Whether an announcement commits to `key` (a candidate counts only then). */
export function commitsTo(a: KeyAnnouncement, key: Uint8Array): boolean {
  return key.length === 32 && equal(keyCommitment(a.listId, a.epoch, key), a.commitment);
}

/**
 * Parses and verifies a key announcement: version `0x01`, reason 1–4,
 * recipients and links strictly ascending, no trailing bytes, valid
 * signer keys, a strict signature.
 */
export function readKeyAnnouncement(bytes: Uint8Array): KeyAnnouncement {
  if (bytes.length < 126 + 64) throw new KeyError('bad-length', `${bytes.length} bytes`);
  if (bytes[0] !== 0x01) throw new KeyError('unknown-version', `version 0x${bytes[0]!.toString(16)}`);
  const listId = bytes.slice(1, 17);
  const epoch = readU32(bytes, 17);
  const commitment = bytes.slice(21, 53);
  const reason = bytes[53]!;
  if (reason < 1 || reason > 4) throw new KeyError('bad-reason', `reason ${reason}`);
  let at = 54 + 64;
  const n = readU32(bytes, at);
  at += 4;
  if (n > (bytes.length - at) / 32) throw new KeyError('bad-length', 'recipients');
  const recipients: Uint8Array[] = [];
  for (let i = 0; i < n; i++, at += 32) recipients.push(bytes.slice(at, at + 32));
  if (bytes.length - at < 4) throw new KeyError('bad-length', 'links');
  const m = readU32(bytes, at);
  at += 4;
  if (m > (bytes.length - at) / 16) throw new KeyError('bad-length', 'links');
  const links: Uint8Array[] = [];
  for (let i = 0; i < m; i++, at += 16) links.push(bytes.slice(at, at + 16));
  if (bytes.length - at < 64) throw new KeyError('bad-length', 'signature');
  if (bytes.length - at > 64) throw new KeyError('trailing-bytes');
  if (!strictlyAscending(recipients)) throw new KeyError('not-sorted', 'recipients not sorted');
  if (!strictlyAscending(links)) throw new KeyError('not-sorted', 'links not sorted');
  const s = signer(bytes, 54);
  if (!verifyStrict(s.sign, concat(ANNOUNCEMENT_DOMAIN, bytes.subarray(0, at)), bytes.subarray(at))) {
    throw new KeyError('bad-signature');
  }
  return {
    listId,
    epoch,
    commitment,
    reason: reason as Reason,
    signer: { sign: s.sign, agree: s.agree },
    signerUserId: s.userId,
    recipients,
    links,
    bytes: bytes.slice(),
  };
}

/** Writes and signs a key announcement (recipients and links sorted, duplicates dropped). */
export function makeKeyAnnouncement(
  by: Identity,
  a: { listId: Uint8Array; epoch: number; key: Uint8Array; reason: Reason; recipients: readonly Uint8Array[]; links: readonly Uint8Array[] },
): Uint8Array {
  const recipients = sortedUnique(a.recipients);
  const links = sortedUnique(a.links);
  const body = concat(
    Uint8Array.of(0x01),
    a.listId,
    u32be(a.epoch),
    keyCommitment(a.listId, a.epoch, a.key),
    Uint8Array.of(a.reason),
    by.sign,
    by.agree,
    u32be(recipients.length),
    ...recipients,
    u32be(links.length),
    ...links,
  );
  return concat(body, by.signBytes(concat(ANNOUNCEMENT_DOMAIN, body)));
}

// ---------------------------------------------------------------- owner statements

export const OWNERS_DOMAIN = label('todomu/v1/owners\0');

export interface OwnersStatement {
  readonly listId: Uint8Array;
  /** The statement's number (the first is 1). */
  readonly number: number;
  readonly signer: PublicIdentity;
  readonly signerUserId: Uint8Array;
  /** Non-empty, ascending. */
  readonly owners: readonly Uint8Array[];
  readonly bytes: Uint8Array;
}

/** Parses and verifies an owner statement (`SignedOwners`, §5.4, 4.5.2). */
export function readOwnersStatement(bytes: Uint8Array): OwnersStatement {
  if (bytes.length < 89 + 64) throw new KeyError('bad-length', `${bytes.length} bytes`);
  if (bytes[0] !== 0x01) throw new KeyError('unknown-version', `version 0x${bytes[0]!.toString(16)}`);
  const n = readU32(bytes, 85);
  if (n > (bytes.length - 89) / 32) throw new KeyError('bad-length', 'owners');
  const end = 89 + 32 * n;
  if (bytes.length - end < 64) throw new KeyError('bad-length', 'signature');
  if (bytes.length - end > 64) throw new KeyError('trailing-bytes');
  const owners: Uint8Array[] = [];
  for (let at = 89; at < end; at += 32) owners.push(bytes.slice(at, at + 32));
  if (owners.length === 0) throw new KeyError('no-owners');
  if (!strictlyAscending(owners)) throw new KeyError('not-sorted', 'owners not sorted');
  const s = signer(bytes, 21);
  if (!verifyStrict(s.sign, concat(OWNERS_DOMAIN, bytes.subarray(0, end)), bytes.subarray(end))) {
    throw new KeyError('bad-signature');
  }
  return {
    listId: bytes.slice(1, 17),
    number: readU32(bytes, 17),
    signer: { sign: s.sign, agree: s.agree },
    signerUserId: s.userId,
    owners,
    bytes: bytes.slice(),
  };
}

/** Writes and signs an owner statement (owners sorted, duplicates dropped; at least one). */
export function makeOwnersStatement(by: Identity, s: { listId: Uint8Array; number: number; owners: readonly Uint8Array[] }): Uint8Array {
  const owners = sortedUnique(s.owners);
  if (owners.length === 0) throw new KeyError('no-owners');
  const body = concat(Uint8Array.of(0x01), s.listId, u32be(s.number), by.sign, by.agree, u32be(owners.length), ...owners);
  return concat(body, by.signBytes(concat(OWNERS_DOMAIN, body)));
}

// ---------------------------------------------------------------- key grants

export const GRANT_DOMAIN = label('todomu/v1/key-grant\0');

/** Who a grant is to. */
export type GrantTarget = { readonly member: Uint8Array } | { readonly link: Uint8Array };

export interface GrantWrap {
  readonly epoch: number;
  readonly wrap: Uint8Array;
}

/**
 * What a grant's signature covers: `"todomu/v1/key-grant\0" ‖ 0x01 ‖
 * list_id ‖ target ‖ n(u32) ‖ n × (epoch(u32) ‖ wrap_len(u32) ‖ wrap)`,
 * the target `0x01 ‖ user_id` or `0x02 ‖ link_id`.
 */
export function keyGrantMessage(listId: Uint8Array, target: GrantTarget, wraps: readonly GrantWrap[]): Uint8Array {
  const t =
    'member' in target
      ? concat(Uint8Array.of(0x01), lengthChecked(target.member, 32, 'user id'))
      : concat(Uint8Array.of(0x02), lengthChecked(target.link, 16, 'link id'));
  const parts: Uint8Array[] = [GRANT_DOMAIN, Uint8Array.of(0x01), lengthChecked(listId, 16, 'list id'), t, u32be(wraps.length)];
  for (const w of wraps) parts.push(u32be(w.epoch), u32be(w.wrap.length), w.wrap);
  return concat(...parts);
}

function lengthChecked(b: Uint8Array, n: number, what: string): Uint8Array {
  if (b.length !== n) throw new KeyError('bad-length', what);
  return b;
}

/** A grant as its log entry carries it (4.3.5). */
export interface KeyGrant {
  readonly listId: Uint8Array;
  readonly target: GrantTarget;
  readonly wraps: readonly GrantWrap[];
  readonly signerSign: Uint8Array;
  readonly signerAgree: Uint8Array;
  readonly signature: Uint8Array;
}

/**
 * Verifies a grant's signature; returns the signer's user id. Only the
 * signer's `sign` key is checked, by the signature (4-log.md §4.4.3).
 * Whether the signer is a key owner is the log's judgement (§5.4).
 */
export function verifyKeyGrant(g: KeyGrant): Uint8Array {
  const keys = { sign: g.signerSign, agree: g.signerAgree };
  if (!verifyStrict(g.signerSign, keyGrantMessage(g.listId, g.target, g.wraps), g.signature)) {
    throw new KeyError('bad-signature');
  }
  return userIdOf(keys);
}

/** Signs a grant. */
export function makeKeyGrant(by: Identity, listId: Uint8Array, target: GrantTarget, wraps: readonly GrantWrap[]): KeyGrant {
  return {
    listId,
    target,
    wraps,
    signerSign: by.sign,
    signerAgree: by.agree,
    signature: by.signBytes(keyGrantMessage(listId, target, wraps)),
  };
}

/** A grant SHOULD hold at most this many epochs. */
export const GRANT_MAX_EPOCHS = 32;

// ---------------------------------------------------------------- recovery pins (§5.12)

export const PIN_DOMAIN = label('todomu/v1/recovery-pin\0');
export const PIN_LEN = 225;

export interface RecoveryPin extends PublicIdentity {
  readonly userId: Uint8Array;
  /** The recovery key's public half. */
  readonly recovery: Uint8Array;
  readonly bytes: Uint8Array;
}

/** `body = 0x01 ‖ sign ‖ agree ‖ recovery`, signed by the identity and by the recovery key. */
export function makeRecoveryPin(id: Identity, recoverySecret: Uint8Array): Uint8Array {
  const rSeed = recoveryKeySeed(recoverySecret);
  const body = concat(Uint8Array.of(0x01), id.sign, id.agree, ed25519Public(rSeed));
  const m = concat(PIN_DOMAIN, body);
  return concat(body, id.signBytes(m), ed25519Sign(rSeed, m));
}

/** Parses a pin; it verifies only if the identity's keys are valid and both signatures verify. */
export function readRecoveryPin(bytes: Uint8Array): RecoveryPin {
  if (bytes.length !== PIN_LEN) throw new KeyError('bad-length', `${bytes.length} bytes`);
  if (bytes[0] !== 0x01) throw new KeyError('unknown-version', `version 0x${bytes[0]!.toString(16)}`);
  const sign = bytes.slice(1, 33);
  const agree = bytes.slice(33, 65);
  const recovery = bytes.slice(65, 97);
  checkKeys({ sign, agree });
  const m = concat(PIN_DOMAIN, bytes.subarray(0, 97));
  if (!verifyStrict(sign, m, bytes.subarray(97, 161))) throw new KeyError('bad-signature', "the identity's");
  if (!verifyStrict(recovery, m, bytes.subarray(161, 225))) throw new KeyError('bad-signature', "the recovery key's");
  return { sign, agree, userId: userIdOf({ sign, agree }), recovery, bytes: bytes.slice() };
}

// ---------------------------------------------------------------- moves (§5.12)

export const MOVED_DOMAIN = label('todomu/v1/moved\0');
export const MOVE_LEN = 289;

export interface Move {
  readonly old: PublicIdentity;
  readonly oldUserId: Uint8Array;
  readonly new: PublicIdentity;
  readonly newUserId: Uint8Array;
  /** The new identity's recovery key (public). */
  readonly newRecovery: Uint8Array;
  readonly bytes: Uint8Array;
}

/**
 * `body = 0x01 ‖ old.sign ‖ old.agree ‖ new.sign ‖ new.agree ‖
 * new_recovery`, signed by the old recovery key and by the new identity.
 */
export function makeMove(old: PublicIdentity, oldRecoverySecret: Uint8Array, to: Identity, newRecoverySecret: Uint8Array): Uint8Array {
  const body = concat(Uint8Array.of(0x01), old.sign, old.agree, to.sign, to.agree, ed25519Public(recoveryKeySeed(newRecoverySecret)));
  const m = concat(MOVED_DOMAIN, body);
  return concat(body, ed25519Sign(recoveryKeySeed(oldRecoverySecret), m), to.signBytes(m));
}

/** Parses a move without verifying it (the log's "MUST parse" step). */
export function parseMove(bytes: Uint8Array): Move {
  if (bytes.length !== MOVE_LEN) throw new KeyError('bad-length', `${bytes.length} bytes`);
  if (bytes[0] !== 0x01) throw new KeyError('unknown-version', `version 0x${bytes[0]!.toString(16)}`);
  const old = { sign: bytes.slice(1, 33), agree: bytes.slice(33, 65) };
  const nw = { sign: bytes.slice(65, 97), agree: bytes.slice(97, 129) };
  return {
    old,
    oldUserId: userIdOf(old),
    new: nw,
    newUserId: userIdOf(nw),
    newRecovery: bytes.slice(129, 161),
    bytes: bytes.slice(),
  };
}

/**
 * Verifies a move against the recovery key this log pinned for the old
 * identity, never one the relay supplies: both identities' keys valid,
 * the new identity isn't the old one, the first signature by the pinned
 * key, the second by the new identity's `sign`.
 * User ids are compared (keeping `sign` and changing `agree` is a real
 * move), and `new_recovery` isn't checked (§5.12, "Judging a move").
 */
export function verifyMove(bytes: Uint8Array, pinnedRecovery: Uint8Array): Move {
  const mv = parseMove(bytes);
  checkKeys(mv.old, 'old identity');
  checkKeys(mv.new, 'new identity');
  if (equal(mv.oldUserId, mv.newUserId)) throw new KeyError('moves-to-itself');
  const m = concat(MOVED_DOMAIN, bytes.subarray(0, 161));
  if (!verifyStrict(pinnedRecovery, m, bytes.subarray(161, 225))) throw new KeyError('bad-signature', 'not the pinned key');
  if (!verifyStrict(mv.new.sign, m, bytes.subarray(225, 289))) throw new KeyError('bad-signature', "the new identity's");
  return mv;
}

/**
 * What the new identity's devices check on a move fetched from the relay
 * (§5.12, "Lists the old identity created"): only the new identity's
 * signature, and that it names `me`.
 */
export function verifyMoveToMe(bytes: Uint8Array, me: Uint8Array): Move {
  const mv = parseMove(bytes);
  if (!equal(mv.newUserId, me)) throw new KeyError('not-mine', 'the move names another new identity');
  checkKeys(mv.new, 'new identity');
  if (!verifyStrict(mv.new.sign, concat(MOVED_DOMAIN, bytes.subarray(0, 161)), bytes.subarray(225, 289))) {
    throw new KeyError('bad-signature', "the new identity's");
  }
  return mv;
}

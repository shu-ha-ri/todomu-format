/**
 * The sealed invite (5-keys.md §5.8): sealing, opening, the invite id;
 * and the padding of sealed blobs it uses (4-log.md §4.4.2).
 */

import { concat, equal, fromUtf8, utf8 } from '../bytes.ts';
import { Identity, type PublicIdentity, checkKeys, userIdOf } from './identity.ts';
import { inviteTagMatches } from './links.ts';
import {
  KeyError,
  NONCE_LEN,
  TAG_LEN,
  aeadOpen,
  aeadSeal,
  hkdf,
  label,
  random as osRandom,
  sha256,
  verifyStrict,
  x25519Agree,
  x25519Public,
  type Random,
} from './primitives.ts';

// ---------------------------------------------------------------- padding (4.4.2)

/** The Padmé length of 4.4.2: 256 up to 256, then rounded up to a Padmé size. */
export function paddedLen(n: number): number {
  if (n <= 256) return 256;
  const e = Math.floor(Math.log2(n));
  const s = Math.floor(Math.log2(e)) + 1;
  const mask = 2 ** (e - s) - 1;
  return (n + mask) & ~mask;
}

/** `plaintext ‖ 0x80 ‖ 0x00…` up to `paddedLen(len + 1)`. */
export function pad(plaintext: Uint8Array): Uint8Array {
  const out = new Uint8Array(paddedLen(plaintext.length + 1));
  out.set(plaintext);
  out[plaintext.length] = 0x80;
  return out;
}

/** Strips the padding: the last non-zero byte MUST be `0x80`. The padded length isn't checked. */
export function unpad(padded: Uint8Array): Uint8Array {
  let i = padded.length - 1;
  while (i >= 0 && padded[i] === 0) i--;
  if (i < 0 || padded[i] !== 0x80) throw new KeyError('bad-padding');
  return padded.slice(0, i);
}

// ---------------------------------------------------------------- profiles and names

/** A profile as an invite carries it (1-model.md §1.12.1). */
export interface InviteProfile {
  readonly name: string;
  /** An avatar id, or null for none. */
  readonly avatar: string | null;
  readonly colour: string;
}

const ID_RE = /^[a-z0-9-]{1,24}$/;

/**
 * 1-model.md §1.12.1: name at most 60 characters (scalar values); avatar
 * none or an id; colour an id (ids: 1–24 bytes of `a`–`z`, `0`–`9`, `-`).
 */
export function isValidProfile(p: InviteProfile): boolean {
  return [...p.name].length <= 60 && (p.avatar === null || ID_RE.test(p.avatar)) && ID_RE.test(p.colour);
}

/**
 * Whether a character is a control character.
 * General category Cc only (U+0000–U+001F, U+007F–U+009F), as Rust's
 * `char::is_control` (§5.8, "The sealed invite").
 */
export function isControl(c: string): boolean {
  const cp = c.codePointAt(0)!;
  return cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f);
}

export const INVITE_NAME_MAX = 1024;
export const INVITE_MAX = 4096;

/** Whether a list name may stand in an invite: at most 1024 bytes, no control characters. */
export function isValidInviteListName(name: string): boolean {
  if (utf8(name).length > INVITE_NAME_MAX) return false;
  for (const c of name) if (isControl(c)) return false;
  return true;
}

/** The sealer's cleaning: control characters become spaces; over 1024 bytes, cut at a character. */
export function cleanInviteListName(name: string): string {
  let out = '';
  let bytes = 0;
  for (const c of name) {
    const ch = isControl(c) ? ' ' : c;
    const n = utf8(ch).length;
    if (bytes + n > INVITE_NAME_MAX) break;
    out += ch;
    bytes += n;
  }
  return out;
}

// ---------------------------------------------------------------- the sealed invite

export const INVITE_DOMAIN = label('todomu/v1/invite\0');

/** What a sealed invite says, once opened. */
export interface Invite {
  readonly listId: Uint8Array;
  /** The list's creator (a user id), from the inviter. */
  readonly creator: Uint8Array;
  readonly inviter: PublicIdentity;
  readonly inviterUserId: Uint8Array;
  readonly invitee: Uint8Array;
  /** 1 owner, 2 editor, 3 viewer (invite numbering). */
  readonly role: 1 | 2 | 3;
  readonly tag: Uint8Array;
  readonly listName: string;
  readonly profile: InviteProfile | null;
  /** 0 a list of tasks (no kind byte), 1 a vault, 2 a helper list. */
  readonly kind: 0 | 1 | 2;
  /** `SHA-256("todomu/v1/invite-id\0" ‖ sealed)[0..16]`. */
  readonly inviteId: Uint8Array;
}

/** The invite id, which names one sealed invite wherever it turns up. */
export function inviteId(sealed: Uint8Array): Uint8Array {
  return sha256(label('todomu/v1/invite-id\0'), sealed).slice(0, 16);
}

function inviteKey(shared: Uint8Array, ephPk: Uint8Array, inviteeAgree: Uint8Array, listId: Uint8Array): Uint8Array {
  return hkdf(shared, concat(ephPk, inviteeAgree), concat(label('todomu/v1/invite'), listId));
}

function encodeProfile(p: InviteProfile | null): Uint8Array {
  if (p === null) return Uint8Array.of(0x00);
  const parts = [utf8(p.name), utf8(p.avatar ?? ''), utf8(p.colour)];
  const out: Uint8Array[] = [Uint8Array.of(0x01)];
  for (const b of parts) {
    if (b.length > 255) throw new KeyError('too-long', 'profile part');
    out.push(Uint8Array.of(b.length), b);
  }
  return concat(...out);
}

export interface InviteToSeal {
  readonly listId: Uint8Array;
  readonly creator: Uint8Array;
  /** The invitee's public keys (the user id is taken from them). */
  readonly invitee: PublicIdentity;
  readonly role: 1 | 2 | 3;
  /** From the invitee's contact link, or from a fresh `random(16)` secret for someone I know (§5.9). */
  readonly tag: Uint8Array;
  readonly listName: string;
  readonly profile: InviteProfile | null;
  readonly kind: 0 | 1 | 2;
}

/**
 * Seals an invite (the inviter's device). The sealer cleans the list name
 * and drops what isn't valid in the profile (the avatar, then the
 * profile), so the result fits.
 */
export function sealInvite(
  inviter: Identity,
  inv: InviteToSeal,
  rnd: { eph?: Uint8Array; nonce?: Uint8Array } = {},
  rng: Random = osRandom,
): Uint8Array {
  checkKeys(inv.invitee, 'invitee');
  if (inv.tag.length !== 32) throw new KeyError('bad-length', 'tag');
  let profile = inv.profile;
  if (profile !== null && !isValidProfile(profile)) profile = { ...profile, avatar: null };
  if (profile !== null && !isValidProfile(profile)) profile = null;
  const name = utf8(cleanInviteListName(inv.listName));
  const payload = concat(
    inv.listId,
    inv.creator,
    inviter.sign,
    inviter.agree,
    userIdOf(inv.invitee),
    Uint8Array.of(inv.role),
    inv.tag,
    Uint8Array.of(name.length >> 8, name.length & 255),
    name,
    encodeProfile(profile),
    inv.kind === 0 ? new Uint8Array(0) : Uint8Array.of(inv.kind),
  );
  const signed = concat(payload, inviter.signBytes(concat(INVITE_DOMAIN, payload)));
  const eph = rnd.eph ?? rng(32);
  const ephPk = x25519Public(eph);
  const nonce = rnd.nonce ?? rng(NONCE_LEN);
  const key = inviteKey(x25519Agree(eph, inv.invitee.agree), ephPk, inv.invitee.agree, inv.listId);
  const sealed = concat(
    Uint8Array.of(0x01),
    ephPk,
    nonce,
    aeadSeal(key, nonce, concat(Uint8Array.of(0x01), inv.listId), pad(signed)),
  );
  if (sealed.length > INVITE_MAX) throw new KeyError('too-long', `${sealed.length} bytes`);
  return sealed;
}

/** Reads a parsed field or fails the whole invite. */
class Cursor {
  at = 0;
  readonly b: Uint8Array;
  constructor(b: Uint8Array) {
    this.b = b;
  }
  take(n: number): Uint8Array {
    if (this.at + n > this.b.length) throw new KeyError('bad-invite', 'too short');
    const out = this.b.slice(this.at, this.at + n);
    this.at += n;
    return out;
  }
  byte(): number {
    return this.take(1)[0]!;
  }
  text(n: number): string {
    return fromUtf8(this.take(n));
  }
}

/**
 * Opens a sealed invite found in the log of `listId`, for `me` (§5.8,
 * "Opening"). Every failure throws a `KeyError`; a caller treats them
 * all the same.
 */
export function openInvite(me: Identity, listId: Uint8Array, sealed: Uint8Array): Invite {
  if (sealed.length > INVITE_MAX) throw new KeyError('too-long', `${sealed.length} bytes`);
  if (sealed.length === 0 || sealed[0] !== 0x01) throw new KeyError('unknown-version', 'sealed invite');
  if (sealed.length < 1 + 32 + NONCE_LEN + TAG_LEN) throw new KeyError('bad-length', 'sealed invite');
  const ephPk = sealed.subarray(1, 33);
  let shared: Uint8Array;
  try {
    shared = x25519Agree(me.agreeSecret, ephPk);
  } catch {
    throw new KeyError('non-contributory');
  }
  const signed = unpad(
    aeadOpen(
      inviteKey(shared, ephPk, me.agree, listId),
      sealed.subarray(33, 57),
      concat(Uint8Array.of(0x01), listId),
      sealed.subarray(57),
    ),
  );
  if (signed.length < 64) throw new KeyError('bad-invite', 'too short');
  const payload = signed.subarray(0, signed.length - 64);
  const signature = signed.subarray(signed.length - 64);
  const c = new Cursor(payload);
  const innerList = c.take(16);
  const creator = c.take(32);
  const inviter = { sign: c.take(32), agree: c.take(32) };
  const invitee = c.take(32);
  const role = c.byte();
  if (role < 1 || role > 3) throw new KeyError('bad-invite', `role ${role}`);
  const tag = c.take(32);
  const nameLen = (c.byte() << 8) | c.byte();
  const listName = c.text(nameLen);
  if (!isValidInviteListName(listName)) throw new KeyError('bad-invite', 'list name');
  let profile: InviteProfile | null = null;
  const p = c.byte();
  if (p === 0x01) {
    const name = c.text(c.byte());
    const avatar = c.text(c.byte());
    const colour = c.text(c.byte());
    profile = { name, avatar: avatar === '' ? null : avatar, colour };
    if (!isValidProfile(profile)) throw new KeyError('bad-invite', 'profile');
  } else if (p !== 0x00) {
    throw new KeyError('bad-invite', `profile tag ${p}`);
  }
  let kind: 0 | 1 | 2 = 0;
  if (c.at < payload.length) {
    const k = c.byte();
    if (k !== 1 && k !== 2) throw new KeyError('bad-invite', `kind ${k}`);
    kind = k;
  }
  if (c.at !== payload.length) throw new KeyError('bad-invite', 'trailing bytes');
  checkKeys(inviter, 'inviter');
  if (!verifyStrict(inviter.sign, concat(INVITE_DOMAIN, payload), signature)) throw new KeyError('bad-signature');
  if (!equal(innerList, listId)) throw new KeyError('wrong-list', 'another list');
  if (!equal(invitee, me.userId)) throw new KeyError('not-mine', "someone else's");
  return {
    listId: innerList,
    creator,
    inviter,
    inviterUserId: userIdOf(inviter),
    invitee,
    role: role as 1 | 2 | 3,
    tag,
    listName,
    profile,
    kind,
    inviteId: inviteId(sealed),
  };
}

/** Whether an opened invite's tag was made with this contact link secret. */
export function inviteCameThrough(inv: Invite, contactSecret: Uint8Array): boolean {
  return inviteTagMatches(inv.tag, contactSecret, inv.listId, inv.creator, inv.inviterUserId, inv.invitee);
}

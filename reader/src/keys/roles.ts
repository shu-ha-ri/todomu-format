/**
 * Members, roles and key upkeep as 5-keys.md defines them: role numbers
 * (§5.7), who may write what (§5.7), when a link is live (§5.6), which
 * wrap version a member gets and when a list switches to hybrid wraps
 * (§5.5), what key upkeep does (§5.4), and what a move does to the
 * membership (§5.12).
 *
 * Pure functions over plain values: the ops and log parts hold the
 * state and call these. Users and links are hex ids.
 */

import { GRANT_MAX_EPOCHS, Reason, type GrantTarget } from './statements.ts';
import type { WrapVersion } from './wraps.ts';
import { fromHex } from '../bytes.ts';

// ---------------------------------------------------------------- roles

export type Role = 'owner' | 'editor' | 'viewer';

const OP_ROLES: readonly Role[] = ['owner', 'editor', 'viewer'];

/** A role as ops write it: 0 owner, 1 editor, 2 viewer. Undefined for any other number. */
export function roleFromOp(n: number): Role | undefined {
  return OP_ROLES[n];
}
export function roleToOp(r: Role): 0 | 1 | 2 {
  return OP_ROLES.indexOf(r) as 0 | 1 | 2;
}
/** A role as invites write it: 1 owner, 2 editor, 3 viewer. */
export function roleFromInvite(n: number): Role | undefined {
  return n >= 1 ? OP_ROLES[n - 1] : undefined;
}
export function roleToInvite(r: Role): 1 | 2 | 3 {
  return (OP_ROLES.indexOf(r) + 1) as 1 | 2 | 3;
}

// ---------------------------------------------------------------- who may write what (§5.7)

/** The changes of §5.7's table. */
export type Change =
  | 'create-list' // once; only the creator, naming themselves owner; the only op that may set Kind
  | 'task' // create, edit, complete, delete
  | 'comment-new' // as its author, on a task that exists
  | 'comment-edit'
  | 'comment-delete'
  | 'document' // vaults only
  | 'record'
  | 'list-appearance' // name, sort key, archived, icon, colour
  | 'task-extension' // a task's extension fields, task fields this app doesn't know
  | 'list-extension' // a list's extension fields, list fields this app doesn't know
  | 'delete-list'
  | 'member' // add, change or remove a member
  | 'leave' // remove themselves
  | 'share-link'
  | 'own-fields' // their own profile, ML-KEM key, recovery pin, ops version
  | 'personal-fields' // the personal list's own fields
  | 'helper-part' // helper lists only, their own
  | 'help-sent'; // helper lists only, for themselves

/** Who wrote an op: a member with a role, a guest on a live link, or nobody with a role. */
export type Author = { readonly role: Role } | { readonly guest: true } | { readonly none: true };

/** List kinds (1-model.md): 0 a list of tasks, 1 a vault, 2 a helper list. */
export type ListKind = 0 | 1 | 2;

export interface WriteContext {
  /** The list's kind, set by its create op. */
  readonly kind: ListKind;
  /** The author is the list's creator (for `create-list`). */
  readonly isCreator?: boolean;
  /** The author wrote the comment (for comment edits and deletes). */
  readonly isAuthor?: boolean;
}

const OWNER_EDITOR_GUEST: ReadonlySet<string> = new Set(['owner', 'editor', 'guest']);
const OWNER_EDITOR: ReadonlySet<string> = new Set(['owner', 'editor']);
const MEMBERS: ReadonlySet<string> = new Set(['owner', 'editor', 'viewer']);
const OWNER: ReadonlySet<string> = new Set(['owner']);

/**
 * Whether `author` may make `change` in a list of `ctx.kind` (§5.7: the
 * table, and "What a list holds"). An op that writes several fields is
 * allowed only if every one is. Before the create op is applied, the
 * creator acts as owner: pass `{ role: 'owner' }` then.
 *
 * "Their own" (the field names the op's author) and the other per-field
 * rules (a list keeps an owner; link creators and keys never change) are
 * the ops part's to check with the values; this is the role table.
 * "What a list holds" is §5.7's table by kind: list fields, members and
 * members' own fields are judged by role in every kind.
 */
export function mayWrite(change: Change, author: Author, ctx: WriteContext): boolean {
  if ('none' in author) return false;
  const who = 'guest' in author ? 'guest' : author.role;
  // What a list holds (set by Kind): tasks only in lists of tasks, documents
  // only in vaults, in a helper list nothing but the part and who sent it.
  const taskish = change === 'task' || change === 'comment-new' || change === 'comment-edit' || change === 'comment-delete' || change === 'task-extension';
  if (taskish && ctx.kind !== 0) return false;
  if (change === 'document' && ctx.kind !== 1) return false;
  if ((change === 'helper-part' || change === 'help-sent') && ctx.kind !== 2) return false;
  if (ctx.kind === 2 && (change === 'record' || change === 'share-link')) return false;
  if (ctx.kind === 1 && change === 'share-link') return false;
  switch (change) {
    case 'create-list':
      return ctx.isCreator === true && who === 'owner';
    case 'task':
    case 'comment-new':
    case 'task-extension':
      return OWNER_EDITOR_GUEST.has(who);
    case 'comment-edit':
      return OWNER_EDITOR_GUEST.has(who) && ctx.isAuthor === true;
    case 'comment-delete':
      return who === 'owner' || (OWNER_EDITOR_GUEST.has(who) && ctx.isAuthor === true);
    case 'document':
    case 'record':
    case 'list-appearance':
    case 'list-extension':
      return OWNER_EDITOR.has(who);
    case 'delete-list':
    case 'member':
    case 'share-link':
    case 'personal-fields':
    case 'helper-part':
      return OWNER.has(who);
    case 'leave':
    case 'own-fields':
    case 'help-sent':
      return MEMBERS.has(who);
  }
}

/**
 * §5.7 "A list always keeps an owner": an op whose member changes,
 * applied in order, would leave no member with the owner role is refused.
 */
export function keepsAnOwner(rolesAfter: Iterable<Role | null>): boolean {
  for (const r of rolesAfter) if (r === 'owner') return true;
  return false;
}

// ---------------------------------------------------------------- links (§5.6)

/** A link is live while it isn't revoked and its creator is a current member (both judged in log order). */
export function isLinkLive(link: { readonly revoked: boolean; readonly creator: string }, isMember: (user: string) => boolean): boolean {
  return !link.revoked && isMember(link.creator);
}

// ---------------------------------------------------------------- hybrid wraps (§5.5)

/**
 * The version a key owner's device wraps with to a member: `0x02` if the
 * member's ML-KEM key is in the list's log (and this device writes
 * `0x02`), else `0x01`. Links get `0x01` for now.
 */
export function wrapVersionFor(memberPublishedKey: boolean, deviceWritesHybrid = true): WrapVersion {
  return memberPublishedKey && deviceWritesHybrid ? 2 : 1;
}

/** An epoch is classic if any wrap of its key (key epoch, grant or snapshot) isn't `0x02`. */
export function isClassic(wrapVersions: Iterable<number>): boolean {
  for (const v of wrapVersions) if (v !== 2) return true;
  return false;
}

export const DEVICE_RECENT_HOURS = 720;

/**
 * Whether my ML-KEM key may go into my lists (§5.5 "When my devices
 * publish it"): this device, and every device that signed an op as me in
 * any list this device follows within the last 720 hours (by the relay's
 * receive hour), has written `DeviceWraps { device, 2 }` (or higher) to my
 * personal list. Devices are hex ids; `lastSeenHour` maps each device to
 * the receive hour of its latest op.
 * A device counts while its newest op's receive hour ≥ `nowHour − 720`
 * (§5.5), `nowHour` by this device's own clock.
 */
export function readyForHybrid(
  thisDevice: string,
  lastSeenHour: ReadonlyMap<string, number>,
  nowHour: number,
  deviceWraps: ReadonlyMap<string, number>,
): boolean {
  if ((deviceWraps.get(thisDevice) ?? 1) < 2) return false;
  for (const [device, hour] of lastSeenHour) {
    if (hour >= nowHour - DEVICE_RECENT_HOURS && (deviceWraps.get(device) ?? 1) < 2) return false;
  }
  return true;
}

// ---------------------------------------------------------------- key upkeep (§5.4)

/** What a key owner's device sees of one list after a full sync round. */
export interface UpkeepState {
  /** Epochs accepted so far (the current epoch is `epochCount − 1`). */
  readonly epochCount: number;
  /** Who holds the current epoch. */
  readonly currentHolders: { readonly members: ReadonlySet<string>; readonly links: ReadonlySet<string> };
  /** Current members: user id, role, whether their ML-KEM key is in the log. */
  readonly members: readonly { readonly user: string; readonly role: Role; readonly publishedKey: boolean }[];
  /** Live links. */
  readonly liveLinks: readonly string[];
  /** Epochs each current member or live link is missing (absent: none). */
  readonly missing: ReadonlyMap<string, readonly number[]>;
  readonly keyOwners: ReadonlySet<string>;
  /** The next owner statement's number. */
  readonly nextStatement: number;
  /** Whether the current epoch is classic. */
  readonly currentClassic: boolean;
  /** Whether this device writes `0x02` wraps. */
  readonly writesHybrid: boolean;
}

export interface UpkeepRecipient {
  readonly id: string;
  readonly version: WrapVersion;
}

export interface UpkeepPlan {
  /** A new epoch: the next epoch, with its reason and recipients. */
  readonly rotate?: {
    readonly epoch: number;
    readonly reason: Reason;
    readonly members: readonly UpkeepRecipient[];
    readonly links: readonly UpkeepRecipient[];
  };
  /** Grants of past epochs (at most 32 a grant). */
  readonly grants: readonly { readonly target: GrantTarget; readonly epochs: readonly number[]; readonly version: WrapVersion }[];
  /** An owner statement to publish. */
  readonly owners?: { readonly number: number; readonly owners: readonly string[] };
}

/**
 * What key upkeep does (§5.4, steps 1–4). The caller runs it only on a
 * key owner's device, after a sync round that read the whole log, with
 * none of its own key entries for the list on the way and holding the
 * current key.
 */
export function planUpkeep(s: UpkeepState): UpkeepPlan {
  const memberIds = new Set(s.members.map((m) => m.user));
  const live = new Set(s.liveLinks);
  const memberRecipients = (): UpkeepRecipient[] =>
    s.members.map((m) => ({ id: m.user, version: wrapVersionFor(m.publishedKey, s.writesHybrid) }));
  let rotate: UpkeepPlan['rotate'];
  let grants: UpkeepPlan['grants'] = [];

  const gonePeople = [...s.currentHolders.members].filter((u) => !memberIds.has(u));
  const goneLinks = [...s.currentHolders.links].filter((l) => !live.has(l));
  if (gonePeople.length > 0 || goneLinks.length > 0) {
    // 1. Rotate.
    rotate = {
      epoch: s.epochCount,
      reason: gonePeople.length > 0 ? Reason.MemberRemoved : Reason.LinkRevoked,
      members: memberRecipients(),
      links: s.liveLinks.map((id) => ({ id, version: 1 as const })),
    };
  } else if (s.writesHybrid && s.currentClassic && s.liveLinks.length === 0 && s.members.every((m) => m.publishedKey)) {
    // 2. Switch to hybrid: members only, all 0x02.
    rotate = {
      epoch: s.epochCount,
      reason: Reason.Scheduled,
      members: s.members.map((m) => ({ id: m.user, version: 2 as const })),
      links: [],
    };
  } else {
    // 3. Grant the full history to every member and live link missing an epoch.
    const out: { target: GrantTarget; epochs: number[]; version: WrapVersion }[] = [];
    const push = (target: GrantTarget, epochs: readonly number[], version: WrapVersion) => {
      for (let i = 0; i < epochs.length; i += GRANT_MAX_EPOCHS) out.push({ target, epochs: epochs.slice(i, i + GRANT_MAX_EPOCHS), version });
    };
    for (const m of s.members) {
      const miss = s.missing.get(m.user) ?? [];
      if (miss.length > 0) push({ member: fromHex(m.user) }, miss, wrapVersionFor(m.publishedKey, s.writesHybrid));
    }
    for (const l of s.liveLinks) {
      const miss = s.missing.get(l) ?? [];
      if (miss.length > 0) push({ link: fromHex(l) }, miss, 1);
    }
    grants = out;
  }

  // 4. Owner statement, if the members with the owner role aren't the key owners.
  const ownerRole = s.members.filter((m) => m.role === 'owner').map((m) => m.user).sort();
  const same = ownerRole.length === s.keyOwners.size && ownerRole.every((u) => s.keyOwners.has(u));
  const owners = ownerRole.length > 0 && !same ? { number: s.nextStatement, owners: ownerRole } : undefined;
  return { ...(rotate ? { rotate } : {}), grants, ...(owners ? { owners } : {}) };
}

// ---------------------------------------------------------------- moves and the membership (§5.12)

/** A member record as far as a move cares: a role, or null once removed or left. */
export interface MemberEntry {
  readonly role: Role | null;
}

/**
 * At an accepted move: if the old identity is a member, the new one takes
 * its record and role, unless it is a member already; the old one stops
 * being a member without a removal record; if the old one had been
 * removed or had left, the new one counts as removed the same way, unless
 * it is a member in its own right. `rekey` turns the old record into the
 * new identity's (its user id and keys).
 */
export function applyMoveToMembers<M extends MemberEntry>(
  members: Map<string, M>,
  oldUser: string,
  newUser: string,
  rekey: (old: M) => M,
): void {
  const old = members.get(oldUser);
  if (old === undefined) return;
  members.delete(oldUser);
  const existing = members.get(newUser);
  if (existing !== undefined && existing.role !== null) return;
  members.set(newUser, rekey(old));
}

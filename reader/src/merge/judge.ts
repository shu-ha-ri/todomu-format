/**
 * Judging an op at its place in the log, against the state built from
 * the entries before it (2-merge.md §2.3 "Accepted first, merged
 * second", §2.4.7; 5-keys.md §5.7 "Who may write what"; 1-model.md
 * §1.16; 3-ops.md §3.6 extension limits). An op that fails is refused
 * whole: 4-log.md's `NotPermitted`.
 *
 * Not judged here (the log's and the keys' part): the signature, the
 * epoch, whether a signed `KemKey`/`RecoveryPin` statement verifies (pass
 * `verifyStatement`), and whether a member moved away (pass `movedAway`).
 *
 * Browser-safe: no Node APIs.
 */

import { equal, toHex } from '../bytes.ts';
import { encodeCbor, type CborItem } from '../cbor.ts';
import { isAppearanceId } from '../model/text.ts';
import { LIST_KIND, type Bytes, type Comment, type Member, type Party, type Role, type SavedView, type ShareLink } from '../model/types.ts';
import {
  commentTextValid,
  EXTENSION_LIMITS,
  extensionBytes,
  extensionNameValid,
  helperPartOwner,
  keysGiveUser,
  memberKeysValid,
  profileValid,
} from '../model/validate.ts';
import { idBytes, type KnownField, type Op } from '../ops/op.ts';
import { compareHlc } from './hlc.ts';
import type { Reg } from './registers.ts';
import type { ListReplica } from './replica.ts';

/** Who signed the op, and what the log knows beyond the list's ops. */
export interface JudgeContext {
  /** The op's signer: a member (their user id) or a guest (their link id). */
  readonly author: Party;
  /**
   * The list's creator (the signer of its genesis, 4-log.md), who acts as
   * owner until the create op is applied. If absent, the author of the
   * first create op is taken as the creator.
   */
  readonly creator?: Bytes;
  /** Checks a `KemKey` or `RecoveryPin` statement is the author's own and verifies (5-keys.md). */
  readonly verifyStatement?: (field: 'KemKey' | 'RecoveryPin', bytes: Bytes, author: Party) => boolean;
  /** Whether an identity moved away (5-keys.md §5.12): it is never added back. */
  readonly movedAway?: (user: Bytes) => boolean;
}

export interface NotPermitted {
  readonly why: string;
}

const no = (why: string): NotPermitted => ({ why });

type Standing = Role | 'Guest';

/** The author's role at this point of the log, or null if they have none. */
export function roleOf(list: ListReplica, author: Party, creator?: Bytes): Standing | null {
  if (author.type === 'Member') {
    const m = list.members.get(toHex(author.user));
    if (m !== undefined) return m.role;
    if (list.created === null && (creator === undefined || equal(creator, author.user))) return 'Owner';
    return null;
  }
  return linkLive(list, author.link) ? 'Guest' : null;
}

/** A link is live while it isn't revoked and its creator is a member (5-keys.md §5.6). */
export function linkLive(list: ListReplica, link: Bytes): boolean {
  const l = list.shareLinks.get(toHex(link));
  return l !== undefined && !l.revoked && list.members.has(toHex(l.createdBy));
}

/** Judges an op (already capped) at its place in the log. Null: permitted. */
export function judgeOp(list: ListReplica, op: Op, ctx: JudgeContext): NotPermitted | null {
  const author = ctx.author;
  const role = roleOf(list, author, ctx.creator);
  if (role === null) return no('the author has no role in this list');
  const limits = judgeLimits(list, op);
  if (limits !== null) return limits;

  if (op.kind === 0) return judgeCreate(list, op, ctx);
  if (op.kind === 1) return judgeListFields(list, op, ctx, role, list.kind);
  const listKind = list.kind;
  if (op.kind === 2 || op.kind === 3) {
    if (role === 'Viewer') return no('a viewer changes no tasks');
    // A list of a kind the table doesn't name is judged like a list of tasks (5-keys.md §5.7).
    if (listKind === LIST_KIND.Vault || listKind === LIST_KIND.Helper) return no('no tasks in a vault or helper list');
    return judgeComments(list, op, author, role);
  }
  if (op.kind === 4 || op.kind === 5) {
    if (role !== 'Owner' && role !== 'Editor') return no('documents: owners and editors');
    if (listKind !== LIST_KIND.Vault) return no('documents only in a vault');
    return null;
  }
  if (role !== 'Owner' && role !== 'Editor') return no('records: owners and editors');
  if (listKind === LIST_KIND.Helper) return no("a helper's list holds no records");
  return null;
}

function judgeCreate(list: ListReplica, op: Op, ctx: JudgeContext): NotPermitted | null {
  const author = ctx.author;
  if (list.created !== null) return no('the list was already created');
  if (author.type !== 'Member') return no('a guest creates no list');
  if (ctx.creator !== undefined && !equal(ctx.creator, author.user)) return no('only the creator creates the list');
  const self = op.fields.some(
    (f) =>
      !f.kept &&
      f.name === 'Member' &&
      equal(f.id, author.user) &&
      f.value !== null &&
      (f.value as Member).role === 'Owner',
  );
  if (!self) return no('the create op must name its creator as owner');
  let kind: number = LIST_KIND.Tasks;
  for (const f of op.fields) if (!f.kept && f.name === 'Kind') kind = f.value;
  return judgeListFields(list, op, ctx, 'Owner', kind);
}

const PERSONAL_FIELDS = new Set([
  'Personal', 'Followed', 'Layout', 'MyProfile', 'ContactLink', 'Declined', 'DeviceWraps', 'AllDayReminderTime',
  'Person', 'Forgotten', 'TodayPlace', 'View', 'DeviceOps',
]);

function judgeListFields(list: ListReplica, op: Op, ctx: JudgeContext, role: Standing, listKind: number): NotPermitted | null {
  const author = ctx.author;
  const user = author.type === 'Member' ? author.user : null;
  const ownerOrEditor = role === 'Owner' || role === 'Editor';
  const isMember = user !== null && role !== 'Guest';
  const members = new Map(list.members);
  const links = new Map(list.shareLinks);
  for (const f of op.fields) {
    if (f.kept) {
      if (!ownerOrEditor) return no('list fields this reader doesn\'t know: owners and editors');
      continue;
    }
    const v = f.value;
    switch (f.name) {
      case 'Name':
      case 'SortKey':
      case 'Archived':
        if (!ownerOrEditor) return no(`${f.name}: owners and editors`);
        break;
      case 'Icon':
        if (!ownerOrEditor) return no('Icon: owners and editors');
        if (!isAppearanceId(v)) return no('a malformed icon id');
        break;
      case 'Color':
        if (!ownerOrEditor) return no('Color: owners and editors');
        if (v !== null && !isAppearanceId(v)) return no('a malformed color id');
        break;
      case 'Extension':
        if (!ownerOrEditor) return no('list extension fields: owners and editors');
        break;
      case 'Deleted':
        if (role !== 'Owner') return no('only an owner deletes the list');
        break;
      case 'Kind':
        if (op.kind !== 0) return no('Kind only in the create op');
        break;
      case 'Member': {
        const id: Bytes = f.id;
        const k = toHex(id);
        const leaving = v === null && user !== null && equal(id, user) && members.has(k);
        if (role !== 'Owner' && !leaving) return no('members: owners (or leaving yourself)');
        if (v !== null) {
          const m = v as Member;
          if (!equal(m.user, id)) return no('a member record names another user');
          if (!keysGiveUser(m.keys, id)) return no("a member's keys don't give its user id");
          if (!memberKeysValid(m.keys)) return no("a member's keys aren't valid");
          if (ctx.movedAway?.(id) === true) return no('an identity that moved away is never added back');
          members.set(k, m);
        } else members.delete(k);
        if (![...members.values()].some((m) => m.role === 'Owner')) return no('a list always keeps an owner');
        break;
      }
      case 'ShareLink': {
        if (role !== 'Owner') return no('share links: owners');
        if (listKind === LIST_KIND.Vault || listKind === LIST_KIND.Helper) return no('no share links here');
        const k = toHex(f.id);
        const old = links.get(k);
        if (v === null) {
          // 1-model.md §1.3: an owner may write none, whether or not the
          // link exists; in log order the link is then gone.
          links.delete(k);
          break;
        }
        const l = v as ShareLink;
        if (!equal(l.id, f.id)) return no('a share link record names another id');
        if (old === undefined) {
          if (user === null || !equal(l.createdBy, user)) return no("a new link's creator must be the author");
          if (!memberKeysValid({ sign: l.authKey, agree: l.agreeKey })) return no("a link's keys aren't valid");
        } else {
          if (!equal(old.createdBy, l.createdBy) || !equal(old.authKey, l.authKey) || !equal(old.agreeKey, l.agreeKey)) {
            return no("a link's creator and keys never change");
          }
          if (old.revoked && !l.revoked) return no('a revoked link stays revoked');
        }
        links.set(k, l);
        break;
      }
      case 'Profile':
        if (!isMember || !equal(f.id, user!)) return no("a profile is its member's own");
        if (v !== null && !profileValid(v)) return no('an invalid profile');
        break;
      case 'OpsVersion':
        if (!isMember || !equal(f.id, user!)) return no('an ops version is its member\'s own');
        break;
      case 'KemKey':
      case 'RecoveryPin':
        if (!isMember) return no(`${f.name}: members, their own`);
        if (ctx.verifyStatement !== undefined && !ctx.verifyStatement(f.name, v, author)) {
          return no(`${f.name}: not the author's own, or doesn't verify`);
        }
        break;
      case 'HelperPart':
        if (role !== 'Owner') return no('a helper part: owners');
        if (listKind !== LIST_KIND.Helper) return no("a helper part only in a helper's list");
        if (v.length === 84 && !equal(helperPartOwner(v), user!)) return no("a helper part must be the owner's own");
        break;
      case 'HelpSent':
        if (!isMember || !equal(f.id, user!)) return no('"I sent my part": for themselves');
        if (listKind !== LIST_KIND.Helper) return no("only in a helper's list");
        break;
      default:
        if (PERSONAL_FIELDS.has(f.name)) {
          if (role !== 'Owner') return no(`${f.name}: the personal list's own fields, owners`);
          break;
        }
        return no(`no rule for ${f.name}`);
    }
  }
  return null;
}

function sameParty(a: Party, b: Party): boolean {
  return a.type === b.type && equal(a.type === 'Member' ? a.user : a.link, b.type === 'Member' ? b.user : (b as { link: Bytes }).link);
}

/** Comment writes (1-model.md §1.9, 2-merge.md §2.4.7), in order within the op. */
function judgeComments(list: ListReplica, op: Op, author: Party, role: Standing): NotPermitted | null {
  const task = list.taskRecord(idBytes(op)!);
  const state = new Map<string, { live: Comment | null; deleted: boolean }>();
  for (const f of op.fields) {
    if (f.kept || f.name !== 'Comment') continue;
    if (op.kind === 2) return no('no comments in a create-task op');
    const k = toHex(f.id);
    let s = state.get(k);
    if (s === undefined) {
      const c = task?.comments.get(k);
      s = { live: c?.deleted === undefined ? (c?.reg?.value ?? null) : null, deleted: c?.deleted !== undefined };
      state.set(k, s);
    }
    if (s.deleted) return no('a deleted comment takes no writes');
    const v = f.value as Comment | null;
    if (v === null) {
      if (s.live === null) return no('deleting a comment that isn\'t live');
      if (!sameParty(s.live.author, author) && role !== 'Owner') return no('a comment is deleted by its author or an owner');
      s.deleted = true;
      s.live = null;
      continue;
    }
    if (!commentTextValid(v.text)) return no('a comment text that isn\'t valid');
    if (!sameParty(v.author, author)) return no("a comment's author must be the signer");
    if (s.live === null) {
      if (task?.created === null || task === undefined) return no('a comment on a task not created yet');
    } else if (!sameParty(s.live.author, author)) return no('only its author edits a comment');
    s.live = v;
  }
  return null;
}

/** The record an op's extension writes go to, as a register map (null: none yet). */
function extensionTarget(list: ListReplica, op: Op): Map<string, Reg<CborItem | null>> | null {
  if (op.kind <= 1) return list.listExtensions;
  if (op.kind <= 3) return list.taskRecord(idBytes(op)!)?.extensions ?? null;
  if (op.kind <= 5) return list.documentRecord(idBytes(op)!)?.extensions ?? null;
  return null;
}

/**
 * The judgements that need no signer (2.4.7): `Kind` outside the create
 * op; extension limits; at most 20 files per document; at most 100 saved
 * views. Null: passed.
 */
export function judgeLimits(list: ListReplica, op: Op): NotPermitted | null {
  const known = op.fields.filter((f): f is KnownField => !f.kept);
  if (op.kind === 1 && known.some((f) => f.name === 'Kind')) return no('Kind only in the create op');

  // Extension fields (3-ops.md §3.6), simulated in order with the clock rule.
  const regs = extensionTarget(list, op);
  const live = new Map<string, { item: CborItem | null; hlc: typeof op.hlc | null }>();
  for (const [k, r] of regs ?? []) live.set(k, { item: r.value, hlc: r.hlc });
  let grows = false;
  for (const f of known) {
    if (f.name !== 'Extension') continue;
    const name = f.id as string;
    const v = f.value as CborItem | null;
    if (v === null) {
      if (!extensionNameValid(name)) continue; // a null under a bad name is ignored
    } else {
      if (!extensionNameValid(name)) return no(`a bad extension name ${JSON.stringify(name)}`);
      if (encodeCbor(v).length > EXTENSION_LIMITS.valueBytes) return no('an extension value over 4096 bytes');
    }
    const cur = live.get(name);
    if (cur !== undefined && cur.hlc !== null && compareHlc(op.hlc, cur.hlc) < 0) continue; // loses: changes nothing
    if (v !== null) {
      const before = cur?.item ?? null;
      if (before === null || encodeCbor(v).length > encodeCbor(before).length) grows = true;
    }
    live.set(name, { item: v, hlc: op.hlc });
  }
  if (grows) {
    const fields = [...live].filter(([, x]) => x.item !== null).map(([k, x]) => [k, x.item!] as const);
    const { names, bytes } = extensionBytes(fields);
    if (names > EXTENSION_LIMITS.names) return no('more than 32 extension fields');
    if (bytes > EXTENSION_LIMITS.totalBytes) return no('more than 16384 bytes of extension fields');
  }

  // At most 20 live files per document; removing is always allowed.
  if (op.kind === 4 || op.kind === 5) {
    const d = list.documentRecord(idBytes(op)!);
    const files = new Map<string, boolean>();
    for (const [k, r] of d?.files ?? []) files.set(k, r.value !== null);
    let adds = false;
    for (const f of known) {
      if (f.name !== 'File') continue;
      const k = toHex(f.id);
      if (f.value !== null && !files.get(k)) adds = true;
      files.set(k, f.value !== null);
    }
    if (adds && [...files.values()].filter(Boolean).length > 20) return no('a document past 20 files');
  }

  // At most 100 live saved views; changing or deleting is always allowed.
  if (op.kind <= 1) {
    const views = new Map<string, boolean>();
    for (const [k, r] of list.keyed<SavedView | null>('View')) views.set(k, r.value !== null);
    let adds = false;
    for (const f of known) {
      if (f.name !== 'View') continue;
      const k = toHex(f.id);
      if (f.value !== null && !views.get(k)) adds = true;
      views.set(k, f.value !== null);
    }
    if (adds && [...views.values()].filter(Boolean).length > 100) return no('a 101st saved view');
  }
  return null;
}

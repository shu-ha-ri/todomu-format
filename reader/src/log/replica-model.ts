/**
 * The log's {@link ListModel} over sections 1–3 and 5.7: ops decode with
 * src/ops, are judged with src/merge's `judgeOp` (5-keys.md §5.7 and the
 * model's limits) and merge into a {@link ListReplica}. What only the log
 * knows (the genesis signer, pinned recovery keys, moves) is kept here.
 *
 * Browser-safe: no Node APIs.
 */

import { equal, toHex } from '../bytes.ts';
import { ListReplica } from '../merge/replica.ts';
import { judgeOp } from '../merge/judge.ts';
import type { Member, Party, Role as ModelRole, ShareLink } from '../model/types.ts';
import { keysGiveUser } from '../model/validate.ts';
import { decodeOp, OpDecodeError as OpsDecodeError, type Op } from '../ops/op.ts';
import type { Author } from './envelope.ts';
import { parseRecoveryPin, parseSignedKemKey, StatementError } from './keys.ts';
import {
  OpDecodeError,
  type LinkInfo,
  type ListModel,
  type MemberInfo,
  type MoveFacts,
  type OpContext,
  type PinnedRecovery,
  type Role,
  type SnapshotAdmin,
} from './model.ts';

const ROLES: readonly ModelRole[] = ['Owner', 'Editor', 'Viewer'];

function roleName(r: ModelRole): Role {
  return r === 'Owner' ? 'owner' : r === 'Editor' ? 'editor' : 'viewer';
}

function partyOf(author: Author): Party {
  return author.kind === 'member' ? { type: 'Member', user: author.userId } : { type: 'Guest', link: author.linkId };
}

/** Decodes an op as the log needs it (3-ops.md). Throws the log's {@link OpDecodeError}. */
export function decodeListOp(payload: Uint8Array): Op {
  try {
    return decodeOp(payload);
  } catch (e) {
    if (e instanceof OpsDecodeError) throw new OpDecodeError(e.refusal.error, e.message);
    throw e;
  }
}

/** A {@link ListModel} over a {@link ListReplica}. */
export class ReplicaModel implements ListModel<Op> {
  readonly replica: ListReplica;
  /** The recovery key this log pinned per identity (5-keys.md §5.12): the first. */
  readonly #recovery = new Map<string, PinnedRecovery>();
  /** Identities that moved away in this log. */
  readonly #moved = new Set<string>();
  /** Identities removed (or that left), for a move's "removed the same way". */
  readonly #removed = new Set<string>();
  /** The first signed ML-KEM key per identity (5-keys.md §5.5). */
  readonly #kemKeys = new Map<string, Uint8Array>();
  /** `created` as a snapshot's state says, when it says it. */
  #createdBySnapshot = false;

  constructor(listId: Uint8Array) {
    this.replica = new ListReplica(listId);
  }

  decode(payload: Uint8Array): Op {
    return decodeListOp(payload);
  }

  created(): boolean {
    return this.replica.created !== null || this.#createdBySnapshot;
  }

  member(userId: Uint8Array): MemberInfo | undefined {
    const m = this.replica.members.get(toHex(userId));
    if (m === undefined || !keysGiveUser(m.keys, m.user)) return undefined;
    return { userId: m.user, sign: m.keys.sign, agree: m.keys.agree, role: roleName(m.role) };
  }

  members(): readonly MemberInfo[] {
    return [...this.replica.members.values()].map((m) => ({
      userId: m.user,
      sign: m.keys.sign,
      agree: m.keys.agree,
      role: roleName(m.role),
    }));
  }

  link(linkId: Uint8Array): LinkInfo | undefined {
    const l = this.replica.shareLinks.get(toHex(linkId));
    return l === undefined
      ? undefined
      : { linkId: l.id, createdBy: l.createdBy, revoked: l.revoked, authKey: l.authKey, agreeKey: l.agreeKey };
  }

  recovery(userId: Uint8Array): PinnedRecovery | undefined {
    return this.#recovery.get(toHex(userId));
  }

  /** The signed ML-KEM key this list holds for an identity, if any. */
  kemKey(userId: Uint8Array): Uint8Array | undefined {
    return this.#kemKeys.get(toHex(userId));
  }

  /** Whether an identity moved away in this log. */
  movedAway(userId: Uint8Array): boolean {
    return this.#moved.has(toHex(userId));
  }

  permits(op: Op, author: Author, ctx: OpContext): boolean {
    const capped = { ...op, hlc: { ...op.hlc, wallMs: ctx.cappedWallMs } };
    return (
      judgeOp(this.replica, capped, {
        author: partyOf(author),
        creator: ctx.genesisSigner,
        verifyStatement: (field, bytes, who) => {
          if (who.type !== 'Member') return false;
          if (field === 'KemKey') {
            const k = parseSignedKemKey(bytes);
            return k !== null && equal(k.userId, who.user);
          }
          try {
            return equal(parseRecoveryPin(bytes).userId, who.user);
          } catch (e) {
            if (e instanceof StatementError) return false;
            throw e;
          }
        },
        movedAway: (user) => this.#moved.has(toHex(user)),
      }) === null
    );
  }

  apply(op: Op, author: Author, ctx: OpContext): void {
    const capped = { ...op, hlc: { ...op.hlc, wallMs: ctx.cappedWallMs } };
    this.replica.apply(capped, { author: partyOf(author) });
    if (op.kind > 1) return;
    for (const f of op.fields) {
      if (f.kept) continue;
      if (f.name === 'Member') {
        if (f.value === null) this.#removed.add(toHex(f.id));
        else this.#removed.delete(toHex(f.id));
      } else if (f.name === 'RecoveryPin') {
        const pin = parseRecoveryPin(f.value);
        const k = toHex(pin.userId);
        if (!this.#recovery.has(k)) this.#recovery.set(k, { key: pin.recovery, pin: f.value });
      } else if (f.name === 'KemKey') {
        const kem = parseSignedKemKey(f.value);
        if (kem !== null && !this.#kemKeys.has(toHex(kem.userId))) this.#kemKeys.set(toHex(kem.userId), kem.ek);
      }
    }
  }

  membersNamedIn(op: Op): readonly { readonly userId: Uint8Array; readonly sign: Uint8Array; readonly agree: Uint8Array }[] {
    if (op.kind > 1) return [];
    const out: { userId: Uint8Array; sign: Uint8Array; agree: Uint8Array }[] = [];
    for (const f of op.fields) {
      if (f.kept || f.name !== 'Member' || f.value === null) continue;
      const m = f.value as Member;
      out.push({ userId: f.id, sign: m.keys.sign, agree: m.keys.agree });
    }
    return out;
  }

  /** 5-keys.md §5.12, "At an accepted move". */
  applyMove(move: MoveFacts): void {
    const members = this.replica.members;
    const oldKey = toHex(move.oldUserId);
    const newKey = toHex(move.newUserId);
    const old = members.get(oldKey);
    if (old !== undefined) {
      members.delete(oldKey);
      if (!members.has(newKey)) {
        members.set(newKey, { ...old, user: move.newUserId, keys: { sign: move.newSign, agree: move.newAgree } });
      }
    } else if (this.#removed.has(oldKey) && !members.has(newKey)) {
      this.#removed.add(newKey);
    }
    for (const [k, l] of this.replica.shareLinks) {
      if (equal(l.createdBy, move.oldUserId)) this.replica.shareLinks.set(k, { ...l, createdBy: move.newUserId });
    }
    if (!this.#recovery.has(newKey)) this.#recovery.set(newKey, { key: move.newRecovery, pin: null });
    this.#moved.add(oldKey);
  }

  /** 4.8.5: the membership from `admin`, the replica from `ops` as they are. */
  loadSnapshot(admin: SnapshotAdmin, ops: readonly Uint8Array[]): { undecodable: number } {
    this.#createdBySnapshot = admin.created;
    for (const m of admin.members) {
      const role = ROLES[m.role];
      if (role === undefined) continue;
      this.replica.members.set(toHex(m.user), { user: m.user, keys: { sign: m.sign, agree: m.agree }, role, displayName: m.displayName });
    }
    for (const l of admin.links) {
      const link: ShareLink = { id: l.id, createdBy: l.createdBy, label: l.label, revoked: l.revoked, authKey: l.authKey, agreeKey: l.agreeKey };
      this.replica.shareLinks.set(toHex(l.id), link);
    }
    for (const r of admin.removals) this.#removed.add(toHex(r.user));
    for (const r of admin.recovery) this.#recovery.set(toHex(r.user), { key: r.key, pin: r.pin });
    for (const m of admin.moves) this.#moved.add(toHex(m.old));
    for (const k of admin.kemKeys) this.#kemKeys.set(toHex(k.user), k.key);
    let undecodable = 0;
    for (const bytes of ops) {
      let op: Op;
      try {
        op = decodeOp(bytes);
      } catch (e) {
        if (!(e instanceof OpsDecodeError)) throw e;
        undecodable++;
        continue;
      }
      // Members and share links come from `admin`, not from the ops.
      const fields = op.kind <= 1 ? op.fields.filter((f) => f.kept || (f.name !== 'Member' && f.name !== 'ShareLink')) : op.fields;
      this.replica.apply({ ...op, fields });
    }
    if (!admin.created) this.replica.created = null;
    return { undecodable };
  }
}

/** A factory for {@link ReplicaModel}s, as a {@link LogJudge} takes it. */
export function replicaModel(listId: Uint8Array): ReplicaModel {
  return new ReplicaModel(listId);
}

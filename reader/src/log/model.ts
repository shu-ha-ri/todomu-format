/**
 * The boundary between the log (section 4) and what is inside ops
 * (sections 1–3, 5.7). The judge treats op payloads as opaque: it hands
 * them to a {@link ListModel} to decode, to ask whether the author may make
 * the change (4-log.md §4.6.7 step 11) and to merge them (step 12). The
 * model holds the membership the signer directory is built from
 * (§4.4.3 step 3) and the pinned recovery keys moves are checked against
 * (§4.6.6).
 *
 * {@link ./replica-model.ts} implements it over src/ops, src/merge and
 * src/model.
 *
 * Browser-safe: no Node APIs.
 */

import type { Author } from './envelope.ts';

/** A hybrid logical clock (2-merge.md §2.2). */
export interface Hlc {
  readonly wallMs: bigint;
  readonly counter: number;
  readonly device: Uint8Array;
}

/** A head: `len` entries read, and the chain after them (4-log.md §4.7.1). */
export interface LogHead {
  readonly len: bigint;
  readonly hash: Uint8Array;
}

/** What the log needs of a decoded op. The rest is the model's. */
export interface DecodedOp {
  /** The op's clock as written, before the cap. */
  readonly hlc: Hlc;
  /** The head it carries, if any (a `0x01` head that doesn't parse is none). */
  readonly head: LogHead | null;
}

/** Why a payload doesn't decode as an op (3-ops.md): `Decode(e)`. */
export class OpDecodeError extends Error {
  /** `Malformed`, `UnsupportedVersion` or `Critical`. */
  override readonly name: 'Malformed' | 'UnsupportedVersion' | 'Critical';

  constructor(name: 'Malformed' | 'UnsupportedVersion' | 'Critical', detail?: string) {
    super(detail === undefined ? name : `${name}: ${detail}`);
    this.name = name;
  }
}

/** Roles (5-keys.md §5.7): 0 owner, 1 editor, 2 viewer. */
export type Role = 'owner' | 'editor' | 'viewer';

/** A member as the signer directory needs it. */
export interface MemberInfo {
  readonly userId: Uint8Array;
  readonly sign: Uint8Array;
  readonly agree: Uint8Array;
  readonly role: Role;
}

/** A share link as the signer directory needs it. */
export interface LinkInfo {
  readonly linkId: Uint8Array;
  readonly createdBy: Uint8Array;
  readonly revoked: boolean;
  readonly authKey: Uint8Array;
  readonly agreeKey: Uint8Array;
}

/** A pinned recovery key, with the signed pin that gave it (none if a move did). */
export interface PinnedRecovery {
  readonly key: Uint8Array;
  readonly pin: Uint8Array | null;
}

/** A judged move, as the model applies it to the membership (5-keys.md §5.12). */
export interface MoveFacts {
  readonly oldUserId: Uint8Array;
  readonly newUserId: Uint8Array;
  readonly newSign: Uint8Array;
  readonly newAgree: Uint8Array;
  readonly newRecovery: Uint8Array;
}

/** What the judge knows when it asks about an op. */
export interface OpContext {
  /** The genesis signer: the list's creator (4-log.md §4.6.3). */
  readonly genesisSigner: Uint8Array;
  /** The op's position in the log. */
  readonly position: number;
  /** The hour the relay received it (4.2). */
  readonly hour: number;
  /** The op's `wall_ms` after the cap (4.2): its clock from now on. */
  readonly cappedWallMs: bigint;
}

/** The parts of a snapshot's sealed state the model takes (4-log.md §4.8.2). */
export interface SnapshotAdmin {
  readonly created: boolean;
  readonly members: readonly {
    readonly user: Uint8Array;
    readonly sign: Uint8Array;
    readonly agree: Uint8Array;
    readonly role: number;
    readonly displayName: string | null;
  }[];
  readonly links: readonly {
    readonly id: Uint8Array;
    readonly createdBy: Uint8Array;
    readonly label: string | null;
    readonly revoked: boolean;
    readonly authKey: Uint8Array;
    readonly agreeKey: Uint8Array;
  }[];
  readonly removals: readonly { readonly user: Uint8Array; readonly by: Uint8Array | null; readonly when: Hlc }[];
  readonly recovery: readonly { readonly user: Uint8Array; readonly key: Uint8Array; readonly pin: Uint8Array | null }[];
  readonly moves: readonly { readonly old: Uint8Array; readonly new: Uint8Array }[];
  readonly kemKeys: readonly { readonly user: Uint8Array; readonly key: Uint8Array }[];
}

/**
 * One list's records, membership and permissions, as the judge drives
 * them. One instance per judging run: the judge makes a fresh one each
 * time it judges the log again (4.6.8).
 */
export interface ListModel<Op extends DecodedOp = DecodedOp> {
  /**
   * Decodes an op and its head (3-ops.md; 4-log.md §4.7.2). Throws
   * {@link OpDecodeError}: the op is refused `Decode(e)`.
   */
  decode(payload: Uint8Array): Op;

  /** The list's create op was accepted. */
  created(): boolean;
  /** A member whose record's keys give their user id, if any. */
  member(userId: Uint8Array): MemberInfo | undefined;
  /** Every current member. */
  members(): readonly MemberInfo[];
  /** A share link's record, if any. */
  link(linkId: Uint8Array): LinkInfo | undefined;
  /** The recovery key this log pinned for an identity (5-keys.md §5.12). */
  recovery(userId: Uint8Array): PinnedRecovery | undefined;

  /**
   * Whether `author` may make this change, against the state before it
   * (4-log.md §4.6.7 step 11; 5-keys.md §5.7). False is `NotPermitted`.
   */
  permits(op: Op, author: Author, ctx: OpContext): boolean;
  /** Merges an accepted op, its clock capped to `ctx.cappedWallMs`. */
  apply(op: Op, author: Author, ctx: OpContext): void;
  /**
   * The members (user id and keys) that an op names in a member record:
   * the judge widens the signer directory with them for fork evidence
   * (4.7.3, check 3).
   */
  membersNamedIn(op: Op): readonly { readonly userId: Uint8Array; readonly sign: Uint8Array; readonly agree: Uint8Array }[];

  /** Applies an accepted move to the membership and the pins (5-keys.md §5.12). */
  applyMove(move: MoveFacts): void;

  /**
   * Takes a snapshot's state (4.8.5): its membership, and its ops applied
   * as they are, not judged again. Returns how many ops didn't decode
   * (they make the reader incomplete, 4.6.10).
   */
  loadSnapshot(admin: SnapshotAdmin, ops: readonly Uint8Array[]): { undecodable: number };
}

/** Makes a fresh, empty model for one list. */
export type ListModelFactory<Op extends DecodedOp = DecodedOp> = (listId: Uint8Array) => ListModel<Op>;

/** HLC order (2-merge.md §2.2.1): wall, counter, then device bytes. */
export function compareHlc(a: Hlc, b: Hlc): number {
  if (a.wallMs !== b.wallMs) return a.wallMs < b.wallMs ? -1 : 1;
  if (a.counter !== b.counter) return a.counter - b.counter;
  for (let i = 0; i < 16; i++) {
    const d = (a.device[i] ?? 0) - (b.device[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

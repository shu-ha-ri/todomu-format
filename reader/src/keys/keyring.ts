/**
 * State a device builds from the key entries of one list's log, as
 * 5-keys.md §5.4 and §5.12 define it, for the log part (4.6) to drive:
 * the keyring (one key per epoch), key candidates (a key counts only
 * under an accepted announcement's commitment), key owners and owner
 * statement numbers, epoch holders, recovery pins and moves.
 *
 * These classes take decoded, verified values (statements.ts) and make
 * no judgement about log positions; the log decides what was accepted.
 */

import { equal, toHex } from '../bytes.ts';
import type { Identity } from './identity.ts';
import type { LinkKeys } from './links.ts';
import { commitsTo, readRecoveryPin, verifyMove, parseMove, type KeyAnnouncement, type Move } from './statements.ts';
import { openLinkWrap, openMemberWrap } from './wraps.ts';
import { KeyError } from './primitives.ts';

const MAX_EPOCH = 0xffff_ffff;

/** One key per epoch (§5.4). */
export class Keyring {
  readonly #keys = new Map<number, Uint8Array>();

  /**
   * Takes the key of `epoch`. The same key again is fine; a different key
   * for an epoch already held is refused, as is an epoch past 2³²−1.
   */
  add(epoch: number, key: Uint8Array): void {
    if (!Number.isInteger(epoch) || epoch < 0 || epoch > MAX_EPOCH) throw new KeyError('bad-epoch', `epoch ${epoch}`);
    if (key.length !== 32) throw new KeyError('bad-length', 'list key');
    const had = this.#keys.get(epoch);
    if (had !== undefined) {
      if (!equal(had, key)) throw new KeyError('conflicting-key', `epoch ${epoch}`);
      return;
    }
    this.#keys.set(epoch, key.slice());
  }

  get(epoch: number): Uint8Array | undefined {
    return this.#keys.get(epoch);
  }

  has(epoch: number): boolean {
    return this.#keys.has(epoch);
  }

  /** Epochs held, ascending. */
  get epochs(): number[] {
    return [...this.#keys.keys()].sort((a, b) => a - b);
  }

  /** The highest epoch held, or undefined. */
  get current(): number | undefined {
    const e = this.epochs;
    return e[e.length - 1];
  }
}

/** Who a device is, for opening wraps: a member's identity, or a guest's link keys. */
export type Reader = { readonly identity: Identity } | { readonly link: LinkKeys };

/** Opens a wrap addressed to `who`, or returns undefined if it doesn't open. */
export function tryOpenWrap(who: Reader, listId: Uint8Array, epoch: number, wrap: Uint8Array): Uint8Array | undefined {
  try {
    return 'identity' in who ? openMemberWrap(who.identity, listId, epoch, wrap) : openLinkWrap(who.link, listId, epoch, wrap);
  } catch {
    return undefined;
  }
}

/**
 * Key candidates (§5.4 "Taking a key", 4.6.2): every key unwrapped for an
 * epoch, from key epochs, grants and snapshots alike. A candidate is taken
 * only once an accepted announcement for its epoch commits to it.
 */
export class KeyCandidates {
  readonly #byEpoch = new Map<number, Uint8Array[]>();

  add(epoch: number, key: Uint8Array): void {
    const list = this.#byEpoch.get(epoch) ?? [];
    if (!list.some((k) => equal(k, key))) list.push(key.slice());
    this.#byEpoch.set(epoch, list);
  }

  /** Unwraps and adds; does nothing if the wrap doesn't open. */
  addWrap(who: Reader, listId: Uint8Array, epoch: number, wrap: Uint8Array): void {
    const key = tryOpenWrap(who, listId, epoch, wrap);
    if (key !== undefined) this.add(epoch, key);
  }

  /** The candidate an accepted announcement commits to, if any. */
  committed(a: KeyAnnouncement): Uint8Array | undefined {
    return this.#byEpoch.get(a.epoch)?.find((k) => commitsTo(a, k));
  }
}

const hex = toHex;

/**
 * Key owners and owner statement numbers (§5.4 "Key owners", 4.5), built
 * from accepted framing entries in log order. Users are hex user ids.
 */
export class KeyOwners {
  #owners = new Set<string>();
  /** The last accepted statement's number; 0 before the first. */
  lastStatement = 0;

  get owners(): ReadonlySet<string> {
    return this.#owners;
  }

  isOwner(userId: Uint8Array | string): boolean {
    return this.#owners.has(typeof userId === 'string' ? userId : hex(userId));
  }

  /** The number the next statement MUST carry (the count wraps at 2³²). */
  get nextStatement(): number {
    return (this.lastStatement + 1) % 2 ** 32;
  }

  /** The genesis: the creator is the only key owner. */
  genesis(a: KeyAnnouncement): void {
    this.#owners = new Set([hex(a.signerUserId)]);
  }

  /** A later key epoch: key owners it gave no key stop being key owners; if none is left, its signer stays. */
  rotation(a: KeyAnnouncement): void {
    const recipients = new Set(a.recipients.map(hex));
    const kept = new Set([...this.#owners].filter((o) => recipients.has(o)));
    this.#owners = kept.size > 0 ? kept : new Set([hex(a.signerUserId)]);
  }

  /** An accepted owner statement replaces the set. */
  statement(owners: readonly Uint8Array[], number: number): void {
    this.#owners = new Set(owners.map(hex));
    this.lastStatement = number;
  }

  /** A move: the new identity replaces the old one, if the old one was a key owner. */
  move(oldUserId: Uint8Array, newUserId: Uint8Array): void {
    if (this.#owners.delete(hex(oldUserId))) this.#owners.add(hex(newUserId));
  }
}

/**
 * Who holds each epoch (§5.4 "Who holds an epoch"): the recipients and
 * links its announcement names, and everyone a later accepted grant gives
 * it to. Keys are hex user ids or link ids.
 */
export class EpochHolders {
  readonly #members = new Map<number, Set<string>>();
  readonly #links = new Map<number, Set<string>>();

  announced(a: KeyAnnouncement): void {
    this.#members.set(a.epoch, new Set(a.recipients.map(hex)));
    this.#links.set(a.epoch, new Set(a.links.map(hex)));
  }

  /** An accepted grant: for each epoch accepted so far, the grantee holds it. */
  granted(target: { member: Uint8Array } | { link: Uint8Array }, epochs: readonly number[]): void {
    for (const e of epochs) {
      const into = 'member' in target ? this.#members.get(e) : this.#links.get(e);
      into?.add(hex('member' in target ? target.member : target.link));
    }
  }

  members(epoch: number): ReadonlySet<string> {
    return this.#members.get(epoch) ?? new Set();
  }

  links(epoch: number): ReadonlySet<string> {
    return this.#links.get(epoch) ?? new Set();
  }

  /** Epochs a member (or link) is missing, of the accepted ones `0..count-1`. */
  missing(id: Uint8Array | string, count: number, link = false): number[] {
    const h = typeof id === 'string' ? id : hex(id);
    const out: number[] = [];
    for (let e = 0; e < count; e++) if (!(link ? this.links(e) : this.members(e)).has(h)) out.push(e);
    return out;
  }
}

/** Why a move entry is refused (4.6.6), or accepted. */
export type MoveVerdict =
  | { readonly accepted: Move }
  | { readonly refused: 'BadMove' | 'MovedAlready' | 'UnpinnedMove' };

/**
 * Recovery pins and moves in one list's log (§5.12): the first valid pin
 * for an identity counts and never changes; a move is judged against the
 * pin this log holds; the first move of an identity counts.
 */
export class RecoveryPins {
  readonly #pins = new Map<string, Uint8Array>();
  /** Old identity → the identity it moved to, for every accepted move. */
  readonly #moved = new Map<string, string>();

  /** The pinned recovery key of an identity, if any. */
  pinned(userId: Uint8Array | string): Uint8Array | undefined {
    return this.#pins.get(typeof userId === 'string' ? userId : hex(userId));
  }

  /**
   * Pins from a `RecoveryPin(pin)` field the log accepted. Returns whether
   * it pinned (false: invalid, or one is pinned already). The author
   * check (only the identity it names writes it) is the op's (§5.7).
   */
  pin(pinBytes: Uint8Array): boolean {
    let p;
    try {
      p = readRecoveryPin(pinBytes);
    } catch {
      return false;
    }
    const k = hex(p.userId);
    if (this.#pins.has(k)) return false;
    this.#pins.set(k, p.recovery);
    return true;
  }

  /** Pins a recovery key directly (from a snapshot's key history, or a move), unless one is pinned. */
  pinKey(userId: Uint8Array, recovery: Uint8Array): void {
    const k = hex(userId);
    if (!this.#pins.has(k)) this.#pins.set(k, recovery.slice());
  }

  hasMoved(userId: Uint8Array | string): boolean {
    return this.#moved.has(typeof userId === 'string' ? userId : hex(userId));
  }

  /**
   * The identity `userId` is now, following every accepted move (a list's
   * creator after moves, a link's creator, 1-model.md §1.12 `creator_now`).
   */
  current(userId: Uint8Array | string): string {
    let id = typeof userId === 'string' ? userId : hex(userId);
    const seen = new Set<string>();
    for (let next = this.#moved.get(id); next !== undefined && !seen.has(next); next = this.#moved.get(id)) {
      seen.add(id);
      id = next;
    }
    return id;
  }

  /**
   * Judges a move entry in log order (4.6.6 steps 2, 4–6; the genesis and
   * snapshot steps are the log's). On acceptance the old identity is
   * marked moved and the new one's recovery key is pinned unless one is.
   */
  judgeMove(bytes: Uint8Array): MoveVerdict {
    let parsed: Move;
    try {
      parsed = parseMove(bytes);
    } catch {
      return { refused: 'BadMove' };
    }
    const old = hex(parsed.oldUserId);
    if (this.#moved.has(old)) return { refused: 'MovedAlready' };
    const pinned = this.#pins.get(old);
    if (pinned === undefined) return { refused: 'UnpinnedMove' };
    let mv: Move;
    try {
      mv = verifyMove(bytes, pinned);
    } catch {
      return { refused: 'BadMove' };
    }
    this.#moved.set(old, hex(mv.newUserId));
    this.pinKey(mv.newUserId, mv.newRecovery);
    return { accepted: mv };
  }
}

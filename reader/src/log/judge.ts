/**
 * Judging a list's log (4-log.md §4.5–§4.8): verdicts, key epochs and
 * key owners, the signer directory, chains and fork evidence, snapshots,
 * and comparing with what the relay serves again.
 *
 * {@link LogJudge} reads a list's stored entries as the relay serves them,
 * in order, and keeps the judged state. What is inside ops is left to a
 * {@link ListModel} (sections 1–3): the judge hands it each op's payload
 * and the author, and asks it whether the change is allowed.
 *
 * Browser-safe: no Node APIs.
 */

import { equal, toHex } from '../bytes.ts';
import { chainNext, chainStart } from './chain.ts';
import { decodeEntry, decodeReceived, EntryError, capWallMs, type LogEntry } from './entry.ts';
import {
  EnvelopeError,
  OP_CONTEXT,
  SNAPSHOT_CONTEXT,
  blobEpoch,
  openBlob,
  openEnvelope,
  sealEnvelope,
  type Author,
  type Sealer,
  type SignerDirectory,
} from './envelope.ts';
import { encodeEntry } from './entry.ts';
import {
  StatementError,
  keyCommitment,
  openWrap,
  parseAnnouncement,
  parseMove,
  parseRecoveryPin,
  userIdOf,
  verifyGrant,
  verifyMove,
  type Announcement,
  type WrapOpener,
} from './keys.ts';
import { OpDecodeError, type DecodedOp, type Hlc, type ListModel, type ListModelFactory, type LogHead } from './model.ts';
import { parseOwners } from './owners.ts';
import {
  SnapshotError,
  decodeSnapshotBody,
  decodeSnapshotState,
  historiesEqual,
  parseSnapshot,
  type HistoryItem,
  type Snapshot,
  type SnapshotState,
} from './snapshot.ts';

// ---------------------------------------------------------------------------
// Verdicts and problems

/** A refusal's reason (4.6.9), with what it carries. */
export type Refusal =
  | { readonly reason: 'NoBase' | 'NoGenesis' | 'BadGenesis' | 'WrongList' }
  | { readonly reason: 'UnauthorisedAnnouncement' | 'UnauthorisedGrant' | 'UnauthorisedOwners' }
  | { readonly reason: 'NotPermitted' | 'UnpinnedMove' | 'MovedAlready' | 'UnauthorisedSnapshot' }
  | { readonly reason: 'BadAnnouncement' | 'BadGrant' | 'BadOwners' | 'BadMove'; readonly error: string }
  | { readonly reason: 'BadEnvelope' | 'Decode'; readonly error: string }
  | { readonly reason: 'EpochOutOfOrder' | 'OwnersOutOfOrder'; readonly expected: number; readonly got: number }
  | { readonly reason: 'UnknownEpoch'; readonly epoch: number }
  | { readonly reason: 'StaleEpoch'; readonly epoch: number; readonly current: number }
  | { readonly reason: 'BadSnapshot'; readonly why: string };

export type Verdict =
  | { readonly verdict: 'accepted' }
  | { readonly verdict: 'ignored' }
  | { readonly verdict: 'skipped' }
  | { readonly verdict: 'refused'; readonly refusal: Refusal };

/** A problem with a list's log, reported and then synced past (4.7.3). */
export type Problem =
  | { readonly problem: 'Forked'; readonly position: number; readonly len: number }
  | { readonly problem: 'RolledBack'; readonly had: number; readonly len: number };

/** A refusal as the vectors write it (vectors README, 4-log.json); `Decode` carries its error (4.6.9). */
export function showRefusal(r: Refusal): string {
  switch (r.reason) {
    case 'BadAnnouncement':
    case 'BadGrant':
    case 'BadOwners':
    case 'BadMove':
    case 'BadEnvelope':
    case 'Decode':
      return `${r.reason}(${r.error})`;
    case 'EpochOutOfOrder':
    case 'OwnersOutOfOrder':
      return `${r.reason}(expected=${r.expected},got=${r.got})`;
    case 'UnknownEpoch':
      return `UnknownEpoch(${r.epoch})`;
    case 'StaleEpoch':
      return `StaleEpoch(epoch=${r.epoch},current=${r.current})`;
    case 'BadSnapshot':
      return `BadSnapshot(${r.why})`;
    default:
      return r.reason;
  }
}

export function showVerdict(v: Verdict): string {
  return v.verdict === 'refused' ? `refused ${showRefusal(v.refusal)}` : v.verdict;
}

export function showProblem(p: Problem): string {
  return p.problem === 'Forked' ? `Forked(position=${p.position},len=${p.len})` : `RolledBack(had=${p.had},len=${p.len})`;
}

class Refused extends Error {
  readonly refusal: Refusal;
  constructor(refusal: Refusal) {
    super(showRefusal(refusal));
    this.refusal = refusal;
  }
}

function refuse(refusal: Refusal): never {
  throw new Refused(refusal);
}

class Skip extends Error {}

// ---------------------------------------------------------------------------
// Who reads

/**
 * Who the reader is (4.6.1): a member's identity, or a guest's link (and
 * its guest key), and the id of the device reading, if known.
 */
export type LogReader = WrapOpener;

function readerWrapId(reader: LogReader): Uint8Array {
  return reader.kind === 'member' ? reader.identity.userId : reader.link.linkId;
}

// ---------------------------------------------------------------------------
// The judged state

interface EpochState {
  readonly announcement: Announcement;
  readonly holders: Set<string>;
  classic: boolean;
}

/** An op the log accepted, in log order. */
export interface AcceptedOp<Op extends DecodedOp = DecodedOp> {
  readonly position: number;
  readonly hour: number;
  readonly author: Author;
  /** The op's clock, capped by its stamp (4.2). */
  readonly hlc: Hlc;
  readonly op: Op;
  /** The opened payload, as signed. */
  readonly payload: Uint8Array;
}

function memberKey(userId: Uint8Array): string {
  return `m:${toHex(userId)}`;
}

function linkKey(linkId: Uint8Array): string {
  return `l:${toHex(linkId)}`;
}

/** One judging run, from where the log starts (4.6.8: a late key starts a new one). */
class Run<Op extends DecodedOp> {
  readonly model: ListModel<Op>;
  genesis: { userId: Uint8Array; sign: Uint8Array; agree: Uint8Array } | null = null;
  readonly epochs: EpochState[] = [];
  readonly keyring = new Map<number, Uint8Array>();
  keyOwners = new Map<string, Uint8Array>();
  ownersVersion = 0;
  readonly moved = new Set<string>();
  history: HistoryItem[] = [];
  /** The log starts at a snapshot whose state this reader can't open yet. */
  snapshotUnopened = false;
  skipped = false;
  incomplete = false;
  readonly named = new Map<string, { userId: Uint8Array; sign: Uint8Array; agree: Uint8Array }>();
  readonly writers = new Map<string, Map<string, number>>();
  readonly verdicts: Verdict[] = [];
  readonly accepted: AcceptedOp<Op>[] = [];
  /** Chain after `len` entries, for the lens this reader holds. */
  readonly heads = new Map<number, Uint8Array>();
  snapshot: { snapshot: Snapshot; state: SnapshotState | null } | null = null;
  entriesSinceSnapshot = 0;
  bytesSinceSnapshot = 0;

  constructor(model: ListModel<Op>) {
    this.model = model;
  }

  get currentEpoch(): number {
    return this.epochs.length - 1;
  }
}

/** Options for a {@link LogJudge}. */
export interface LogJudgeOptions<Op extends DecodedOp> {
  readonly listId: Uint8Array;
  /** The expected creator's `UserId` (4.6.1). */
  readonly creator: Uint8Array;
  readonly reader: LogReader;
  /** Where the log starts: 0, or the relay's base, a snapshot (4.8.5). */
  readonly start?: number;
  /** Makes the model of what is inside ops. */
  readonly model: ListModelFactory<Op>;
}

/**
 * Judges one list's log as a reader's device would (4.6–4.8). Feed it the
 * stored entries as the relay serves them, from where the log starts, with
 * {@link append}; read the verdicts, problems and judged state off it.
 */
export class LogJudge<Op extends DecodedOp = DecodedOp> {
  readonly listId: Uint8Array;
  readonly creator: Uint8Array;
  readonly reader: LogReader;
  readonly start: number;
  readonly #factory: ListModelFactory<Op>;
  /** The stored entries read, exactly as served. */
  readonly #stored: Uint8Array[] = [];
  readonly #decoded: { hour: number; entry: LogEntry }[] = [];
  /** Candidate keys per epoch (4.6.2), from the whole log read. */
  readonly #candidates = new Map<number, Uint8Array[]>();
  readonly #problems: Problem[] = [];
  /** Sealed blobs this device uploaded and hasn't yet seen in the log (4.7.3). */
  readonly #uploaded = new Set<string>();
  /** Positions where the log accepted one of them. */
  readonly #ownPositions = new Set<number>();
  #malformed: number | null = null;
  #run: Run<Op>;

  constructor(options: LogJudgeOptions<Op>) {
    this.listId = options.listId;
    this.creator = options.creator;
    this.reader = options.reader;
    this.start = options.start ?? 0;
    this.#factory = options.model;
    this.#run = this.#newRun();
  }

  // ---- Reading entries

  /**
   * Reads one page of stored entries, as served, after those already
   * read. If one doesn't decode (4.3.8), none of this page is read: the
   * list stops at {@link malformed}, and later pages are ignored.
   */
  append(page: readonly Uint8Array[]): void {
    if (this.#malformed !== null) return;
    const decoded: { hour: number; entry: LogEntry }[] = [];
    for (let i = 0; i < page.length; i++) {
      try {
        const r = decodeReceived(page[i]!);
        decoded.push({ hour: r.hour, entry: decodeEntry(r.entryBytes) });
      } catch (e) {
        if (!(e instanceof EntryError)) throw e;
        this.#malformed = this.start + this.#stored.length + i;
        return;
      }
    }
    const from = this.#stored.length;
    this.#stored.push(...page.map((b) => b.slice()));
    this.#decoded.push(...decoded);
    let newKey = false;
    decoded.forEach(({ entry }, i) => {
      if (this.#collect(entry, from + i)) newKey = true;
    });
    if (newKey && this.#run.skipped) {
      // A key it didn't have, and it skipped something: judge again (4.6.8).
      this.#rejudge();
    } else {
      for (let i = from; i < this.#stored.length; i++) this.#judgeAt(this.#run, i);
    }
  }

  /** Drops the log from `position` on and judges what's left again (4.7.4). */
  rewind(position: number): void {
    const keep = Math.max(0, position - this.start);
    this.#stored.length = Math.min(this.#stored.length, keep);
    this.#decoded.length = Math.min(this.#decoded.length, keep);
    if (this.#malformed !== null && this.#malformed >= position) this.#malformed = null;
    for (const p of this.#ownPositions) if (p >= position) this.#ownPositions.delete(p);
    // Keys it held become candidates again; only those of epochs still in
    // the log count, which taking keys by commitment ensures.
    this.#candidates.clear();
    this.#decoded.forEach(({ entry }, i) => this.#collect(entry, i));
    this.#rejudge();
  }

  /**
   * Notes a sealed blob this device uploads (or will). Its ops are this
   * device's own (4.7.3): checks 1 to 4 skip them. {@link writeOp} notes
   * what it seals.
   */
  markUploaded(blob: Uint8Array): void {
    this.#uploaded.add(toHex(blob));
  }

  /** Blobs noted with {@link markUploaded} not yet seen accepted, as hex: for a device to keep across launches. */
  get uploaded(): readonly string[] {
    return [...this.#uploaded];
  }

  /** Positions where the log accepted one of this device's own ops: for a device to keep across launches. */
  get ownPositions(): readonly number[] {
    return [...this.#ownPositions].sort((a, b) => a - b);
  }

  /** Restores a position where the log accepted this device's own op (before {@link append}). */
  markOwnPosition(position: number): void {
    this.#ownPositions.add(position);
  }

  /**
   * Offers a key from outside the log as a candidate for `epoch` (4.6.2),
   * such as my Inbox's epoch-0 key derived from my seed (5-keys.md §5.2).
   * It counts only if an accepted announcement commits to it; if it is
   * new and something was skipped, the log is judged again (4.6.8).
   */
  offerKey(epoch: number, key: Uint8Array): void {
    if (this.#addCandidate(epoch, key) && this.#run.skipped) this.#rejudge();
  }

  /**
   * Whether an op is this device's own (4.7.3): its sealed blob is byte
   * for byte one it uploaded and hasn't yet seen in the log, or the log
   * accepted such an op at this position before. Ops its identity signed
   * on another device are not.
   */
  #isOwn(blob: Uint8Array, position: number): boolean {
    return this.#ownPositions.has(position) || this.#uploaded.has(toHex(blob));
  }

  /** Records a problem, once per position for forks (4.7.3). */
  report(p: Problem): void {
    if (p.problem === 'Forked' && this.#problems.some((q) => q.problem === 'Forked' && q.position === p.position)) return;
    this.#problems.push(p);
  }

  #newRun(): Run<Op> {
    const run = new Run(this.#factory(this.listId));
    if (this.start === 0) run.heads.set(0, chainStart(this.listId));
    return run;
  }

  #rejudge(): void {
    this.#run = this.#newRun();
    for (let i = 0; i < this.#stored.length; i++) this.#judgeAt(this.#run, i);
  }

  /** Adds candidate keys from one entry (4.6.2). True if any is new. */
  #collect(entry: LogEntry, index: number): boolean {
    const me = readerWrapId(this.reader);
    let added = false;
    const add = (epoch: number, key: Uint8Array | null): void => {
      if (key !== null && this.#addCandidate(epoch, key)) added = true;
    };
    if (entry.kind === 'KeyEpoch') {
      let a: Announcement;
      try {
        a = parseAnnouncement(entry.announcement);
      } catch {
        return false;
      }
      if (!equal(a.listId, this.listId)) return false;
      const wraps = this.reader.kind === 'member' ? entry.memberWraps : entry.linkWraps;
      for (const [id, wrap] of wraps) {
        if (!equal(id, me)) continue;
        const key = openWrap(this.reader, this.listId, a.epoch, wrap);
        if (key !== null && equal(keyCommitment(this.listId, a.epoch, key), a.commitment)) add(a.epoch, key);
      }
    } else if (entry.kind === 'KeyGrant') {
      const to = this.reader.kind === 'member' ? ('member' in entry.to ? entry.to.member : null) : 'link' in entry.to ? entry.to.link : null;
      if (to === null || !equal(to, me)) return false;
      for (const [epoch, wrap] of entry.wraps) add(epoch, openWrap(this.reader, this.listId, epoch, wrap));
    } else if (entry.kind === 'Snapshot' && index === 0 && this.start > 0) {
      let epoch: number;
      let wraps: readonly (readonly [Uint8Array, Uint8Array])[];
      try {
        const body = decodeSnapshotBody(entry.snapshot.subarray(217));
        epoch = body.epoch;
        wraps = this.reader.kind === 'member' ? body.memberWraps : body.linkWraps;
      } catch {
        return false;
      }
      for (const [id, wrap] of wraps) if (equal(id, me)) add(epoch, openWrap(this.reader, this.listId, epoch, wrap));
    }
    return added;
  }

  #addCandidate(epoch: number, key: Uint8Array): boolean {
    const list = this.#candidates.get(epoch) ?? [];
    if (list.some((k) => equal(k, key))) return false;
    list.push(key);
    this.#candidates.set(epoch, list);
    return true;
  }

  /** Takes into the keyring every candidate an accepted announcement commits to (4.6.2). */
  #takeKeys(run: Run<Op>): void {
    run.epochs.forEach((e, epoch) => {
      if (run.keyring.has(epoch)) return;
      for (const k of this.#candidates.get(epoch) ?? []) {
        if (equal(keyCommitment(this.listId, epoch, k), e.announcement.commitment)) {
          run.keyring.set(epoch, k);
          return;
        }
      }
    });
  }

  // ---- Judging one entry

  #judgeAt(run: Run<Op>, index: number): void {
    const position = this.start + index;
    const stored = this.#stored[index]!;
    const { hour, entry } = this.#decoded[index]!;
    let verdict: Verdict;
    try {
      if (index === 0 && this.start > 0) {
        if (entry.kind !== 'Snapshot') refuse({ reason: 'NoBase' });
        this.#startSnapshot(run, entry.snapshot, position);
      } else {
        this.#judgeEntry(run, entry, position, hour);
      }
      verdict = entry.kind === 'Invite' ? { verdict: 'ignored' } : { verdict: 'accepted' };
    } catch (e) {
      if (e instanceof Refused) verdict = { verdict: 'refused', refusal: e.refusal };
      else if (e instanceof Skip) {
        verdict = { verdict: 'skipped' };
        run.skipped = true;
      } else throw e;
    }
    run.verdicts.push(verdict);
    run.entriesSinceSnapshot++;
    run.bytesSinceSnapshot += stored.length;
    const before = run.heads.get(position);
    if (before !== undefined) run.heads.set(position + 1, chainNext(before, position, stored));
  }

  #judgeEntry(run: Run<Op>, entry: LogEntry, position: number, hour: number): void {
    switch (entry.kind) {
      case 'KeyEpoch':
        return this.#keyEpoch(run, entry, position);
      case 'KeyGrant':
        return this.#keyGrant(run, entry);
      case 'Owners':
        return this.#owners(run, entry.statement, position);
      case 'Invite':
        return; // Ignored (4.6.6).
      case 'Moved':
        return this.#moved(run, entry.statement, position);
      case 'Op':
        return this.#op(run, entry.blob, position, hour);
      case 'Snapshot':
        return this.#laterSnapshot(run, entry.snapshot, position);
    }
  }

  // 4.6.3
  #keyEpoch(run: Run<Op>, entry: Extract<LogEntry, { kind: 'KeyEpoch' }>, position: number): void {
    let a: Announcement;
    try {
      a = parseAnnouncement(entry.announcement);
    } catch (e) {
      if (e instanceof StatementError) refuse({ reason: 'BadAnnouncement', error: e.name });
      throw e;
    }
    if (!equal(a.listId, this.listId)) refuse({ reason: 'WrongList' });
    if (run.genesis === null) {
      if (position !== 0 || a.epoch !== 0 || a.reason !== 1 || !equal(a.signerUserId, this.creator)) {
        refuse({ reason: 'BadGenesis' });
      }
      run.genesis = { userId: a.signerUserId, sign: a.signer.sign, agree: a.signer.agree };
      run.keyOwners = new Map([[toHex(a.signerUserId), a.signerUserId]]);
    } else {
      if (a.epoch !== run.epochs.length) refuse({ reason: 'EpochOutOfOrder', expected: run.epochs.length, got: a.epoch });
      if (!run.keyOwners.has(toHex(a.signerUserId))) refuse({ reason: 'UnauthorisedAnnouncement' });
      run.keyOwners = rotatedOwners(run.keyOwners, a);
    }
    const holders = new Set([...a.recipients.map(memberKey), ...a.links.map(linkKey)]);
    const classic = [...entry.memberWraps, ...entry.linkWraps].some(([, w]) => w[0] !== 0x02);
    run.epochs.push({ announcement: a, holders, classic });
    run.history.push({ kind: 'Epoch', position, bytes: entry.announcement });
    this.#takeKeys(run);
  }

  // 4.6.4
  #keyGrant(run: Run<Op>, entry: Extract<LogEntry, { kind: 'KeyGrant' }>): void {
    if (run.genesis === null) refuse({ reason: 'NoGenesis' });
    const signer = { sign: entry.signerSign, agree: entry.signerAgree };
    try {
      verifyGrant(this.listId, entry.to, entry.wraps, signer, entry.signature);
    } catch (e) {
      if (e instanceof StatementError) refuse({ reason: 'BadGrant', error: e.name });
      throw e;
    }
    if (!run.keyOwners.has(toHex(userIdOf(signer.sign, signer.agree)))) refuse({ reason: 'UnauthorisedGrant' });
    const grantee = 'member' in entry.to ? memberKey(entry.to.member) : linkKey(entry.to.link);
    for (const [epoch, wrap] of entry.wraps) {
      const e = run.epochs[epoch];
      if (e === undefined) continue;
      e.holders.add(grantee);
      if (wrap[0] !== 0x02) e.classic = true;
    }
  }

  // 4.6.5
  #owners(run: Run<Op>, statement: Uint8Array, position: number): void {
    if (run.genesis === null) refuse({ reason: 'NoGenesis' });
    const s = parseOwnersOrRefuse(statement);
    if (!equal(s.listId, this.listId)) refuse({ reason: 'WrongList' });
    if (!run.keyOwners.has(toHex(s.signerUserId))) refuse({ reason: 'UnauthorisedOwners' });
    const expected = (run.ownersVersion + 1) >>> 0;
    if (s.number !== expected) refuse({ reason: 'OwnersOutOfOrder', expected, got: s.number });
    run.keyOwners = new Map(s.owners.map((o) => [toHex(o), o]));
    run.ownersVersion = s.number;
    run.history.push({ kind: 'Owners', position, bytes: statement });
  }

  // 4.6.6
  #moved(run: Run<Op>, statement: Uint8Array, position: number): void {
    if (run.genesis === null) refuse({ reason: 'NoGenesis' });
    let move;
    try {
      move = parseMove(statement);
    } catch (e) {
      if (e instanceof StatementError) refuse({ reason: 'BadMove', error: e.name });
      throw e;
    }
    if (run.snapshotUnopened) throw new Skip();
    if (run.moved.has(toHex(move.oldUserId))) refuse({ reason: 'MovedAlready' });
    const pinned = run.model.recovery(move.oldUserId);
    if (pinned === undefined) refuse({ reason: 'UnpinnedMove' });
    try {
      verifyMove(move, pinned.key);
    } catch (e) {
      if (e instanceof StatementError) refuse({ reason: 'BadMove', error: e.name });
      throw e;
    }
    run.model.applyMove({
      oldUserId: move.oldUserId,
      newUserId: move.newUserId,
      newSign: move.new.sign,
      newAgree: move.new.agree,
      newRecovery: move.newRecovery,
    });
    replaceOwner(run.keyOwners, move.oldUserId, move.newUserId);
    run.moved.add(toHex(move.oldUserId));
    run.history.push({ kind: 'Moved', position, bytes: statement, pin: pinned.pin });
  }

  /** The signer directory, from the judged state just before an op (4.4.3 step 3). */
  #directory(run: Run<Op>, widened: boolean): SignerDirectory {
    const model = run.model;
    const genesis = run.genesis;
    return {
      member: (userId) => {
        if (widened) {
          if (genesis !== null && equal(genesis.userId, userId)) return genesis;
          const named = run.named.get(toHex(userId));
          if (named !== undefined) return named;
        }
        if (!model.created()) {
          // Before the create op is accepted, the genesis signer is the only member.
          return genesis !== null && equal(genesis.userId, userId) ? genesis : undefined;
        }
        return model.member(userId);
      },
      link: (linkId) => {
        if (!model.created()) return undefined;
        const l = model.link(linkId);
        if (l === undefined || l.revoked || model.member(l.createdBy) === undefined) return undefined;
        return l.authKey;
      },
    };
  }

  // 4.6.7
  #op(run: Run<Op>, blob: Uint8Array, position: number, hour: number): void {
    if (run.genesis === null) refuse({ reason: 'NoGenesis' });
    if (run.snapshotUnopened) throw new Skip();
    let epoch: number;
    try {
      epoch = blobEpoch(blob);
    } catch (e) {
      if (!(e instanceof EnvelopeError)) throw e;
      if (e.name === 'UnsupportedVersion') run.incomplete = true;
      refuse({ reason: 'BadEnvelope', error: e.name });
    }
    const current = run.currentEpoch;
    const own = this.#isOwn(blob, position);
    if (epoch > current) {
      if (!own) this.report({ problem: 'Forked', position, len: position });
      refuse({ reason: 'UnknownEpoch', epoch });
    }
    const keyFor = (e: number): Uint8Array | undefined => run.keyring.get(e);
    if (epoch < current) {
      if (run.keyring.has(epoch) && !own) this.#headOnly(run, blob, position, false);
      refuse({ reason: 'StaleEpoch', epoch, current });
    }
    if (!run.keyring.has(current)) throw new Skip();
    let opened;
    try {
      opened = openEnvelope(blob, this.listId, OP_CONTEXT, keyFor, this.#directory(run, false));
    } catch (e) {
      if (!(e instanceof EnvelopeError)) throw e;
      if (e.name === 'UnsupportedVersion') run.incomplete = true;
      if (e.name === 'UnknownSigner' && !own) this.#headOnly(run, blob, position, true);
      refuse({ reason: 'BadEnvelope', error: e.name });
    }
    let op: Op;
    try {
      op = run.model.decode(opened.payload);
    } catch (e) {
      if (!(e instanceof OpDecodeError)) throw e;
      run.incomplete = true;
      refuse({ reason: 'Decode', error: e.name });
    }
    const cappedWallMs = capWallMs(op.hlc.wallMs, hour);
    const ctx = { genesisSigner: run.genesis.userId, position, hour, cappedWallMs };
    if (!run.model.permits(op, opened.author, ctx)) refuse({ reason: 'NotPermitted' });
    run.model.apply(op, opened.author, ctx);
    for (const m of run.model.membersNamedIn(op)) run.named.set(toHex(m.userId), m);
    if (opened.author.kind === 'member') {
      const k = toHex(opened.author.userId);
      const devices = run.writers.get(k) ?? new Map<string, number>();
      devices.set(toHex(op.hlc.device), Math.max(devices.get(toHex(op.hlc.device)) ?? 0, hour));
      run.writers.set(k, devices);
    }
    if (op.head !== null && !own) this.#checkHead(run, op.head, position);
    if (this.#uploaded.delete(toHex(blob))) this.#ownPositions.add(position);
    run.accepted.push({
      position,
      hour,
      author: opened.author,
      hlc: { ...op.hlc, wallMs: cappedWallMs },
      op,
      payload: opened.payload,
    });
  }

  /** Opens a refused op for its head only, and checks the head (4.7.3, checks 2 and 3). */
  #headOnly(run: Run<Op>, blob: Uint8Array, position: number, widened: boolean): void {
    try {
      const opened = openEnvelope(blob, this.listId, OP_CONTEXT, (e) => run.keyring.get(e), this.#directory(run, widened));
      const op = run.model.decode(opened.payload);
      if (op.head !== null) this.#checkHead(run, op.head, position);
    } catch (e) {
      if (e instanceof EnvelopeError || e instanceof OpDecodeError) return;
      throw e;
    }
  }

  /** Fork evidence from a head `(n, h)` in an op at `p` (4.7.3, check 1). */
  #checkHead(run: Run<Op>, head: LogHead, position: number): void {
    if (head.len === 0n) return;
    if (head.len > BigInt(position)) {
      this.report({ problem: 'Forked', position, len: Number(head.len) });
      return;
    }
    const mine = run.heads.get(Number(head.len));
    if (mine !== undefined && !equal(mine, head.hash)) this.report({ problem: 'Forked', position, len: Number(head.len) });
  }

  // 4.8.4
  #laterSnapshot(run: Run<Op>, bytes: Uint8Array, position: number): void {
    const s = parseSnapshotOrRefuse(bytes, this.listId, position);
    if (run.genesis === null) refuse({ reason: 'NoGenesis' });
    if (!run.keyOwners.has(toHex(s.writer))) refuse({ reason: 'UnauthorisedSnapshot' });
    if (!historiesEqual(s.body.framing, run.history)) refuse({ reason: 'BadSnapshot', why: 'key history differs' });
    const mine = run.heads.get(position);
    // Only a reader with no genesis (NoBase) lacks the chain here.
    if (mine !== undefined && !equal(mine, s.chain)) {
      this.report({ problem: 'Forked', position, len: position });
      refuse({ reason: 'BadSnapshot', why: 'log differs' });
    }
    run.entriesSinceSnapshot = 0;
    run.bytesSinceSnapshot = 0;
  }

  // 4.8.5
  #startSnapshot(run: Run<Op>, bytes: Uint8Array, position: number): void {
    const s = parseSnapshotOrRefuse(bytes, this.listId, position);
    const framed = this.#judgeFraming(run, s.body.framing, position);
    if (!framed.keyOwners.has(toHex(s.writer))) refuse({ reason: 'UnauthorisedSnapshot' });
    if (s.body.epoch !== framed.epochs.length - 1) refuse({ reason: 'BadSnapshot', why: 'not the current key' });
    // Accepted: take the history.
    run.genesis = framed.genesis;
    run.epochs.push(...framed.epochs);
    run.keyOwners = framed.keyOwners;
    run.ownersVersion = framed.ownersVersion;
    for (const m of framed.moved) run.moved.add(m);
    run.history = [...s.body.framing];
    run.heads.set(position, s.chain);
    const current = run.epochs[s.body.epoch]!;
    if ([...s.body.memberWraps, ...s.body.linkWraps].some(([, w]) => w[0] !== 0x02)) current.classic = true;
    this.#takeKeys(run);
    let state: SnapshotState | null = null;
    const key = run.keyring.get(s.body.epoch);
    if (key !== undefined) {
      try {
        state = decodeSnapshotState(openBlob(s.body.sealed, this.listId, SNAPSHOT_CONTEXT, (e) => run.keyring.get(e)).plaintext);
      } catch (e) {
        if (!(e instanceof EnvelopeError)) throw e;
      }
    }
    run.snapshot = { snapshot: s, state };
    if (state === null) {
      run.snapshotUnopened = true;
      return;
    }
    for (const [epoch, k] of state.keys) this.#addCandidate(epoch, k);
    this.#takeKeys(run);
    const n = run.epochs.length;
    if (state.epochUsers.length === n && state.epochLinks.length === n) {
      run.epochs.forEach((e, i) => {
        e.holders.clear();
        for (const u of state.epochUsers[i]!) e.holders.add(memberKey(u));
        for (const l of state.epochLinks[i]!) e.holders.add(linkKey(l));
      });
    }
    if (state.epochClassic.length === n) {
      run.epochs.forEach((e, i) => {
        e.classic = state.epochClassic[i]! || (i === s.body.epoch && e.classic);
      });
    }
    for (const [user, devices] of state.writers) {
      run.writers.set(toHex(user), new Map(devices.map(([d, h]) => [toHex(d), h])));
    }
    for (const m of state.admin.moves) run.moved.add(toHex(m.old));
    if (run.model.loadSnapshot(state.admin, state.ops).undecodable > 0) run.incomplete = true;
  }

  /**
   * Judges a snapshot's key history again from the genesis (4.8.5 step 2,
   * `judge_framing`). Refuses `BadSnapshot(rule)`, named as 4.8.5's table.
   */
  #judgeFraming(
    _run: Run<Op>,
    items: readonly HistoryItem[],
    snapshotPosition: number,
  ): {
    genesis: { userId: Uint8Array; sign: Uint8Array; agree: Uint8Array };
    epochs: EpochState[];
    keyOwners: Map<string, Uint8Array>;
    ownersVersion: number;
    moved: Set<string>;
  } {
    function bad(why: string): never {
      refuse({ reason: 'BadSnapshot', why });
    }
    let genesis: { userId: Uint8Array; sign: Uint8Array; agree: Uint8Array } | null = null;
    const epochs: EpochState[] = [];
    let keyOwners = new Map<string, Uint8Array>();
    let ownersVersion = 0;
    const moved = new Set<string>();
    const recoveryFromMoves = new Map<string, Uint8Array>();
    let previous = -1;
    // 4.8.5 step 2: each item's rules in the table's order, each failure named.
    for (const item of items) {
      if (item.position <= previous || item.position >= snapshotPosition) bad('key history out of order');
      previous = item.position;
      if (genesis === null && item.kind !== 'Epoch') bad('key history without a genesis');
      if (item.kind === 'Epoch') {
        let a: Announcement;
        try {
          a = parseAnnouncement(item.bytes);
        } catch (e) {
          if (e instanceof StatementError) bad('bad announcement');
          throw e;
        }
        if (!equal(a.listId, this.listId)) bad('announcement of another list');
        if (genesis === null) {
          if (item.position !== 0 || a.epoch !== 0 || a.reason !== 1 || !equal(a.signerUserId, this.creator)) bad('bad genesis');
          genesis = { userId: a.signerUserId, sign: a.signer.sign, agree: a.signer.agree };
          keyOwners = new Map([[toHex(a.signerUserId), a.signerUserId]]);
        } else {
          if (a.epoch !== epochs.length || !keyOwners.has(toHex(a.signerUserId))) bad('announcement not allowed');
          keyOwners = rotatedOwners(keyOwners, a);
        }
        epochs.push({ announcement: a, holders: new Set([...a.recipients.map(memberKey), ...a.links.map(linkKey)]), classic: false });
      } else if (item.kind === 'Owners') {
        let s;
        try {
          s = parseOwners(item.bytes);
        } catch (e) {
          if (e instanceof StatementError) bad('bad owner statement');
          throw e;
        }
        if (!equal(s.listId, this.listId) || !keyOwners.has(toHex(s.signerUserId))) bad('owner statement not allowed');
        if (s.number !== ((ownersVersion + 1) >>> 0)) bad('owner statement out of order');
        keyOwners = new Map(s.owners.map((o) => [toHex(o), o]));
        ownersVersion = s.number;
      } else {
        let move;
        try {
          move = parseMove(item.bytes);
        } catch (e) {
          if (e instanceof StatementError) bad('bad move');
          throw e;
        }
        if (moved.has(toHex(move.oldUserId))) bad('moved twice');
        let key: Uint8Array;
        if (item.pin !== null) {
          let pin;
          try {
            pin = parseRecoveryPin(item.pin);
          } catch (e) {
            if (e instanceof StatementError) bad('bad pin');
            throw e;
          }
          if (!equal(pin.userId, move.oldUserId)) bad('pin of another identity');
          key = pin.recovery;
        } else {
          const k = recoveryFromMoves.get(toHex(move.oldUserId));
          if (k === undefined) bad('move without its pin');
          key = k;
        }
        try {
          verifyMove(move, key);
        } catch (e) {
          if (e instanceof StatementError) bad('bad move');
          throw e;
        }
        moved.add(toHex(move.oldUserId));
        if (!recoveryFromMoves.has(toHex(move.newUserId))) recoveryFromMoves.set(toHex(move.newUserId), move.newRecovery);
        replaceOwner(keyOwners, move.oldUserId, move.newUserId);
      }
    }
    if (genesis === null) bad('key history without a genesis');
    return { genesis, epochs, keyOwners, ownersVersion, moved };
  }

  // ---- What it judged

  /** The position of an entry that doesn't decode, or null (4.3.8). */
  get malformed(): number | null {
    return this.#malformed;
  }

  /** One verdict per entry read, from where the log starts. */
  get verdicts(): readonly Verdict[] {
    return this.#run.verdicts;
  }

  /** Fork and rollback evidence found so far (4.7.3). */
  get problems(): readonly Problem[] {
    return this.#problems;
  }

  /** The ops accepted, in log order (after the snapshot's state, if it starts at one). */
  get acceptedOps(): readonly AcceptedOp<Op>[] {
    return this.#run.accepted;
  }

  /** The snapshot the log starts at, and its state if this reader opened it. */
  get startSnapshot(): { snapshot: Snapshot; state: SnapshotState | null } | null {
    return this.#run.snapshot;
  }

  /** The model of what the accepted ops hold. */
  get model(): ListModel<Op> {
    return this.#run.model;
  }

  /** The genesis signer: the list's creator, once the genesis is accepted. */
  get genesisSigner(): Uint8Array | null {
    return this.#run.genesis?.userId ?? null;
  }

  /** The key owners, sorted by their bytes. */
  get keyOwners(): Uint8Array[] {
    return [...this.#run.keyOwners.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, v]) => v);
  }

  /** The number of the last accepted owner statement (0 for none). */
  get ownersVersion(): number {
    return this.#run.ownersVersion;
  }

  /** The current epoch, or −1 before the genesis. */
  get currentEpoch(): number {
    return this.#run.currentEpoch;
  }

  /** The epochs whose key this reader holds, ascending. */
  get heldEpochs(): number[] {
    return [...this.#run.keyring.keys()].sort((a, b) => a - b);
  }

  /** The key of an epoch, if held. */
  key(epoch: number): Uint8Array | undefined {
    return this.#run.keyring.get(epoch);
  }

  /** Who holds an epoch: `m:<user hex>` and `l:<link hex>`. */
  holders(epoch: number): ReadonlySet<string> | undefined {
    return this.#run.epochs[epoch]?.holders;
  }

  /** Whether an epoch's key ever went out in a classic wrap. */
  classic(epoch: number): boolean | undefined {
    return this.#run.epochs[epoch]?.classic;
  }

  /** The key history built so far (4.8.1). */
  get history(): readonly HistoryItem[] {
    return this.#run.history;
  }

  /** Per member, the devices that signed ops and the hour the newest arrived. */
  get writers(): ReadonlyMap<string, ReadonlyMap<string, number>> {
    return this.#run.writers;
  }

  /** Skipped nothing and holds every accepted epoch's key (4.6.8). */
  get readEverything(): boolean {
    const run = this.#run;
    // 4.6.8: only once a genesis has been accepted.
    if (run.genesis === null || run.skipped) return false;
    return run.epochs.every((_, i) => run.keyring.has(i));
  }

  /** Refused an op it couldn't decode or open for its version (4.6.10). */
  get incomplete(): boolean {
    return this.#run.incomplete;
  }

  /** Entries and stored bytes since the latest accepted snapshot or the start (4.8.3). */
  get sinceSnapshot(): { entries: number; bytes: number } {
    return { entries: this.#run.entriesSinceSnapshot, bytes: this.#run.bytesSinceSnapshot };
  }

  /** Where the next entry goes: how many positions it has read up to. */
  get cursor(): number {
    return this.start + this.#stored.length;
  }

  /** The stored entries read, as served. */
  get stored(): readonly Uint8Array[] {
    return this.#stored;
  }

  /** The head at the cursor, or null if this reader holds no chain there. */
  head(): { len: number; hash: Uint8Array } | null {
    const hash = this.#run.heads.get(this.cursor);
    return hash === undefined ? null : { len: this.cursor, hash };
  }

  /** The chain after `len` entries, if this reader holds it. */
  chainAt(len: number): Uint8Array | undefined {
    return this.#run.heads.get(len);
  }

  // ---- Writing

  /**
   * Seals an op this device authors into an `Op` entry (4.3.3, 4.4), under
   * the current epoch's key. `payload` is the op in its encoding, with
   * {@link head} in it (4.7.2). Throws if this reader doesn't hold the
   * current key: under an older one it would be refused.
   */
  writeOp(sealer: Sealer, payload: Uint8Array, nonce?: Uint8Array): Uint8Array {
    const epoch = this.currentEpoch;
    const key = this.#run.keyring.get(epoch);
    if (epoch < 0 || key === undefined) throw new Error('no current key to seal with');
    const blob = sealEnvelope(key, this.listId, epoch, OP_CONTEXT, sealer, payload, nonce);
    this.markUploaded(blob);
    return encodeEntry({ kind: 'Op', blob });
  }
}

function parseOwnersOrRefuse(statement: Uint8Array): ReturnType<typeof parseOwners> {
  try {
    return parseOwners(statement);
  } catch (e) {
    if (e instanceof StatementError) refuse({ reason: 'BadOwners', error: e.name });
    throw e;
  }
}

function parseSnapshotOrRefuse(bytes: Uint8Array, listId: Uint8Array, position: number): Snapshot {
  try {
    return parseSnapshot(bytes, listId, position);
  } catch (e) {
    if (e instanceof SnapshotError) refuse({ reason: 'BadSnapshot', why: e.why });
    throw e;
  }
}

/** Key owners after a rotation: those it names as recipients; if none, its signer (4.5). */
function rotatedOwners(owners: Map<string, Uint8Array>, a: Announcement): Map<string, Uint8Array> {
  const recipients = new Set(a.recipients.map(toHex));
  const next = new Map([...owners].filter(([k]) => recipients.has(k)));
  return next.size > 0 ? next : new Map([[toHex(a.signerUserId), a.signerUserId]]);
}

function replaceOwner(owners: Map<string, Uint8Array>, old: Uint8Array, nu: Uint8Array): void {
  if (owners.delete(toHex(old))) owners.set(toHex(nu), nu);
}

// ---------------------------------------------------------------------------
// Judging a whole log, and comparing with the relay

/** Judges a list's log in one go: the entries as the relay returned them. */
export function judgeLog<Op extends DecodedOp>(options: LogJudgeOptions<Op>, entries: readonly Uint8Array[]): LogJudge<Op> {
  const judge = new LogJudge(options);
  judge.append(entries);
  return judge;
}

/**
 * Compares a reader's copy with the relay's log and rewinds (4.7.3,
 * 4.7.4). `servedLen` is the length the relay reports; `served` the
 * entries it serves again from where the reader's copy starts. Reports a
 * rollback, then the first difference as a fork, and rewinds there (or at
 * `servedLen` if all match but the relay has fewer). Returns the cursor.
 * The fork found is reported with `len` = what the reader had read
 * before it rewound (4.7.4).
 */
export function compareWithRelay<Op extends DecodedOp>(judge: LogJudge<Op>, servedLen: number, served: readonly Uint8Array[]): number {
  const had = judge.cursor;
  if (servedLen < had) judge.report({ problem: 'RolledBack', had, len: servedLen });
  const mine = judge.stored;
  const n = Math.min(mine.length, served.length);
  let rewindAt: number | null = null;
  for (let i = 0; i < n; i++) {
    if (!equal(mine[i]!, served[i]!)) {
      rewindAt = judge.start + i;
      judge.report({ problem: 'Forked', position: rewindAt, len: had });
      break;
    }
  }
  if (rewindAt === null && servedLen < had) rewindAt = servedLen;
  if (rewindAt !== null) judge.rewind(rewindAt);
  return judge.cursor;
}

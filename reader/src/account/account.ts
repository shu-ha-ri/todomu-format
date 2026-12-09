/**
 * An account, end to end: one device of one identity on one relay.
 *
 * - Signing in: from a phrase (5-keys.md §5.2), or as a new device paired
 *   by one that holds the identity (§5.3, 6-relay.md §6.10).
 * - Reading: my lists are the lists I created that the relay lists, plus
 *   those my personal list names in `Followed` (§5.3 "The personal list",
 *   4-log.md §4.6.1). Each log is fetched, judged (4.6–4.8) and merged
 *   (2-merge.md), and shown as 1-model.md §1.13–1.14 say.
 * - Writing: adding a task and completing one (2-merge.md §2.6.1, §2.8.3),
 *   each op with a fresh clock (§2.2.2) and its head (4.7.2), sealed and
 *   signed under the list's current key (4.4) and appended (6-relay.md).
 *
 * Browser-safe: no Node APIs.
 */

import { compare, equal, fromHex, toHex } from '../bytes.ts';
import {
  Identity,
  inboxOf,
  KeyError,
  openPairing,
  parsePairingLink,
  random,
  readPhrase,
  sealPairing,
  uuidV4,
  verifyMoveToMe,
  formatPairingLink,
  newPairingRequest,
} from '../keys/index.ts';
import { encodeEntry } from '../log/entry.ts';
import { LogJudge } from '../log/judge.ts';
import { ReplicaModel } from '../log/replica-model.ts';
import { memberSealer } from '../log/write.ts';
import { compareHlc, hlcReceive, hlcSend } from '../merge/hlc.ts';
import { completeTask } from '../merge/recurrence.ts';
import { mergePersonal, tagSpellingsOf, type ListReplica, type TaskView } from '../merge/replica.ts';
import { compareKeys, keyBetweenJittered } from '../merge/sortkey.ts';
import { decodeLayout, inSequence } from '../model/layout.ts';
import { uuidText } from '../model/text.ts';
import type { Hlc, When } from '../model/types.ts';
import { encodeOp, v1Carries, type FieldWrite, type Op } from '../ops/op.ts';
import { memberSigner } from '../relay/auth.ts';
import { RelayClient, RelayError, type Transport } from '../relay/client.ts';
import {
  newDeviceState,
  openSession,
  sealSession,
  type DeviceState,
  type ListState,
} from './state.ts';
import { extensionsOut, taskOut, type ListContents, type ListOut } from './views.ts';

const LIST_KIND_TASKS = 0;

/** An account error to show the user: never holds a secret. */
export class AccountError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AccountError';
  }
}

export interface AccountOptions {
  /** The device's clock, Unix ms. Default `Date.now`. */
  readonly now?: () => number;
  /** The device's time zone (IANA name), for completing a repeating task. */
  readonly timeZone?: string;
}

/** One list this account follows, as judged. */
interface Followed {
  readonly id: Uint8Array;
  readonly judge: LogJudge<Op>;
  /** Why it is followed. */
  readonly via: 'listing' | 'personal list';
}

/** A note on something the account skipped while reading (shown, never fatal). */
export interface SyncNote {
  readonly list: string;
  readonly note: string;
}

/** Reads the phrase in `text` and makes a new device's state for it. */
export function stateFromPhrase(origin: string, text: string): DeviceState {
  const p = readPhrase(text);
  return newDeviceState(origin, p.seed, p.kind === 'recovery' ? p.data : null);
}

/**
 * The base a new device writes its pairing link on (5-keys.md §5.3 step 1):
 * Todomu's site, the one base a Todomu device takes a scanned or opened
 * link on. It names no relay.
 */
export const PAIRING_BASE = 'https://todomu.app';

/**
 * The relay Todomu's apps are set to use by default (5-keys.md §5.3 step 3).
 */
export const DEFAULT_RELAY = 'https://sync.todomu.app';

/**
 * A new device's pairing request (§5.3 step 1): what to keep, and the link
 * to show, on `base` (a scheme and host; {@link PAIRING_BASE} unless
 * another is asked for, which works only when the link is pasted).
 */
export function startPairing(base: string = PAIRING_BASE): { request: string; link: string } {
  const r = newPairingRequest();
  return {
    request: toHex(new Uint8Array([...r.channel, ...r.secret])),
    link: formatPairingLink(base, { channel: r.channel, public: r.public }),
  };
}

/**
 * Waits for the pairing blob once (§5.3 step 3): null if there is none
 * yet, else the new device's state. The blob is asked for at `relay`, the
 * relay this device is set to use (the link doesn't name one); from then
 * on the device syncs with the payload's origin, or with `relay` if that
 * is empty. Nothing else about the origin is checked here.
 *
 * GAP: G7.7. An origin this device can't use (not a scheme and host, or
 * plain http to a host that isn't local) is kept as given; syncing then
 * fails naming it.
 */
export async function takePairing(relay: string, transport: Transport, request: string): Promise<DeviceState | null> {
  const req = fromHex(request);
  const blob = await new RelayClient(relay, transport).takePairing(req.subarray(0, 16));
  if (blob === null) return null;
  const p = openPairing(req, blob);
  const state = newDeviceState(p.origin === '' ? relay : p.origin, p.seed, p.recoverySecret);
  return { ...state, registered: true };
}

export class Account {
  readonly identity: Identity;
  readonly relay: RelayClient;
  readonly #now: () => number;
  readonly #tz: string;
  #state: DeviceState;
  #clock: Hlc;
  #followed = new Map<string, Followed>();
  #left = new Set<string>();
  #notes: SyncNote[] = [];

  constructor(state: DeviceState, transport: Transport, options: AccountOptions = {}) {
    this.#state = state;
    this.identity = new Identity(fromHex(state.seed));
    this.#now = options.now ?? Date.now;
    this.#tz = options.timeZone ?? 'UTC';
    this.#clock = { wallMs: BigInt(state.clock.wallMs), counter: state.clock.counter, device: fromHex(state.device) };
    const session = state.session === null ? null : openSession(this.identity.seed, state.session);
    this.relay = new RelayClient(state.origin, transport, { now: this.#now, session });
  }

  /** My user id, hex (public). */
  get userId(): string {
    return toHex(this.identity.userId);
  }

  /** What to store, after any call (it holds secrets: store it privately). */
  get state(): DeviceState {
    const session = this.relay.session;
    const lists: Record<string, ListState> = { ...this.#state.lists };
    for (const [k, f] of this.#followed) {
      lists[k] = {
        creator: toHex(f.judge.creator),
        start: f.judge.start,
        entries: f.judge.stored.map(toHex),
        uploaded: [...f.judge.uploaded],
        own: [...f.judge.ownPositions],
      };
    }
    return {
      ...this.#state,
      clock: { wallMs: this.#clock.wallMs.toString(), counter: this.#clock.counter },
      session: session === null ? this.#state.session : sealSession(this.identity.seed, session),
      lists,
    };
  }

  /** What the last {@link sync} skipped. */
  get notes(): readonly SyncNote[] {
    return this.#notes;
  }

  /** Signs in (6-relay.md §6.3): logs in, or registers a new identity. */
  async signIn(): Promise<void> {
    await this.relay.signIn(memberSigner(this.identity), { registered: this.#state.registered });
    this.#state = { ...this.#state, registered: true };
  }

  /** Seals my identity to a new device's pairing link (§5.3 step 2) and posts it to the mailbox. */
  async acceptPairing(link: string): Promise<void> {
    const to = parsePairingLink(link);
    const rs = this.#state.recoverySecret;
    const blob = sealPairing(
      { seed: this.identity.seed, recoverySecret: rs === null ? null : fromHex(rs), origin: this.#state.origin },
      to,
    );
    await this.#signedIn();
    await this.relay.sendPairing(to.channel, blob);
  }

  async #signedIn(): Promise<void> {
    if (this.relay.session === null) await this.signIn();
  }

  // ------------------------------------------------------------ reading

  /**
   * Reads everything: finds my lists, fetches each log from where this
   * device left off, judges and merges it, and observes the clocks.
   */
  async sync(): Promise<void> {
    await this.#signedIn();
    this.#notes = [];
    const me = this.identity.userId;
    // Identities that moved to me count as me for lists they created (4.6.1).
    const mine = [me];
    for (const bytes of await this.relay.moves()) {
      try {
        mine.push(verifyMoveToMe(bytes, me).oldUserId);
      } catch (e) {
        if (!(e instanceof KeyError)) throw e;
      }
    }
    const isMine = (u: Uint8Array): boolean => mine.some((m) => equal(m, u));

    // 1. Lists I created, from the relay's listing (6.5).
    const listing = await this.relay.lists();
    const wanted = new Map<string, { id: Uint8Array; creator: Uint8Array; via: Followed['via'] }>();
    for (const l of listing) {
      if (isMine(l.creator)) wanted.set(toHex(l.id), { id: l.id, creator: l.creator, via: 'listing' });
    }
    // My Inbox, even before the relay lists it (5-keys.md §5.2).
    const inbox = inboxOf(this.identity.seed);
    if (!wanted.has(toHex(inbox.listId))) wanted.set(toHex(inbox.listId), { id: inbox.listId, creator: me, via: 'listing' });
    for (const w of wanted.values()) await this.#follow(w.id, w.creator, w.via);

    // 2. Lists my personal list names (§5.3): `Followed { list, creator }`,
    //    with that creator; creator none is a list I left.
    this.#left = new Set();
    const seen = new Set<string>();
    for (;;) {
      const personal = this.#personalLists();
      const followed = mergePersonal(personal.map((f) => f.replica)).followed;
      let more = false;
      for (const [k, creator] of followed) {
        if (creator === null) {
          this.#left.add(k);
          continue;
        }
        if (seen.has(k)) continue;
        seen.add(k);
        const have = this.#followed.get(k);
        if (have !== undefined && equal(have.judge.creator, creator)) continue;
        if (await this.#follow(fromHex(k), creator, 'personal list')) more = true;
      }
      // A followed list could itself be personal (another of mine): read again.
      if (!more) break;
    }
    for (const f of this.#followed.values()) this.#observe(f.judge);
  }

  /** Fetches and judges one list. False if the relay won't give it. */
  async #follow(id: Uint8Array, creator: Uint8Array, via: Followed['via']): Promise<boolean> {
    const k = toHex(id);
    let judge = this.#followed.get(k)?.judge;
    if (judge === undefined || !equal(judge.creator, creator)) {
      const kept = this.#state.lists[k];
      judge = this.#newJudge(id, creator, kept !== undefined && kept.creator === toHex(creator) ? kept : null);
    }
    try {
      judge = await this.#pull(judge);
    } catch (e) {
      if (e instanceof RelayError && (e.code === 'NoAccess' || e.code === 'NotFound')) {
        this.#notes.push({ list: uuidText(id), note: `the relay refused it (${e.code})` });
        return false;
      }
      throw e;
    }
    this.#followed.set(k, { id, judge, via });
    await this.#sendAgain(judge);
    return true;
  }

  #newJudge(id: Uint8Array, creator: Uint8Array, kept: ListState | null, start = kept?.start ?? 0): LogJudge<Op> {
    const judge = new LogJudge<Op>({
      listId: id,
      creator,
      reader: { kind: 'member', identity: this.identity },
      start,
      model: (listId) => new ReplicaModel(listId),
    });
    const inbox = inboxOf(this.identity.seed);
    if (equal(inbox.listId, id)) judge.offerKey(0, inbox.key);
    if (kept !== null && kept.start === start) {
      for (const b of kept.uploaded) judge.markUploaded(fromHex(b));
      for (const p of kept.own) judge.markOwnPosition(p);
      if (kept.entries.length > 0) judge.append(kept.entries.map(fromHex));
    }
    return judge;
  }

  /**
   * Catches up with the relay (6-relay.md, fetching). A log that went
   * back, or whose entries differ from what this device read, is compared
   * and rewound (4.7.4); a compacted one is read again from its base.
   */
  async #pull(judge: LogJudge<Op>): Promise<LogJudge<Op>> {
    let page = await this.relay.catchUp(judge.listId, judge.cursor);
    if (page.kind === 'compacted') {
      judge = this.#newJudge(judge.listId, judge.creator, null, page.base);
      page = await this.relay.catchUp(judge.listId, judge.cursor);
      if (page.kind === 'compacted') throw new AccountError(`list ${uuidText(judge.listId)}: compacted while reading`);
    }
    if (page.len < judge.cursor) {
      // Rolled back: compare from where the copy starts, rewind at the first difference.
      const again = await this.relay.catchUp(judge.listId, judge.start);
      if (again.kind === 'compacted') return this.#pull(this.#newJudge(judge.listId, judge.creator, null, again.base));
      let q = judge.start + Math.min(again.entries.length, judge.stored.length);
      for (let i = 0; i < Math.min(again.entries.length, judge.stored.length); i++) {
        if (!equal(again.entries[i]!, judge.stored[i]!)) {
          q = judge.start + i;
          break;
        }
      }
      judge.rewind(q);
      judge.append(again.entries.slice(q - judge.start));
      return judge;
    }
    if (page.entries.length > 0) judge.append(page.entries);
    return judge;
  }

  /** Sends again, as the same bytes, own ops a full pull didn't show (4.7.4). */
  async #sendAgain(judge: LogJudge<Op>): Promise<void> {
    const missing = judge.uploaded;
    if (missing.length === 0) return;
    const entries = missing.map((b) => encodeEntry({ kind: 'Op', blob: fromHex(b) }));
    await this.relay.append(judge.listId, entries, { device: this.#clock.device });
    await this.#pull(judge);
  }

  /** Observes the largest (capped) clock of a list's accepted ops (2.2.3). */
  #observe(judge: LogJudge<Op>): void {
    let max: Hlc | null = null;
    for (const a of judge.acceptedOps) if (max === null || compareHlc(a.hlc, max) > 0) max = a.hlc;
    if (max !== null) this.#clock = hlcReceive(this.#clock, max, BigInt(this.#now())).last;
  }

  #replica(f: Followed): ListReplica {
    return (f.judge.model as ReplicaModel).replica;
  }

  /** My personal lists: live, marked personal, created by me (§5.3), with their replicas. */
  #personalLists(): { id: Uint8Array; replica: ListReplica }[] {
    const out: { id: Uint8Array; replica: ListReplica }[] = [];
    for (const f of this.#followed.values()) {
      const r = this.#replica(f);
      const creator = f.judge.genesisSigner;
      if (r.live && r.personal && creator !== null && equal(creator, this.identity.userId)) out.push({ id: f.id, replica: r });
    }
    return out;
  }

  /** The lists of tasks shown: live, of kind tasks, not personal, not left. */
  #shown(): Followed[] {
    return [...this.#followed.values()].filter((f) => {
      const r = this.#replica(f);
      return r.showsTasks && r.kind === LIST_KIND_TASKS && !this.#left.has(toHex(f.id));
    });
  }

  #spellings(): Map<string, { name: string; hlc: Hlc }> {
    return tagSpellingsOf(this.#shown().map((f) => this.#replica(f)));
  }

  /**
   * My lists of tasks as one sequence (1-model.md §1.12.4): my Inbox, then
   * the ungrouped lists as my layout orders them, then each group's lists
   * in group order (list order, sort key then id, without a layout). This
   * offers archived lists too, marked: after the rest, in list order.
   */
  lists(): ListOut[] {
    const shown = this.#shown();
    const inboxId = inboxOf(this.identity.seed).listId;
    const inbox = shown.find((f) => equal(f.id, inboxId));
    const rest = shown
      .filter((f) => f !== inbox)
      .sort((a, b) => {
        const la = this.#replica(a).list();
        const lb = this.#replica(b).list();
        return compareKeys(la.sortKey, lb.sortKey) || compare(a.id, b.id);
      });
    const layoutBytes = mergePersonal(this.#personalLists().map((p) => p.replica)).layout;
    const layout = layoutBytes === null ? null : decodeLayout(layoutBytes);
    const byText = new Map(rest.map((f) => [uuidText(f.id), f] as const));
    const seq = inSequence(
      rest.map((f) => ({ id: uuidText(f.id), archived: this.#replica(f).list().archived })),
      layout,
    );
    const out = (inbox === undefined ? [] : [inbox]).concat([...seq.shown, ...seq.archived].map((t) => byText.get(t)!));
    return out.map((f) => this.#listOut(f, f === inbox));
  }

  #listOut(f: Followed, inbox: boolean): ListOut {
    const l = this.#replica(f).list();
    const m = this.#replica(f).members.get(toHex(this.identity.userId));
    return { id: uuidText(f.id), name: inbox ? 'Quick List' : l.name, archived: l.archived, inbox, role: m?.role ?? null };
  }

  /** Finds a shown list by id (or a unique start of one) or by name as shown (any case). */
  #findList(ref: string): Followed {
    const shown = this.lists();
    const r = ref.trim().toLowerCase();
    let hits = shown.filter((l) => l.id === r || l.name.toLowerCase() === r);
    if (hits.length === 0 && /^[0-9a-f-]{4,}$/.test(r)) hits = shown.filter((l) => l.id.startsWith(r));
    if (hits.length === 0) throw new AccountError(`no list ${JSON.stringify(ref)}`);
    if (hits.length > 1) throw new AccountError(`${hits.length} lists match ${JSON.stringify(ref)}: give its id`);
    return this.#followed.get(toHex(fromHex(hits[0]!.id.replaceAll('-', ''))))!;
  }

  /** A list's view (1-model.md §1.14): open tasks in order with sub-tasks, then done ones. */
  contents(ref: string): ListContents {
    const f = this.#findList(ref);
    return this.#contents(f);
  }

  /** Every shown list's contents, in list order. */
  everything(): ListContents[] {
    return this.lists().map((l) => this.#contents(this.#followed.get(l.id.replaceAll('-', ''))!));
  }

  #contents(f: Followed): ListContents {
    const r = this.#replica(f);
    const sp = this.#spellings();
    const open = r.listView(sp);
    const done = r.doneTasks(sp);
    const all: TaskView[] = [];
    for (const e of [...open, ...done]) all.push(e.task, ...e.subtasks);
    const inbox = equal(inboxOf(this.identity.seed).listId, f.id);
    return { list: this.#listOut(f, inbox), tasks: open.map(taskOut), done: done.map(taskOut), extensions: extensionsOut(all) };
  }

  // ------------------------------------------------------------ writing

  /** Issues a fresh clock (2.2.2). */
  #issue(): Hlc {
    this.#clock = hlcSend(this.#clock, BigInt(this.#now()));
    return this.#clock;
  }

  /**
   * The encoding a list's ops go in (3-ops.md §3.7): `0x02` once it has a
   * member and every member has `OpsVersion` ≥ 2, else `0x01`.
   */
  #encoding(f: Followed): 1 | 2 {
    const l = this.#replica(f).list();
    if (l.members.length === 0) return 1;
    return l.members.every((m) => (l.opsVersions.get(toHex(m.user)) ?? 0) >= 2) ? 2 : 1;
  }

  #mayEdit(f: Followed): void {
    const m = this.#replica(f).members.get(toHex(this.identity.userId));
    if (m === undefined || m.role === 'Viewer') throw new AccountError('only owners and editors of a list change its tasks');
  }

  /**
   * Seals, signs and appends ops to a list (4.4, 4.7.2), each with a fresh
   * clock and this device's head, then reads the list again so they are
   * confirmed.
   */
  async #write(f: Followed, make: ((hlc: Hlc) => Omit<Op, 'hlc' | 'head'>)[]): Promise<void> {
    const encoding = this.#encoding(f);
    const sealer = memberSealer(this.identity);
    const entries: Uint8Array[] = [];
    for (const m of make) {
      const hlc = this.#issue();
      const h = f.judge.head();
      const op: Op = { ...m(hlc), hlc, head: h === null ? null : { len: BigInt(h.len), hash: h.hash } };
      if (encoding === 1 && !v1Carries(op)) throw new AccountError("this list's encoding can't carry that op");
      entries.push(f.judge.writeOp(sealer, encodeOp(op, encoding)));
    }
    await this.relay.append(f.id, entries, { device: this.#clock.device });
    const judge = await this.#pull(f.judge);
    this.#followed.set(toHex(f.id), { ...f, judge });
    this.#observe(judge);
    if (judge.uploaded.length > 0) throw new AccountError('the relay took the ops but the log does not show them yet');
  }

  /**
   * Adds a task at the end of a list's top-level tasks (2-merge.md
   * §2.6.1: new tasks go last among their siblings). Returns its id.
   */
  async addTask(listRef: string, title: string): Promise<string> {
    const f = this.#findList(listRef);
    this.#mayEdit(f);
    const r = this.#replica(f);
    let last: string | null = null;
    for (const t of r.shownTasks()) {
      if (t.parent === null && (last === null || compareKeys(t.sortKey, last) > 0)) last = t.sortKey;
    }
    const entropy = (random(2)[0]! << 8) | random(2)[1]!;
    const sortKey = keyBetweenJittered(last, null, entropy);
    const id = uuidV4(random(16));
    const fields: FieldWrite[] = [
      { kept: false, key: 0, name: 'Title', value: title },
      { kept: false, key: 2, name: 'SortKey', value: sortKey },
    ];
    await this.#write(f, [() => ({ kind: 2, id, parent: null, fields })]);
    return uuidText(id);
  }

  /** Finds a shown task by id (or a unique start of one) in any shown list. */
  #findTask(ref: string): { f: Followed; task: TaskView } {
    const r = ref.trim().toLowerCase();
    const hits: { f: Followed; task: TaskView }[] = [];
    const sp = this.#spellings();
    for (const f of this.#shown()) {
      for (const t of this.#replica(f).shownTasks(sp)) {
        const text = uuidText(t.id);
        if (text === r || (r.length >= 4 && text.startsWith(r))) hits.push({ f, task: t });
      }
    }
    if (hits.length === 0) throw new AccountError(`no task ${JSON.stringify(ref)}`);
    if (hits.length > 1) throw new AccountError(`${hits.length} tasks start with ${JSON.stringify(ref)}: give more of the id`);
    return hits[0]!;
  }

  /**
   * Completes a task (2-merge.md §2.8.3): a task without a valid rule or
   * date is done, `[State(Done { at })]` with `at` the op's own clock; a
   * repeating one moves to its next date, and its sub-tasks reset and
   * move, one op each. Returns what happened.
   */
  async completeTask(ref: string): Promise<{ id: string; title: string; next: string | null }> {
    const { f, task } = this.#findTask(ref);
    this.#mayEdit(f);
    if (task.state.type !== 'Open') throw new AccountError(`"${task.title}" is closed already`);
    const sub = this.#replica(f)
      .listView(this.#spellings())
      .concat(this.#replica(f).doneTasks(this.#spellings()))
      .find((e) => equal(e.task.id, task.id))?.subtasks ?? [];
    const c = completeTask(task, this.#now(), this.#tz, sub);
    const update = (id: Uint8Array, fields: FieldWrite[]) => () => ({ kind: 3, id, parent: null, fields });
    if (c.finish) {
      await this.#write(f, [
        (hlc) => ({ kind: 3, id: task.id, parent: null, fields: [{ kept: false, key: 3, name: 'State', value: { type: 'Done', at: hlc } }] }),
      ]);
      return { id: uuidText(task.id), title: task.title, next: null };
    }
    const ops = [
      update(task.id, [
        { kept: false, key: 3, name: 'State', value: { type: 'Open' } },
        { kept: false, key: 4, name: 'PlannedFor', value: c.plannedFor },
        { kept: false, key: 7, name: 'Occurrence', value: c.occurrence },
      ]),
    ];
    for (const s of c.subtasks) {
      const fields: FieldWrite[] = [];
      if (s.reset) fields.push({ kept: false, key: 3, name: 'State', value: { type: 'Open' } });
      if (s.plannedFor !== undefined) fields.push({ kept: false, key: 4, name: 'PlannedFor', value: s.plannedFor as When });
      if (s.deadline !== undefined) fields.push({ kept: false, key: 5, name: 'Deadline', value: s.deadline as When });
      ops.push(update(sub[s.index]!.id, fields));
    }
    await this.#write(f, ops);
    return { id: uuidText(task.id), title: task.title, next: c.occurrence };
  }
}

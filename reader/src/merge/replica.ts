/**
 * One list's state: the registers its accepted ops write (2-merge.md
 * §2.3–2.4), and what a reader reads from them (1-model.md).
 *
 * A {@link ListReplica} is one list. Ops are applied with
 * {@link ListReplica.apply} (merge only, any order: the result doesn't
 * depend on it, but for members and share links, which follow log order),
 * or with {@link ListReplica.receive}, which decodes, caps, judges in log
 * order (`judge.ts`) and then applies, as 4-log.md §4.6.7 steps 8–12 do.
 *
 * Browser-safe: no Node APIs.
 */

import { compare, equal, fromHex, toHex } from '../bytes.ts';
import { rawOf, type CborItem } from '../cbor.ts';
import { tagKey, tagName } from '../model/text.ts';
import {
  DEFAULT_ICON,
  KNOWN_COLORS,
  KNOWN_ICONS,
  LIST_KIND,
  documentKindName,
  type Attachment,
  type Bytes,
  type Comment,
  type ContactLinkValue,
  type DeclinedValue,
  type DocumentKindName,
  type Hlc,
  type Member,
  type Party,
  type PersonValue,
  type Profile,
  type Recurrence,
  type Reminder,
  type SavedView,
  type ShareLink,
  type TaskState,
  type When,
} from '../model/types.ts';
import {
  allDayReminderTimeValid,
  attachmentValid,
  commentTextValid,
  documentTitleValid,
  extensionNameValid,
  fileTextValid,
  helperPartReads,
  keysGiveUser,
  profileValid,
  recurrenceValid,
  savedViewOk,
  EXTENSION_LIMITS,
} from '../model/validate.ts';
import { isAppearanceId } from '../model/text.ts';
import { encodeCbor } from '../cbor.ts';
import { decodeOp, idBytes, OpDecodeError, type FieldWrite, type KeptField, type KnownField, type Op, type OpRefusal } from '../ops/op.ts';
import { capHlc, compareHlc } from './hlc.ts';
import { hex, lww, lwwSet, newer, nextSeq, type Reg } from './registers.ts';
import { FIRST_KEY, compareKeys } from './sortkey.ts';
import { readTree, type Standing, type Tree, type TreeTask } from './tree.ts';
import { judgeOp, judgeLimits, type JudgeContext, type NotPermitted } from './judge.ts';

// ---------------------------------------------------------------- records

/** One comment's state (2.4.4): the register, written, deleted. */
export interface CommentState {
  reg?: Reg<Comment>;
  written?: Hlc;
  deleted?: Hlc;
}

/** A task's registers (2.4.1). */
export class TaskRecord {
  readonly id: Bytes;
  /** The earliest create: its clock and the parent it was born under. */
  created: { hlc: Hlc; parent: Bytes | null } | null = null;
  readonly regs = new Map<string, Reg<any>>();
  readonly tags = new Map<string, Reg<{ name: string; on: boolean }>>();
  readonly attachments = new Map<string, Reg<Attachment | null>>();
  readonly comments = new Map<string, CommentState>();
  readonly extensions = new Map<string, Reg<CborItem | null>>();
  /** Fields this reader doesn't know, per `key:idhex`. Keys 4/5 hold zoned times in unknown zones. */
  readonly unknown = new Map<string, Reg<KeptField>>();

  constructor(id: Bytes) {
    this.id = id;
  }

  reg<T>(name: string): Reg<T> | undefined {
    return this.regs.get(name) as Reg<T> | undefined;
  }

  get deleted(): boolean {
    return this.reg<boolean>('Deleted')?.value ?? false;
  }
}

/** A document's registers (2.4.6). */
export class DocumentRecord {
  readonly id: Bytes;
  created: Hlc | null = null;
  readonly regs = new Map<string, Reg<any>>();
  readonly dates = new Map<number, Reg<string | null>>();
  readonly files = new Map<string, Reg<Attachment | null>>();
  readonly tags = new Map<string, Reg<{ name: string; on: boolean }>>();
  readonly links = new Map<string, Reg<boolean>>();
  readonly fileTexts = new Map<string, Reg<string | null>>();
  readonly extensions = new Map<string, Reg<CborItem | null>>();
  readonly unknown = new Map<string, Reg<KeptField>>();

  constructor(id: Bytes) {
    this.id = id;
  }

  reg<T>(name: string): Reg<T> | undefined {
    return this.regs.get(name) as Reg<T> | undefined;
  }
}

/** A record of a kind this reader doesn't know (3-ops.md §3.6), kept per (kind ÷ 2, id bytes). */
export class UnknownRecord {
  readonly kindHalf: number;
  readonly id: CborItem;
  created: { hlc: Hlc; kind: number } | null = null;
  readonly fields = new Map<string, Reg<KeptField>>();

  constructor(kindHalf: number, id: CborItem) {
    this.kindHalf = kindHalf;
    this.id = id;
  }
}

/** A `RecoveryPin` or `KemKey` write, in log order (5-keys.md: the first valid one counts). */
export interface StatementWrite {
  readonly bytes: Bytes;
  readonly author: Party | null;
  readonly hlc: Hlc;
}

// ------------------------------------------------------------------ views

export interface ShownAttachment {
  readonly id: Bytes;
  readonly attachment: Attachment;
  /** The clock of the write that stands: the order they show in. */
  readonly added: Hlc;
}

export interface ShownComment {
  readonly id: Bytes;
  readonly author: Party;
  readonly text: string;
  readonly written: Hlc;
  readonly edited: Hlc | null;
}

/** A task as a reader shows it (1-model.md §1.4, 2-merge.md §2.4.1). */
export interface TaskView {
  readonly id: Bytes;
  readonly title: string;
  readonly notes: string | null;
  readonly sortKey: string;
  readonly state: TaskState;
  /** As shown: a zoned time in a zone this reader doesn't know shows as floating (2.8.5). */
  readonly plannedFor: When | null;
  readonly deadline: When | null;
  /** None if never written or not valid (2.8.1). */
  readonly recurrence: Recurrence | null;
  /** None unless the task has a valid recurrence. */
  readonly occurrence: string | null;
  readonly reminders: readonly Reminder[];
  readonly assignee: Party | null;
  readonly flagged: boolean;
  /** Tag names that are on, spelled as their oldest standing write (2.4.2), by key. */
  readonly tags: readonly string[];
  readonly attachments: readonly ShownAttachment[];
  readonly comments: readonly ShownComment[];
  readonly deleted: boolean;
  readonly deletedWith: readonly Bytes[];
  /** Extension fields that are set, by name. */
  readonly extensions: readonly (readonly [string, CborItem])[];
  readonly createdAt: Hlc;
  readonly lastTouched: Hlc;
  /** The shown parent (a top-level task of this list), or null. */
  readonly parent: Bytes | null;
  /** The sub-task this one hangs on, when linked through one. */
  readonly via: Bytes | null;
}

/** A list's view entry: an open top-level task and every sub-task under it (1-model.md §1.14). */
export interface ListViewEntry {
  readonly task: TaskView;
  readonly subtasks: readonly TaskView[];
}

export interface DocumentView {
  readonly id: Bytes;
  readonly title: string;
  readonly kind: DocumentKindName;
  readonly kindNumber: number;
  readonly notes: string | null;
  readonly sortKey: string;
  /** Known dates only (0 valid until, 1 renews on, 2 cancel by); others are kept, not shown. */
  readonly dates: { readonly validUntil: string | null; readonly renewsOn: string | null; readonly cancelBy: string | null };
  readonly files: readonly (ShownAttachment & { readonly text: string | null })[];
  readonly tags: readonly string[];
  /** Task ids it links. */
  readonly links: readonly Bytes[];
  readonly deleted: boolean;
  readonly extensions: readonly (readonly [string, CborItem])[];
  readonly createdAt: Hlc;
  readonly lastTouched: Hlc;
}

/** A list's own fields as read (1-model.md §1.3). */
export interface ListView {
  readonly id: Bytes;
  readonly created: Hlc | null;
  /** Created, not deleted. */
  readonly live: boolean;
  /** Shown as a list: live, of a kind this reader shows (tasks, vault), and not personal. */
  readonly shown: boolean;
  readonly name: string;
  readonly sortKey: string;
  readonly archived: boolean;
  readonly deleted: boolean;
  readonly personal: boolean;
  readonly kind: number;
  /** As shown: a known icon, else the default. */
  readonly icon: string;
  /** As written (kept and written back unchanged). */
  readonly iconWritten: string | null;
  /** As shown: a known color, else none. */
  readonly color: string | null;
  readonly colorWritten: string | null;
  readonly members: readonly Member[];
  readonly shareLinks: readonly ShareLink[];
  /** Per user (hex), the profile they wrote in this list (none included). */
  readonly profiles: ReadonlyMap<string, Profile | null>;
  /** Per user (hex), the largest `OpsVersion`. */
  readonly opsVersions: ReadonlyMap<string, number>;
  /** Per user (hex), when they sent their helper part. */
  readonly helpSent: ReadonlyMap<string, bigint>;
  readonly helperPart: Bytes | null;
  readonly extensions: readonly (readonly [string, CborItem])[];
  readonly recoveryPins: readonly StatementWrite[];
  readonly kemKeys: readonly StatementWrite[];
}

/** What a personal list holds (1-model.md §1.12), as read from one list. */
export interface PersonalView {
  readonly myProfile: Profile | null;
  readonly allDayReminderTime: number | null;
  readonly layout: Bytes | null;
  /** Per user (hex): keys and profile (an invalid profile reads as none). */
  readonly people: ReadonlyMap<string, PersonValue>;
  readonly forgotten: ReadonlyMap<string, boolean>;
  /** Per task (hex): its Today place; cleared ones left out. */
  readonly todayPlaces: ReadonlyMap<string, string>;
  /** Per view id (hex): live views. */
  readonly views: ReadonlyMap<string, SavedView>;
  readonly deviceOps: ReadonlyMap<string, number>;
  readonly deviceWraps: ReadonlyMap<string, number>;
  /** Per list (hex): its creator, or null for one I left. */
  readonly followed: ReadonlyMap<string, Bytes | null>;
  /** Per secret (hex). */
  readonly contactLinks: ReadonlyMap<string, ContactLinkValue>;
  /** Per list (hex). */
  readonly declined: ReadonlyMap<string, DeclinedValue>;
}

/** Options of {@link ListReplica.apply}. */
export interface ApplyContext {
  /** The hour the relay received the op in: its clock is capped by it first (2.2.4). */
  readonly hour?: number | bigint;
  /** Who signed the op, when known (for `RecoveryPin`/`KemKey` writes). */
  readonly author?: Party;
}

/** The result of {@link ListReplica.receive}. */
export type Received =
  | { readonly accepted: true; readonly op: Op; readonly hlc: Hlc }
  | { readonly accepted: false; readonly reason: 'Decode'; readonly error: OpRefusal }
  | { readonly accepted: false; readonly reason: 'NotPermitted'; readonly why: string; readonly op: Op };

// ---------------------------------------------------------------- replica

/** One list's merged state. */
export class ListReplica {
  readonly listId: Bytes;
  created: Hlc | null = null;
  readonly regs = new Map<string, Reg<any>>();
  /** Per-key list fields: field name → key (hex, or a name) → register. */
  readonly perKey = new Map<string, Map<string, Reg<any>>>();
  /** Largest-version fields: `DeviceWraps`, `DeviceOps`, `OpsVersion`. */
  readonly maxes = new Map<string, Map<string, number>>();
  readonly contactLinks = new Map<string, { reg: Reg<{ name: string; made: string }>; stopped: boolean }>();
  readonly declined = new Map<string, Reg<DeclinedValue>>();
  /** Members and share links, in log order (5-keys.md §5.7). */
  readonly members = new Map<string, Member>();
  readonly shareLinks = new Map<string, ShareLink>();
  readonly recoveryPins: StatementWrite[] = [];
  readonly kemKeys: StatementWrite[] = [];
  readonly listExtensions = new Map<string, Reg<CborItem | null>>();
  readonly listUnknown = new Map<string, Reg<KeptField>>();
  readonly tasks = new Map<string, TaskRecord>();
  readonly documents = new Map<string, DocumentRecord>();
  readonly records = new Map<string, UnknownRecord>();

  constructor(listId: Bytes) {
    this.listId = listId;
  }

  // ---------------------------------------------------------- receiving

  /**
   * Decodes an op's bytes (the opened payload), caps its clock by `hour`,
   * judges it against the state before it, and applies it if accepted.
   * Call it in log order. `ctx.author` is the op's signer.
   */
  receive(bytes: Uint8Array | Op, ctx: JudgeContext & { hour?: number | bigint }): Received {
    let op: Op;
    if (bytes instanceof Uint8Array) {
      try {
        op = decodeOp(bytes);
      } catch (e) {
        if (e instanceof OpDecodeError) return { accepted: false, reason: 'Decode', error: e.refusal };
        throw e;
      }
    } else op = bytes;
    const capped = ctx.hour === undefined ? op : { ...op, hlc: capHlc(op.hlc, ctx.hour) };
    const refused: NotPermitted | null = judgeOp(this, capped, ctx);
    if (refused !== null) return { accepted: false, reason: 'NotPermitted', why: refused.why, op: capped };
    this.apply(capped, { author: ctx.author });
    return { accepted: true, op: capped, hlc: capped.hlc };
  }

  /** The judgements of 2.4.7 that need no signer (limits, `Kind`): null if passed. */
  judgeLimits(op: Op): NotPermitted | null {
    return judgeLimits(this, op);
  }

  /** Merges one op (already accepted). Capped by `ctx.hour` if given. */
  apply(op: Op, ctx: ApplyContext = {}): void {
    const hlc = ctx.hour === undefined ? op.hlc : capHlc(op.hlc, ctx.hour);
    const author = ctx.author ?? null;
    if (op.kind <= 1) {
      if (op.kind === 0) this.created = earliest(this.created, hlc);
      for (const f of op.fields) this.#applyListField(f, hlc, op.kind === 0, author);
    } else if (op.kind <= 3) {
      const t = this.taskRecord(idBytes(op)!, true)!;
      if (op.kind === 2 && (t.created === null || compareHlc(hlc, t.created.hlc) < 0)) {
        t.created = { hlc, parent: op.parent };
      }
      for (const f of op.fields) applyTaskField(t, f, hlc);
    } else if (op.kind <= 5) {
      const d = this.documentRecord(idBytes(op)!, true)!;
      if (op.kind === 4) d.created = earliest(d.created, hlc);
      for (const f of op.fields) applyDocumentField(d, f, hlc);
    } else {
      const id = op.id as CborItem;
      const half = Math.floor(op.kind / 2);
      const k = `${half}:${toHex(rawOf(id))}`;
      let r = this.records.get(k);
      if (r === undefined) this.records.set(k, (r = new UnknownRecord(half, id)));
      if (op.kind % 2 === 0 && (r.created === null || compareHlc(hlc, r.created.hlc) < 0)) {
        r.created = { hlc, kind: op.kind };
      }
      for (const f of op.fields) if (f.kept) lwwSet(r.fields, keptKey(f), f, hlc);
    }
  }

  /** The task record of `id` in this list (made if `make`). */
  taskRecord(id: Bytes, make = false): TaskRecord | undefined {
    const k = toHex(id);
    let t = this.tasks.get(k);
    if (t === undefined && make) this.tasks.set(k, (t = new TaskRecord(id)));
    return t;
  }

  documentRecord(id: Bytes, make = false): DocumentRecord | undefined {
    const k = toHex(id);
    let d = this.documents.get(k);
    if (d === undefined && make) this.documents.set(k, (d = new DocumentRecord(id)));
    return d;
  }

  reg<T>(name: string): Reg<T> | undefined {
    return this.regs.get(name) as Reg<T> | undefined;
  }

  keyed<T>(name: string): Map<string, Reg<T>> {
    let m = this.perKey.get(name);
    if (m === undefined) this.perKey.set(name, (m = new Map()));
    return m as Map<string, Reg<T>>;
  }

  max(name: string): Map<string, number> {
    let m = this.maxes.get(name);
    if (m === undefined) this.maxes.set(name, (m = new Map()));
    return m;
  }

  #applyListField(f: FieldWrite, hlc: Hlc, isCreate: boolean, author: Party | null): void {
    if (f.kept) {
      lwwSet(this.listUnknown, keptKey(f), f, hlc);
      return;
    }
    const set = (value: unknown): void => void this.regs.set(f.name, lww(this.reg(f.name), value, hlc));
    const v = f.value;
    switch (f.name) {
      case 'Name':
      case 'SortKey':
      case 'Archived':
      case 'Deleted':
      case 'Personal':
      case 'Layout':
        return set(v);
      case 'Icon':
        if (isAppearanceId(v)) set(v);
        return;
      case 'Color':
        if (v === null || isAppearanceId(v)) set(v);
        return;
      case 'MyProfile':
        if (profileValid(v)) set(v);
        return;
      case 'AllDayReminderTime':
        if (v === null || allDayReminderTimeValid(v)) set(v);
        return;
      case 'HelperPart':
        if (helperPartReads(v)) set(v);
        return;
      case 'Kind':
        // Only the create op says what a list holds (2.4.5).
        if (isCreate) set(v);
        return;
      case 'Profile':
        lwwSet(this.keyed('Profile'), toHex(f.id), v !== null && !profileValid(v) ? null : v, hlc);
        return;
      case 'Person':
        if (keysGiveUser((v as PersonValue).keys, f.id)) lwwSet(this.keyed('Person'), toHex(f.id), v, hlc);
        return;
      case 'View':
        if (v === null || savedViewOk(v)) lwwSet(this.keyed('View'), toHex(f.id), v, hlc);
        return;
      case 'Followed':
      case 'Forgotten':
      case 'TodayPlace':
      case 'HelpSent':
        lwwSet(this.keyed(f.name), toHex(f.id), v, hlc);
        return;
      case 'Extension':
        applyExtension(this.listExtensions, f, hlc);
        return;
      case 'DeviceWraps':
      case 'DeviceOps':
      case 'OpsVersion': {
        const m = this.max(f.name);
        const k = toHex(f.id);
        m.set(k, Math.max(m.get(k) ?? 0, v));
        return;
      }
      case 'ContactLink': {
        const k = toHex(f.id);
        const c = this.contactLinks.get(k);
        const value = { name: (v as ContactLinkValue).name, made: (v as ContactLinkValue).made };
        this.contactLinks.set(k, { reg: lww(c?.reg, value, hlc), stopped: (c?.stopped ?? false) || v.stopped });
        return;
      }
      case 'Declined': {
        const k = toHex(f.id);
        const d = this.declined.get(k);
        if (d === undefined || compareHlc(hlc, d.hlc) > 0) this.declined.set(k, { value: v, hlc, seq: nextSeq() });
        return;
      }
      case 'Member': {
        const k = toHex(f.id);
        if (v === null) this.members.delete(k);
        else this.members.set(k, v);
        return;
      }
      case 'ShareLink': {
        const k = toHex(f.id);
        const old = this.shareLinks.get(k);
        if (v === null) {
          // 1-model.md §1.3: a share link written as none removes its record.
          this.shareLinks.delete(k);
          return;
        }
        if (old === undefined) this.shareLinks.set(k, v);
        else this.shareLinks.set(k, { ...old, label: v.label, revoked: old.revoked || v.revoked });
        return;
      }
      case 'RecoveryPin':
        this.recoveryPins.push({ bytes: v, author, hlc });
        return;
      case 'KemKey':
        this.kemKeys.push({ bytes: v, author, hlc });
        return;
    }
  }

  // ------------------------------------------------------------ reading

  /** The list's kind: from its create op, 0 if never written. */
  get kind(): number {
    return this.reg<number>('Kind')?.value ?? LIST_KIND.Tasks;
  }

  get personal(): boolean {
    return this.reg<boolean>('Personal')?.value ?? false;
  }

  /** Created and not deleted. */
  get live(): boolean {
    return this.created !== null && !(this.reg<boolean>('Deleted')?.value ?? false);
  }

  /** Whether tasks of this list are shown (2.3.1): live, holds tasks, not personal. */
  get showsTasks(): boolean {
    return this.live && this.kind === LIST_KIND.Tasks && !this.personal;
  }

  /** The list's own fields. */
  list(): ListView {
    const icon = this.reg<string>('Icon')?.value ?? null;
    const color = this.reg<string | null>('Color')?.value ?? null;
    const kind = this.kind;
    return {
      id: this.listId,
      created: this.created,
      live: this.live,
      shown: this.live && (kind === LIST_KIND.Tasks || kind === LIST_KIND.Vault) && !this.personal,
      name: this.reg<string>('Name')?.value ?? '',
      sortKey: this.reg<string>('SortKey')?.value ?? FIRST_KEY,
      archived: this.reg<boolean>('Archived')?.value ?? false,
      deleted: this.reg<boolean>('Deleted')?.value ?? false,
      personal: this.personal,
      kind,
      icon: icon !== null && (KNOWN_ICONS as readonly string[]).includes(icon) ? icon : DEFAULT_ICON,
      iconWritten: icon,
      color: color !== null && (KNOWN_COLORS as readonly string[]).includes(color) ? color : null,
      colorWritten: color,
      members: [...this.members.values()],
      shareLinks: [...this.shareLinks.values()],
      profiles: values(this.keyed<Profile | null>('Profile')),
      opsVersions: new Map(this.max('OpsVersion')),
      helpSent: values(this.keyed<bigint>('HelpSent')),
      helperPart: this.reg<Bytes>('HelperPart')?.value ?? null,
      extensions: liveExtensions(this.listExtensions),
      recoveryPins: this.recoveryPins,
      kemKeys: this.kemKeys,
    };
  }

  /**
   * The personal-list fields as written in this list. Only read them from
   * a list that is my personal list (1-model.md §1.12: `Personal` true
   * and created by me); several personal lists merge with
   * {@link mergePersonal}.
   */
  personalFields(): PersonalView {
    const people = new Map<string, PersonValue>();
    for (const [k, r] of this.keyed<PersonValue>('Person')) {
      const p = r.value;
      people.set(k, { keys: p.keys, profile: p.profile !== null && profileValid(p.profile) ? p.profile : null });
    }
    const contactLinks = new Map<string, ContactLinkValue>();
    for (const [k, c] of this.contactLinks) contactLinks.set(k, { ...c.reg.value, stopped: c.stopped });
    return {
      myProfile: this.reg<Profile>('MyProfile')?.value ?? null,
      allDayReminderTime: this.reg<number | null>('AllDayReminderTime')?.value ?? null,
      layout: this.reg<Bytes>('Layout')?.value ?? null,
      people,
      forgotten: values(this.keyed<boolean>('Forgotten')),
      todayPlaces: liveValues(this.keyed<string | null>('TodayPlace')),
      views: liveValues(this.keyed<SavedView | null>('View')),
      deviceOps: new Map(this.max('DeviceOps')),
      deviceWraps: new Map(this.max('DeviceWraps')),
      followed: values(this.keyed<Bytes | null>('Followed')),
      contactLinks,
      declined: values(this.declined),
    };
  }

  /** The reading rule over every created task of this list (2.5.2). */
  tree(): Tree {
    const tasks: TreeTask[] = [];
    for (const t of this.tasks.values()) {
      if (t.created === null) continue;
      const p = t.reg<Bytes | null>('Parent');
      tasks.push({
        id: t.id,
        deleted: t.deleted,
        link: p !== undefined ? { target: p.value, age: p.hlc, born: false } : { target: t.created.parent, age: t.created.hlc, born: true },
        deletedWith: t.reg<Bytes[]>('DeletedWith')?.value ?? [],
        sortKey: t.reg<string>('SortKey')?.value ?? FIRST_KEY,
      });
    }
    return readTree(tasks);
  }

  /** Tag spellings over the tasks shown in this list: tag key → spelling (2.4.2). */
  tagSpellings(): Map<string, { name: string; hlc: Hlc }> {
    const out = new Map<string, { name: string; hlc: Hlc }>();
    if (!this.showsTasks) return out;
    const tree = this.tree();
    for (const t of this.tasks.values()) {
      if (t.created === null || tree.standing.get(toHex(t.id))?.type === 'gone') continue;
      addSpellings(out, t.tags);
    }
    return out;
  }

  /**
   * Every task this list shows, sorted by id. `spellings` (from
   * {@link tagSpellingsOf} over every list the reader shows) spells tags;
   * by default only this list's tasks count.
   */
  shownTasks(spellings?: ReadonlyMap<string, { name: string }>): TaskView[] {
    if (!this.showsTasks) return [];
    const tree = this.tree();
    const sp = spellings ?? this.tagSpellings();
    const out: TaskView[] = [];
    for (const t of this.tasks.values()) {
      if (t.created === null) continue;
      const s = tree.standing.get(toHex(t.id))!;
      if (s.type === 'gone') continue;
      out.push(taskView(t, s, sp));
    }
    return out.sort((a, b) => compare(a.id, b.id));
  }

  /** One task as shown, or null if this list doesn't show it. */
  task(id: Bytes, spellings?: ReadonlyMap<string, { name: string }>): TaskView | null {
    return this.shownTasks(spellings).find((t) => equal(t.id, id)) ?? null;
  }

  /**
   * The list's view (1-model.md §1.14): its open top-level tasks in order
   * (sort key, then id), each with all its sub-tasks in rule 5 order.
   */
  listView(spellings?: ReadonlyMap<string, { name: string }>): ListViewEntry[] {
    const { top, under } = this.#shownTree(spellings);
    return top
      .filter((t) => t.state.type === 'Open')
      .map((task) => ({ task, subtasks: under.get(toHex(task.id)) ?? [] }));
  }

  /**
   * A list's done tasks (1-model.md §1.6): its closed top-level tasks,
   * newest first by the clock in their state; equal clocks by id, larger
   * first. Each with its sub-tasks.
   */
  doneTasks(spellings?: ReadonlyMap<string, { name: string }>): ListViewEntry[] {
    const { top, under } = this.#shownTree(spellings);
    const closedAt = (t: TaskView): Hlc => (t.state as { at: Hlc }).at;
    return top
      .filter((t) => t.state.type !== 'Open')
      .sort((a, b) => compareHlc(closedAt(b), closedAt(a)) || compare(b.id, a.id))
      .map((task) => ({ task, subtasks: under.get(toHex(task.id)) ?? [] }));
  }

  #shownTree(spellings?: ReadonlyMap<string, { name: string }>): { top: TaskView[]; under: Map<string, TaskView[]> } {
    const tasks = this.shownTasks(spellings);
    const byId = new Map(tasks.map((t) => [toHex(t.id), t] as const));
    const tree = this.tree();
    const top = tasks
      .filter((t) => t.parent === null)
      .sort((a, b) => compareKeys(a.sortKey, b.sortKey) || compare(a.id, b.id));
    const under = new Map<string, TaskView[]>();
    for (const [parent, ks] of tree.children) under.set(parent, ks.map((k) => byId.get(k)!).filter(Boolean));
    return { top, under };
  }

  /** Tasks whose link the loop rule ignores (2.5.2 rule 2), sorted by id. */
  ignoredLinks(): Bytes[] {
    return [...this.tree().ignored].sort().map(fromHex);
  }

  /** The documents a live vault shows, by sort key then id (1-model.md §1.11). */
  shownDocuments(): DocumentView[] {
    if (!this.live || this.kind !== LIST_KIND.Vault) return [];
    const out: DocumentView[] = [];
    for (const d of this.documents.values()) {
      if (d.created === null || (d.reg<boolean>('Deleted')?.value ?? false)) continue;
      out.push(documentView(d));
    }
    return out.sort((a, b) => compareKeys(a.sortKey, b.sortKey) || compare(a.id, b.id));
  }

  /** One document's fields (shown or not), or null if it has no record. */
  document(id: Bytes): DocumentView | null {
    const d = this.documents.get(toHex(id));
    return d === undefined || d.created === null ? null : documentView(d);
  }

  /** The live extension fields of a task, document or (no id) the list, by name. */
  extensionsOf(kind: 'list' | 'task' | 'document', id?: Bytes): Map<string, Reg<CborItem | null>> {
    if (kind === 'list') return this.listExtensions;
    const rec = kind === 'task' ? this.taskRecord(id!) : this.documentRecord(id!);
    return rec?.extensions ?? new Map();
  }
}

// ---------------------------------------------------------------- helpers

function earliest(a: Hlc | null, b: Hlc): Hlc {
  return a === null || compareHlc(b, a) < 0 ? b : a;
}

/** The register key of a kept field: its key and its id's bytes. */
export function keptKey(f: KeptField): string {
  return `${f.key}:${f.id === null ? '' : toHex(rawOf(f.id))}`;
}

function values<T>(m: Map<string, Reg<T>>): Map<string, T> {
  return new Map([...m].map(([k, r]) => [k, r.value] as const));
}

function liveValues<T>(m: Map<string, Reg<T | null>>): Map<string, T> {
  const out = new Map<string, T>();
  for (const [k, r] of m) if (r.value !== null) out.set(k, r.value);
  return out;
}

function liveExtensions(m: Map<string, Reg<CborItem | null>>): (readonly [string, CborItem])[] {
  const out: [string, CborItem][] = [];
  for (const [k, r] of m) if (r.value !== null) out.push([k, r.value]);
  return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}

/** Merges an extension write: a bad name or a value over 4096 bytes is ignored (2.4.1). */
function applyExtension(m: Map<string, Reg<CborItem | null>>, f: KnownField, hlc: Hlc): void {
  const name = f.id as string;
  if (!extensionNameValid(name)) return;
  const v = f.value as CborItem | null;
  if (v !== null && encodeCbor(v).length > EXTENSION_LIMITS.valueBytes) return;
  lwwSet(m, name, v, hlc);
}

function applyTag(m: Map<string, Reg<{ name: string; on: boolean }>>, name: string, on: boolean, hlc: Hlc): void {
  if (tagName(name) !== name) return; // not in its stored form: ignored
  lwwSet(m, tagKey(name), { name, on }, hlc);
}

function applyTaskField(t: TaskRecord, f: FieldWrite, hlc: Hlc): void {
  if (f.kept) {
    lwwSet(t.unknown, keptKey(f), f, hlc);
    return;
  }
  const v = f.value;
  switch (f.name) {
    case 'Attachment':
      if (v === null || attachmentValid(v)) lwwSet(t.attachments, toHex(f.id), v, hlc);
      return;
    case 'Tag':
      applyTag(t.tags, f.id, v, hlc);
      return;
    case 'Comment': {
      const k = toHex(f.id);
      const c = t.comments.get(k) ?? {};
      if (v === null) {
        if (c.deleted === undefined || compareHlc(hlc, c.deleted) > 0) c.deleted = hlc;
      } else {
        if (!commentTextValid((v as Comment).text)) return; // `Comment::is_valid`
        c.reg = lww(c.reg, v, hlc);
        if (c.written === undefined || compareHlc(hlc, c.written) < 0) c.written = hlc;
      }
      t.comments.set(k, c);
      return;
    }
    case 'Extension':
      applyExtension(t.extensions, f, hlc);
      return;
    default:
      t.regs.set(f.name, lww(t.regs.get(f.name), v, hlc));
  }
}

function applyDocumentField(d: DocumentRecord, f: FieldWrite, hlc: Hlc): void {
  if (f.kept) {
    lwwSet(d.unknown, keptKey(f), f, hlc);
    return;
  }
  const v = f.value;
  switch (f.name) {
    case 'Title':
      if (documentTitleValid(v)) d.regs.set('Title', lww(d.reg('Title'), v, hlc));
      return;
    case 'Date':
      lwwSet(d.dates, f.id as number, v, hlc);
      return;
    case 'File':
      if (v === null || attachmentValid(v)) lwwSet(d.files, toHex(f.id), v, hlc);
      return;
    case 'Tag':
      applyTag(d.tags, f.id, v, hlc);
      return;
    case 'Link':
      lwwSet(d.links, toHex(f.id), v, hlc);
      return;
    case 'FileText':
      if (v === null || fileTextValid(v)) lwwSet(d.fileTexts, toHex(f.id), v, hlc);
      return;
    case 'Extension':
      applyExtension(d.extensions, f, hlc);
      return;
    default:
      d.regs.set(f.name, lww(d.regs.get(f.name), v, hlc));
  }
}

function addSpellings(
  out: Map<string, { name: string; hlc: Hlc }>,
  tags: Map<string, Reg<{ name: string; on: boolean }>>,
): void {
  for (const [k, r] of tags) {
    if (!r.value.on) continue;
    const cur = out.get(k);
    const c = cur === undefined ? -1 : compareHlc(r.hlc, cur.hlc);
    if (cur === undefined || c < 0 || (c === 0 && compare(utf8Of(r.value.name), utf8Of(cur.name)) < 0)) {
      out.set(k, { name: r.value.name, hlc: r.hlc });
    }
  }
}

const enc = new TextEncoder();
function utf8Of(s: string): Uint8Array {
  return enc.encode(s);
}

/**
 * Tag spellings over every list a reader shows (2.4.2): per key, the
 * oldest standing write; equal clocks to the smaller spelling.
 */
export function tagSpellingsOf(replicas: Iterable<ListReplica>): Map<string, { name: string; hlc: Hlc }> {
  const out = new Map<string, { name: string; hlc: Hlc }>();
  for (const r of replicas) {
    for (const [k, s] of r.tagSpellings()) {
      const cur = out.get(k);
      const c = cur === undefined ? -1 : compareHlc(s.hlc, cur.hlc);
      if (cur === undefined || c < 0 || (c === 0 && compare(utf8Of(s.name), utf8Of(cur.name)) < 0)) out.set(k, s);
    }
  }
  return out;
}

function lastTouchedOf(t: TaskRecord): Hlc {
  let last = t.created!.hlc;
  const see = (h: Hlc | undefined): void => {
    if (h !== undefined && compareHlc(h, last) > 0) last = h;
  };
  for (const r of t.regs.values()) see(r.hlc);
  for (const r of t.tags.values()) see(r.hlc);
  for (const r of t.attachments.values()) see(r.hlc);
  for (const c of t.comments.values()) {
    see(c.reg?.hlc);
    see(c.written);
    see(c.deleted);
  }
  return last;
}

/** A `PlannedFor`/`Deadline` as shown: the newer of the known register and a kept unknown-zone write. */
function whenOf(t: TaskRecord, name: 'PlannedFor' | 'Deadline', key: number): When | null {
  const known = t.reg<When | null>(name);
  const kept = t.unknown.get(`${key}:`);
  if (kept !== undefined && newer(kept, known)) {
    // 2.8.5: shown as a floating time, the same wall-clock time on the device.
    const v = kept.value.value;
    if (v.type === 'array' && v.items[0]?.type === 'int' && v.items[0].value === 2n && v.items[1]?.type === 'text') {
      return { type: 'Floating', at: v.items[1].value };
    }
    return known?.value ?? null;
  }
  return known?.value ?? null;
}

function shownAttachments(m: Map<string, Reg<Attachment | null>>): ShownAttachment[] {
  const out: ShownAttachment[] = [];
  for (const [k, r] of m) if (r.value !== null) out.push({ id: fromHex(k), attachment: r.value, added: r.hlc });
  return out.sort((a, b) => compareHlc(a.added, b.added) || compare(a.id, b.id));
}

function shownTags(
  m: Map<string, Reg<{ name: string; on: boolean }>>,
  spellings: ReadonlyMap<string, { name: string }> | null,
): string[] {
  const out: [string, string][] = [];
  for (const [k, r] of m) if (r.value.on) out.push([k, spellings?.get(k)?.name ?? r.value.name]);
  return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).map(([, n]) => n);
}

function taskView(t: TaskRecord, s: Standing, spellings: ReadonlyMap<string, { name: string }>): TaskView {
  const rec = t.reg<Recurrence | null>('Recurrence')?.value ?? null;
  const recurrence = rec !== null && recurrenceValid(rec) ? rec : null;
  const comments: ShownComment[] = [];
  for (const [k, c] of t.comments) {
    if (c.reg === undefined || c.deleted !== undefined || c.written === undefined) continue;
    comments.push({
      id: fromHex(k),
      author: c.reg.value.author,
      text: c.reg.value.text,
      written: c.written,
      edited: compareHlc(c.reg.hlc, c.written) > 0 ? c.reg.hlc : null,
    });
  }
  comments.sort((a, b) => compareHlc(a.written, b.written) || compare(a.id, b.id));
  return {
    id: t.id,
    title: t.reg<string>('Title')?.value ?? '',
    notes: t.reg<string | null>('Notes')?.value ?? null,
    sortKey: t.reg<string>('SortKey')?.value ?? FIRST_KEY,
    state: t.reg<TaskState>('State')?.value ?? { type: 'Open' },
    plannedFor: whenOf(t, 'PlannedFor', 4),
    deadline: whenOf(t, 'Deadline', 5),
    recurrence,
    occurrence: recurrence === null ? null : (t.reg<string | null>('Occurrence')?.value ?? null),
    reminders: t.reg<Reminder[]>('Reminders')?.value ?? [],
    assignee: t.reg<Party | null>('Assignee')?.value ?? null,
    flagged: t.reg<boolean>('Flagged')?.value ?? false,
    tags: shownTags(t.tags, spellings),
    attachments: shownAttachments(t.attachments),
    comments,
    deleted: t.deleted,
    deletedWith: t.reg<Bytes[]>('DeletedWith')?.value ?? [],
    extensions: liveExtensions(t.extensions),
    createdAt: t.created!.hlc,
    lastTouched: lastTouchedOf(t),
    parent: s.type === 'under' ? fromHex(s.parent) : null,
    via: s.type === 'under' && s.via !== null ? fromHex(s.via) : null,
  };
}

function documentView(d: DocumentRecord): DocumentView {
  const kindNumber = d.reg<number>('Kind')?.value ?? 7;
  const date = (which: number): string | null => d.dates.get(which)?.value ?? null;
  const texts = d.fileTexts;
  let last = d.created!;
  const see = (h: Hlc): void => {
    if (compareHlc(h, last) > 0) last = h;
  };
  for (const m of [d.regs, d.dates, d.files, d.tags, d.links] as Map<unknown, Reg<unknown>>[]) {
    for (const r of m.values()) see(r.hlc);
  }
  const links: Bytes[] = [];
  for (const [k, r] of d.links) if (r.value) links.push(fromHex(k));
  return {
    id: d.id,
    title: d.reg<string>('Title')?.value ?? '',
    kind: documentKindName(kindNumber),
    kindNumber,
    notes: d.reg<string | null>('Notes')?.value ?? null,
    sortKey: d.reg<string>('SortKey')?.value ?? FIRST_KEY,
    dates: { validUntil: date(0), renewsOn: date(1), cancelBy: date(2) },
    files: shownAttachments(d.files).map((a) => ({ ...a, text: texts.get(toHex(a.id))?.value ?? null })),
    tags: shownTags(d.tags, null),
    links: links.sort(compare),
    deleted: d.reg<boolean>('Deleted')?.value ?? false,
    extensions: liveExtensions(d.extensions),
    createdAt: d.created!,
    lastTouched: last,
  };
}

/**
 * Several personal lists read as one (2.4.5): per key the strictly newer
 * clock wins, on equal clocks the list with the smaller id; contact
 * links as in their own rule (newest name, `stopped` ORed); device
 * versions the largest.
 */
export function mergePersonal(lists: readonly ListReplica[]): PersonalView {
  const sorted = [...lists].sort((a, b) => compare(a.listId, b.listId));
  const pickReg = <T>(regs: (Reg<T> | undefined)[]): Reg<T> | undefined => {
    let best: Reg<T> | undefined;
    for (const r of regs) if (r !== undefined && (best === undefined || compareHlc(r.hlc, best.hlc) > 0)) best = r;
    return best;
  };
  const pickKeyed = <T>(name: string): Map<string, Reg<T>> => {
    const out = new Map<string, Reg<T>>();
    for (const l of sorted) {
      for (const [k, r] of l.keyed<T>(name)) {
        const cur = out.get(k);
        if (cur === undefined || compareHlc(r.hlc, cur.hlc) > 0) out.set(k, r);
      }
    }
    return out;
  };
  const merged = new ListReplica(sorted[0]?.listId ?? new Uint8Array(16));
  for (const name of ['MyProfile', 'AllDayReminderTime', 'Layout']) {
    const r = pickReg(sorted.map((l) => l.reg(name)));
    if (r !== undefined) merged.regs.set(name, r);
  }
  for (const name of ['Person', 'Forgotten', 'TodayPlace', 'View', 'Followed']) merged.perKey.set(name, pickKeyed(name));
  const declined = new Map<string, Reg<DeclinedValue>>();
  for (const l of sorted) {
    for (const [k, r] of l.declined) {
      const cur = declined.get(k);
      if (cur === undefined || compareHlc(r.hlc, cur.hlc) > 0) declined.set(k, r);
    }
  }
  for (const [k, r] of declined) merged.declined.set(k, r);
  for (const l of sorted) {
    for (const [k, c] of l.contactLinks) {
      const cur = merged.contactLinks.get(k);
      merged.contactLinks.set(
        k,
        cur === undefined ? c : { reg: compareHlc(c.reg.hlc, cur.reg.hlc) >= 0 ? c.reg : cur.reg, stopped: c.stopped || cur.stopped },
      );
    }
    for (const name of ['DeviceOps', 'DeviceWraps']) {
      const m = merged.max(name);
      for (const [k, v] of l.max(name)) m.set(k, Math.max(m.get(k) ?? 0, v));
    }
  }
  return merged.personalFields();
}

export { hex };

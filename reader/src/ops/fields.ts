/**
 * The field tables of 3-ops.md §3.4: each record family's fields, by key
 * (the `0x02` key and the `0x01` variant index), with their id and value
 * shapes.
 *
 * Browser-safe: no Node APIs.
 */

import type { CborItem } from '../cbor.ts';
import type {
  Attachment,
  Bytes,
  Comment,
  ContactLinkValue,
  DeclinedValue,
  Member,
  PersonValue,
  Profile,
  Recurrence,
  Reminder,
  Party,
  SavedView,
  ShareLink,
  TaskState,
  When,
} from '../model/types.ts';
import { anyItem, blob, cborBytes, bool, option, text, u16, u32, u64, u8, uuid, v2Only, vec, type Codec } from './codec.ts';
import * as s from './shapes.ts';

/**
 * One field of a table. `v1` false: a writer MUST NOT write it in `0x01`
 * (3.7); the reference reads it there anyway, laid out as `v1Value` (or
 * `value`) says (3-ops.md §3.5 "What the reference reads anyway").
 */
export interface FieldSpec {
  readonly key: number;
  readonly name: string;
  readonly id?: Codec<any>;
  readonly value: Codec<any>;
  readonly v1: boolean;
  /** The value's `0x01` layout, where it differs from `value`'s. */
  readonly v1Value?: Codec<any>;
}

function f(key: number, name: string, value: Codec<any>, id?: Codec<any>, v1 = true, v1Value?: Codec<any>): FieldSpec {
  const spec: FieldSpec = id === undefined ? { key, name, value, v1 } : { key, name, id, value, v1 };
  return v1Value === undefined ? spec : { ...spec, v1Value };
}

/** `Extension { name, value }`: in `0x01`, `name: String, value: Option<bytes>`. */
const extension = (key: number): FieldSpec => f(key, 'Extension', v2Only(option(anyItem)), text, false, option(cborBytes));

/** `TaskField`, kinds 2 and 3. */
export const TASK_FIELDS: readonly FieldSpec[] = [
  f(0, 'Title', text),
  f(1, 'Notes', option(text)),
  f(2, 'SortKey', s.frac),
  f(3, 'State', s.state),
  f(4, 'PlannedFor', option(s.when)),
  f(5, 'Deadline', option(s.when)),
  f(6, 'Recurrence', option(s.recurrence)),
  f(7, 'Occurrence', option(s.date)),
  f(8, 'Reminders', vec(s.reminder)),
  f(9, 'Assignee', option(s.party)),
  f(10, 'Deleted', bool),
  f(11, 'Parent', option(uuid)),
  f(12, 'DeletedWith', vec(uuid)),
  f(13, 'Attachment', option(s.attachment), uuid),
  f(14, 'Tag', bool, text),
  f(15, 'Flagged', bool),
  f(16, 'Comment', option(s.comment), uuid),
  extension(17),
];

/** `ListField`, kinds 0 and 1. */
export const LIST_FIELDS: readonly FieldSpec[] = [
  f(0, 'Name', text),
  f(1, 'SortKey', s.frac),
  f(2, 'Archived', bool),
  f(3, 'Deleted', bool),
  f(4, 'Member', option(s.member), s.userId),
  f(5, 'ShareLink', option(s.shareLink), uuid),
  f(6, 'Personal', bool),
  f(7, 'Followed', option(s.userId), uuid),
  f(8, 'Layout', blob),
  f(9, 'Profile', option(s.profile), s.userId),
  f(10, 'MyProfile', s.profile),
  f(11, 'Icon', text),
  f(12, 'Color', option(text)),
  f(13, 'ContactLink', s.contactLink, s.b16),
  f(14, 'Declined', s.declined, uuid),
  f(15, 'RecoveryPin', blob),
  f(16, 'KemKey', blob),
  f(17, 'DeviceWraps', u8, uuid),
  f(18, 'AllDayReminderTime', option(u16)),
  f(19, 'Person', s.person, s.userId),
  f(20, 'Forgotten', bool, s.userId),
  f(21, 'TodayPlace', option(s.frac), uuid),
  extension(22),
  f(23, 'OpsVersion', u8, s.userId),
  f(24, 'DeviceOps', u8, uuid),
  f(25, 'Kind', u32, undefined, false),
  f(26, 'View', option(s.savedView), uuid, false),
  f(27, 'HelperPart', blob),
  f(28, 'HelpSent', u64, s.userId),
];

/** `DocumentField`, kinds 4 and 5 (`0x02` only). */
export const DOCUMENT_FIELDS: readonly FieldSpec[] = [
  f(0, 'Title', text, undefined, false),
  f(1, 'Kind', u8, undefined, false),
  f(2, 'Notes', option(text), undefined, false),
  f(3, 'SortKey', s.frac, undefined, false),
  f(4, 'Date', option(s.date), u8, false),
  f(5, 'File', option(s.attachment), uuid, false),
  f(6, 'Tag', bool, text, false),
  f(7, 'Link', bool, uuid, false),
  f(8, 'Deleted', bool, undefined, false),
  extension(9),
  f(10, 'FileText', option(text), uuid, false),
];

for (const table of [TASK_FIELDS, LIST_FIELDS, DOCUMENT_FIELDS]) {
  table.forEach((spec, n) => {
    if (spec.key !== n) throw new Error(`field table out of order at ${spec.name}`);
  });
}

/** Which table an op kind's fields come from (null: a record kind this reader doesn't know). */
export function fieldsOfKind(kind: number): readonly FieldSpec[] | null {
  if (kind === 0 || kind === 1) return LIST_FIELDS;
  if (kind === 2 || kind === 3) return TASK_FIELDS;
  if (kind === 4 || kind === 5) return DOCUMENT_FIELDS;
  return null;
}

/** The highest kind this reader knows. */
export const HIGHEST_KIND = 5;

/** Value types of the task fields, by name, for readers of {@link KnownField}. */
export interface TaskFieldTypes {
  Title: string;
  Notes: string | null;
  SortKey: string;
  State: TaskState;
  PlannedFor: When | null;
  Deadline: When | null;
  Recurrence: Recurrence | null;
  Occurrence: string | null;
  Reminders: Reminder[];
  Assignee: Party | null;
  Deleted: boolean;
  Parent: Bytes | null;
  DeletedWith: Bytes[];
  Attachment: Attachment | null;
  Tag: boolean;
  Flagged: boolean;
  Comment: Comment | null;
  Extension: CborItem | null;
}

/** Value types of the list fields, by name. */
export interface ListFieldTypes {
  Name: string;
  SortKey: string;
  Archived: boolean;
  Deleted: boolean;
  Member: Member | null;
  ShareLink: ShareLink | null;
  Personal: boolean;
  Followed: Bytes | null;
  Layout: Bytes;
  Profile: Profile | null;
  MyProfile: Profile;
  Icon: string;
  Color: string | null;
  ContactLink: ContactLinkValue;
  Declined: DeclinedValue;
  RecoveryPin: Bytes;
  KemKey: Bytes;
  DeviceWraps: number;
  AllDayReminderTime: number | null;
  Person: PersonValue;
  Forgotten: boolean;
  TodayPlace: string | null;
  Extension: CborItem | null;
  OpsVersion: number;
  DeviceOps: number;
  Kind: number;
  View: SavedView | null;
  HelperPart: Bytes;
  HelpSent: bigint;
}

/** Value types of the document fields, by name. */
export interface DocumentFieldTypes {
  Title: string;
  Kind: number;
  Notes: string | null;
  SortKey: string;
  Date: string | null;
  File: Attachment | null;
  Tag: boolean;
  Link: boolean;
  Deleted: boolean;
  Extension: CborItem | null;
  FileText: string | null;
}

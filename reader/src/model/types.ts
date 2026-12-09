/**
 * The data model's value types (1-model.md), as this reader holds them.
 *
 * Byte strings are `Uint8Array`. Ids are their raw bytes (16 for UUIDs,
 * 32 for a `UserId`). Dates and times are kept as the canonical text the
 * ops carry (`"2026-11-28"`, `"2026-11-28T08:00:00"`); see
 * `src/merge/calendar.ts` for arithmetic on them. A `u64` is a `bigint`.
 *
 * Browser-safe: no Node APIs.
 */

import type { CborItem } from '../cbor.ts';

export type Bytes = Uint8Array;

/** A hybrid logical clock (2-merge.md §2.2). */
export interface Hlc {
  readonly wallMs: bigint;
  readonly counter: number;
  readonly device: Bytes;
}

/** The sealing device's head of the log (3-ops.md §3.2). */
export interface Head {
  readonly len: bigint;
  readonly hash: Bytes;
}

/** 1-model.md §1.1. */
export type When =
  | { readonly type: 'Date'; readonly date: string }
  | { readonly type: 'Floating'; readonly at: string }
  | { readonly type: 'Zoned'; readonly at: string; readonly tz: string };

/** 1-model.md §1.4.1. */
export type TaskState =
  | { readonly type: 'Open' }
  | { readonly type: 'Done'; readonly at: Hlc }
  | { readonly type: 'LetGo'; readonly at: Hlc };

export const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] as const;
export type Weekday = (typeof WEEKDAYS)[number];

export type MonthDay =
  | { readonly type: 'Day'; readonly n: number }
  | { readonly type: 'Last' }
  | { readonly type: 'Nth'; readonly n: number; readonly weekday: Weekday };

export type Rule =
  | { readonly type: 'Daily'; readonly interval: number }
  | { readonly type: 'Weekly'; readonly interval: number; readonly weekdays: readonly Weekday[] }
  | { readonly type: 'Monthly'; readonly interval: number; readonly day: MonthDay }
  | { readonly type: 'Yearly'; readonly interval: number; readonly month: number; readonly day: MonthDay };

export type Anchor = 'FromSchedule' | 'FromCompletion';
export type OnMissed = 'SkipToNext';
export type Ends = { readonly type: 'Until'; readonly date: string } | { readonly type: 'Count'; readonly n: number };

/** 1-model.md §1.4.2, 2-merge.md §2.8.1. */
export interface Recurrence {
  readonly rule: Rule;
  readonly start: string;
  readonly anchor: Anchor;
  readonly onMissed: OnMissed;
  readonly ends: Ends | null;
}

/** 1-model.md §1.4.3. */
export interface Reminder {
  readonly base: 'PlannedFor' | 'Deadline';
  readonly offset: { readonly type: 'AtTime' } | { readonly type: 'Before'; readonly minutes: number };
}

/** An assignee or a comment's author: a member, or a share link's guests. */
export type Party = { readonly type: 'Member'; readonly user: Bytes } | { readonly type: 'Guest'; readonly link: Bytes };

export type Place =
  | { readonly type: 'Inline'; readonly bytes: Bytes }
  | { readonly type: 'Relay' }
  | { readonly type: 'Link'; readonly url: string };

/** 1-model.md §1.10. */
export interface Attachment {
  readonly name: string;
  readonly mediaType: string;
  readonly size: bigint;
  readonly fileId: Bytes;
  readonly key: Bytes;
  readonly chunks: readonly Bytes[];
  readonly thumbnail: Bytes | null;
  readonly places: readonly Place[];
}

/** 1-model.md §1.9. */
export interface Comment {
  readonly author: Party;
  readonly text: string;
}

export interface MemberKeys {
  readonly sign: Bytes;
  readonly agree: Bytes;
}

export type Role = 'Owner' | 'Editor' | 'Viewer';

/** A list member (5-keys.md §5.7). */
export interface Member {
  readonly user: Bytes;
  readonly keys: MemberKeys;
  readonly role: Role;
  readonly displayName: string | null;
}

/** A share link's record (5-keys.md §5.6). */
export interface ShareLink {
  readonly id: Bytes;
  readonly createdBy: Bytes;
  readonly label: string | null;
  readonly revoked: boolean;
  readonly authKey: Bytes;
  readonly agreeKey: Bytes;
}

/** 1-model.md §1.12.1. */
export interface Profile {
  readonly name: string;
  readonly avatar: string | null;
  readonly color: string;
}

/** `ContactLink`'s value (list key 13). */
export interface ContactLinkValue {
  readonly name: string;
  readonly made: string;
  readonly stopped: boolean;
}

/** `Declined`'s value (list key 14). */
export interface DeclinedValue {
  readonly creator: Bytes;
  readonly invite: bigint;
}

/** `Person`'s value (list key 19). */
export interface PersonValue {
  readonly keys: MemberKeys;
  readonly profile: Profile | null;
}

/** 1-model.md §1.12.6. `extensions` keeps each item as it came. */
export interface SavedView {
  readonly name: string;
  readonly sortKey: string;
  readonly lists: readonly Bytes[];
  readonly tags: readonly string[];
  readonly dates: bigint;
  readonly flaggedOnly: boolean;
  readonly state: bigint;
  readonly sort: bigint;
  readonly group: bigint;
  /** name → one CBOR item, in the map's (sorted) order. */
  readonly extensions: readonly (readonly [string, CborItem])[];
}

/** List kinds (1-model.md §1.2). */
export const LIST_KIND = { Tasks: 0, Vault: 1, Helper: 2 } as const;

/** Document kinds (1-model.md §1.11), by number; any other reads as Other. */
export const DOCUMENT_KINDS = ['Contract', 'Insurance', 'Tax', 'Id', 'Medical', 'Warranty', 'Letter', 'Other'] as const;
export type DocumentKindName = (typeof DOCUMENT_KINDS)[number];

/** What a document `Kind` number reads as. */
export function documentKindName(n: number): DocumentKindName {
  return DOCUMENT_KINDS[n] ?? 'Other';
}

/** Document date numbers (`which`). Others are kept and not shown. */
export const DOCUMENT_DATES = { ValidUntil: 0, RenewsOn: 1, CancelBy: 2 } as const;

/** Known icons, in picker order (1-model.md §1.3). */
export const KNOWN_ICONS = [
  'list-task', 'bag-dash', 'house-door', 'cart', 'fork-knife', 'airplane', 'balloon', 'briefcase', 'book',
  'pencil', 'wrench', 'cake', 'gift', 'mortarboard', 'heart-pulse', 'heart', 'triangle', 'bar-chart',
  'cash-stack', 'calendar-event', 'pin-angle', 'lightning', 'sun', 'moon-stars',
] as const;
export const DEFAULT_ICON = 'list-task';
/** Known colors (1-model.md §1.3). */
export const KNOWN_COLORS = ['green', 'blue', 'purple', 'mono'] as const;
/** Drawn avatars (1-model.md §1.12.1). */
export const KNOWN_AVATARS = ['leaf', 'sprout', 'mountain', 'wave', 'drop', 'cloud', 'sun', 'moon', 'star', 'compass'] as const;

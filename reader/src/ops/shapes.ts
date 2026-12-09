/**
 * The value shapes the op fields use (3-ops.md §3.3 CDDL, §3.5), as
 * {@link Codec}s.
 *
 * Integer widths: 3-ops.md's integer types table.
 *
 * Browser-safe: no Node APIs.
 */

import { cbor, type CborItem } from '../cbor.ts';
import type {
  Attachment,
  ContactLinkValue,
  DeclinedValue,
  Hlc,
  Member,
  MemberKeys,
  MonthDay,
  Party,
  PersonValue,
  Place,
  Profile,
  Recurrence,
  Reminder,
  Rule,
  SavedView,
  ShareLink,
  TaskState,
  When,
} from '../model/types.ts';
import { WEEKDAYS } from '../model/types.ts';
import { formatDate, formatDateTime, parseDate, parseDateLenient, parseDateTime, parseDateTimeLenient } from '../merge/calendar.ts';
import { sortKeyValid } from '../merge/sortkey.ts';
import { zoneKnown } from '../merge/time.ts';
import {
  ShapeError,
  blob,
  bool,
  checkedText,
  enumOf,
  fixed,
  i8,
  option,
  struct,
  text,
  textMap,
  u32,
  u64,
  u8,
  unitEnum,
  uuid,
  v2Only,
  vec,
  type Codec,
} from './codec.ts';

export const userId = fixed(32);
export const b32 = fixed(32);
export const b16 = fixed(16);

/**
 * A text read in `0x02` only in its one spelling, and in `0x01` as the
 * reference reads it there (3-ops.md §3.3 "Dates and times"): leniently,
 * then held in its one spelling.
 */
function spelledText(name: string, strict: (s: string) => boolean, lenient: (s: string) => string | null): Codec<string> {
  const c = checkedText(name, strict);
  return {
    ...c,
    read: (r) => {
      const t = r.text();
      const v = lenient(t);
      if (v === null) throw new ShapeError(`not a ${name}: ${JSON.stringify(t.slice(0, 40))}`);
      return v;
    },
  };
}

/** `"YYYY-MM-DD"` (a year outside 0–9999 signed, 3-ops.md §3.3). */
export const date = spelledText(
  'date',
  (s) => parseDate(s) !== null,
  (s) => {
    const d = parseDateLenient(s);
    return d === null ? null : formatDate(d);
  },
);
/** `"YYYY-MM-DDTHH:MM:SS[.fff]"`, one spelling per value; `SS` may be `60`. */
export const dateTime = spelledText(
  'date and time',
  (s) => parseDateTime(s) !== null,
  (s) => {
    const dt = parseDateTimeLenient(s);
    return dt === null ? null : formatDateTime(dt);
  },
);
/** A fractional index. */
export const frac = checkedText('fractional index', sortKeyValid);
/** A weekday, as `"Mon"` … `"Sun"`. */
export const weekday = checkedText('weekday', (s) => (WEEKDAYS as readonly string[]).includes(s));

/** An HLC as a value: `[wall_ms, counter, device]`. */
export const hlc: Codec<Hlc> = struct<Hlc>('hlc', [
  ['wallMs', u64],
  ['counter', u32],
  ['device', uuid],
]);

/** A zoned time in a zone this reader doesn't know (2.8.5): kept, not refused. */
export class UnknownZone extends ShapeError {
  readonly tz: string;
  constructor(tz: string) {
    super(`unknown time zone ${tz}`);
    this.name = 'UnknownZone';
    this.tz = tz;
  }
}

const whenRaw = enumOf<When>('When', [
  { name: 'Date', fields: [['date', date]] },
  { name: 'Floating', fields: [['at', dateTime]] },
  { name: 'Zoned', fields: [['at', dateTime], ['tz', text]] },
]);

/**
 * A `When`. A zoned time whose zone this reader doesn't know throws
 * {@link UnknownZone} once the rest of it has read well.
 * Any text is a well-formed zone name here (2-merge.md §2.8.5: a
 * well-formed zoned time `[2, datetime, text]`, whatever the text).
 */
export const when: Codec<When> = {
  ...whenRaw,
  dec: (i) => checkZone(whenRaw.dec(i)),
  read: (r) => checkZone(whenRaw.read!(r)),
};

function checkZone(w: When): When {
  if (w.type === 'Zoned' && !zoneKnown(w.tz)) throw new UnknownZone(w.tz);
  return w;
}

export const state = enumOf<TaskState>('State', [
  { name: 'Open', fields: [] },
  { name: 'Done', fields: [['at', hlc]] },
  { name: 'LetGo', fields: [['at', hlc]] },
]);

/** 3-ops.md §3.4 integer types: `Nth`'s `n` is an `i8`, `Day`'s `n` a `u8`. */
const monthDay = enumOf<MonthDay>('MonthDay', [
  { name: 'Day', fields: [['n', u8]] },
  { name: 'Last', fields: [] },
  { name: 'Nth', fields: [['n', i8], ['weekday', weekday]] },
]);

const rule = enumOf<Rule>('Rule', [
  { name: 'Daily', fields: [['interval', u32]] },
  { name: 'Weekly', fields: [['interval', u32], ['weekdays', vec(weekday)]] },
  { name: 'Monthly', fields: [['interval', u32], ['day', monthDay]] },
  { name: 'Yearly', fields: [['interval', u32], ['month', u32], ['day', monthDay]] },
]);

export const recurrence = struct<Recurrence>('Recurrence', [
  ['rule', rule],
  ['start', date],
  ['anchor', unitEnum('Anchor', ['FromSchedule', 'FromCompletion'] as const)],
  ['onMissed', unitEnum('OnMissed', ['SkipToNext'] as const)],
  [
    'ends',
    option(
      enumOf('Ends', [
        { name: 'Until', fields: [['date', date]] },
        { name: 'Count', fields: [['n', u32]] },
      ]),
    ),
  ],
]);

export const reminder = struct<Reminder>('Reminder', [
  ['base', unitEnum('Base', ['PlannedFor', 'Deadline'] as const)],
  [
    'offset',
    enumOf('Offset', [
      { name: 'AtTime', fields: [] },
      { name: 'Before', fields: [['minutes', u32]] },
    ]),
  ],
]);

/** `Member(UserId)` / `Guest(ShareLinkId)`: an assignee or a comment's author. */
export const party = enumOf<Party>('Party', [
  { name: 'Member', fields: [['user', userId]] },
  { name: 'Guest', fields: [['link', uuid]] },
]);

const place = enumOf<Place>('Place', [
  { name: 'Inline', fields: [['bytes', blob]] },
  { name: 'Relay', fields: [] },
  { name: 'Link', fields: [['url', text]] },
]);

export const attachment = struct<Attachment>('Attachment', [
  ['name', text],
  ['mediaType', text],
  ['size', u64],
  ['fileId', b16],
  ['key', b32],
  ['chunks', vec(b32)],
  ['thumbnail', option(blob)],
  ['places', vec(place)],
]);

export const comment = struct<{ author: Party; text: string }>('Comment', [
  ['author', party],
  ['text', text],
]);

export const memberKeys = struct<MemberKeys>('MemberKeys', [
  ['sign', b32],
  ['agree', b32],
]);

export const member = struct<Member>('Member', [
  ['user', userId],
  ['keys', memberKeys],
  ['role', unitEnum('Role', ['Owner', 'Editor', 'Viewer'] as const)],
  ['displayName', option(text)],
]);

export const shareLink = struct<ShareLink>('ShareLink', [
  ['id', uuid],
  ['createdBy', userId],
  ['label', option(text)],
  ['revoked', bool],
  ['authKey', b32],
  ['agreeKey', b32],
]);

export const profile = struct<Profile>('Profile', [
  ['name', text],
  ['avatar', option(text)],
  ['color', text],
]);

export const contactLink = struct<ContactLinkValue>('ContactLink', [
  ['name', text],
  ['made', date],
  ['stopped', bool],
]);

/** `invite` is a `u64` (3-ops.md integer types). */
export const declined = struct<DeclinedValue>('Declined', [
  ['creator', userId],
  ['invite', u64],
]);

export const person = struct<PersonValue>('Person', [
  ['keys', memberKeys],
  ['profile', option(profile)],
]);

/**
 * A saved view's 10 items (`0x02` only).
 *
 * `dates`, `state`, `sort` and `group` are `u64` (3-ops.md integer types).
 */
export const savedView: Codec<SavedView> = struct<SavedView>('SavedView', [
    ['name', text],
    ['sortKey', frac],
    ['lists', vec(uuid)],
    ['tags', vec(text)],
    ['dates', u64],
    ['flaggedOnly', bool],
    ['state', u64],
    ['sort', u64],
    ['group', u64],
    ['extensions', textMap],
  ]);

export { blob, bool, text, u8, u32, u64, uuid, option, vec };

/** Builds the HLC item of an op (key 0). */
export function hlcItem(h: Hlc): CborItem {
  return cbor.array([cbor.int(h.wallMs), cbor.int(h.counter), cbor.bytes(h.device)]);
}

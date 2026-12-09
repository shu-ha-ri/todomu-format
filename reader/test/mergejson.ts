/**
 * The reference's JSON forms of `When`, `Recurrence` and task state as
 * 2-merge.json writes them, and a task view in the `merge` vectors'
 * shape. Test-only.
 */

import { toHex } from '../src/bytes.ts';
import type { MonthDay, Recurrence, Rule, TaskState, When } from '../src/model/types.ts';
import type { TaskView } from '../src/merge/index.ts';
import { hlcToJson } from './opjson.ts';

export type JsonWhen = { Date: string } | { Floating: string } | { Zoned: { at: string; tz: string } };

export function whenFromJson(j: JsonWhen): When {
  if ('Date' in j) return { type: 'Date', date: j.Date };
  if ('Floating' in j) return { type: 'Floating', at: j.Floating };
  return { type: 'Zoned', at: j.Zoned.at, tz: j.Zoned.tz };
}

export function whenToJson(w: When | null): JsonWhen | null {
  if (w === null) return null;
  if (w.type === 'Date') return { Date: w.date };
  if (w.type === 'Floating') return { Floating: w.at };
  return { Zoned: { at: w.at, tz: w.tz } };
}

function monthDayFromJson(j: any): MonthDay {
  if (j === 'Last') return { type: 'Last' };
  if ('Day' in j) return { type: 'Day', n: j.Day };
  return { type: 'Nth', n: j.Nth.n, weekday: j.Nth.weekday };
}

function monthDayToJson(d: MonthDay): unknown {
  if (d.type === 'Last') return 'Last';
  if (d.type === 'Day') return { Day: d.n };
  return { Nth: { n: d.n, weekday: d.weekday } };
}

export function recurrenceFromJson(j: any): Recurrence {
  const [name, body] = Object.entries(j.rule)[0] as [string, any];
  let rule: Rule;
  switch (name) {
    case 'Daily':
      rule = { type: 'Daily', interval: body.interval };
      break;
    case 'Weekly':
      rule = { type: 'Weekly', interval: body.interval, weekdays: body.weekdays };
      break;
    case 'Monthly':
      rule = { type: 'Monthly', interval: body.interval, day: monthDayFromJson(body.day) };
      break;
    default:
      rule = { type: 'Yearly', interval: body.interval, month: body.month, day: monthDayFromJson(body.day) };
  }
  const ends = j.ends === null ? null : 'Until' in j.ends ? { type: 'Until', date: j.ends.Until } : { type: 'Count', n: j.ends.Count };
  return { rule, start: j.start, anchor: j.anchor, onMissed: j.on_missed, ends: ends as Recurrence['ends'] };
}

export function recurrenceToJson(r: Recurrence | null): unknown {
  if (r === null) return null;
  const rule = r.rule;
  let body: unknown;
  switch (rule.type) {
    case 'Daily':
      body = { interval: rule.interval };
      break;
    case 'Weekly':
      body = { interval: rule.interval, weekdays: rule.weekdays };
      break;
    case 'Monthly':
      body = { day: monthDayToJson(rule.day), interval: rule.interval };
      break;
    case 'Yearly':
      body = { day: monthDayToJson(rule.day), interval: rule.interval, month: rule.month };
  }
  return {
    anchor: r.anchor,
    ends: r.ends === null ? null : r.ends.type === 'Until' ? { Until: r.ends.date } : { Count: r.ends.n },
    on_missed: r.onMissed,
    rule: { [rule.type]: body },
    start: r.start,
  };
}

export function stateToJson(s: TaskState): unknown {
  if (s.type === 'Open') return 'open';
  return s.type === 'Done' ? { done: hlcToJson(s.at) } : { let_go: hlcToJson(s.at) };
}

/** A task view in the vectors' shape, every field a `merge` vector can pin. */
export function taskToJson(t: TaskView): Record<string, unknown> {
  return {
    id: toHex(t.id),
    title: t.title,
    notes: t.notes,
    sort_key: t.sortKey,
    state: stateToJson(t.state),
    parent: t.parent === null ? null : toHex(t.parent),
    via: t.via === null ? null : toHex(t.via),
    flagged: t.flagged,
    planned_for: whenToJson(t.plannedFor),
    recurrence: recurrenceToJson(t.recurrence),
    occurrence: t.occurrence,
    created_at: hlcToJson(t.createdAt),
    last_touched: hlcToJson(t.lastTouched),
    tags: t.tags,
    comments: t.comments.map((c) => ({
      edited: c.edited === null ? null : hlcToJson(c.edited),
      id: toHex(c.id),
      text: c.text,
      written: hlcToJson(c.written),
    })),
  };
}

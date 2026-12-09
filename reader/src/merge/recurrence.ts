/**
 * Recurrence (2-merge.md §2.8): the series, missed occurrences, and what
 * completing a recurring task writes.
 *
 * Dates are day numbers (`calendar.ts`).
 *
 * Browser-safe: no Node APIs.
 */

import type { MonthDay, Recurrence, Rule, TaskState, When, Weekday } from '../model/types.ts';
import { WEEKDAYS } from '../model/types.ts';
import { recurrenceValid } from '../model/validate.ts';
import {
  MAX_DAY,
  addMonths,
  civilFromDays,
  daysFromCivil,
  daysInMonth,
  formatDate,
  formatDateTime,
  inCalendar,
  MAX_YEAR,
  MIN_YEAR,
  parseDate,
  parseDateTime,
  weekdayIndex,
  withDay,
} from './calendar.ts';
import { dateAt, whenDate } from './time.ts';

/** The date of `day` (a MonthDay) in month `m` of year `y`, or null if none. */
function dayInMonth(y: number, m: number, day: MonthDay): number | null {
  if (y < MIN_YEAR || y > MAX_YEAR) return null;
  const last = daysInMonth(y, m);
  if (day.type === 'Day') return daysFromCivil(y, m, Math.min(day.n, last));
  if (day.type === 'Last') return daysFromCivil(y, m, last);
  const wd = WEEKDAYS.indexOf(day.weekday);
  if (day.n === -1) {
    const end = daysFromCivil(y, m, last);
    return end - ((weekdayIndex(end) - wd + 7) % 7);
  }
  const first = daysFromCivil(y, m, 1);
  return first + ((wd - weekdayIndex(first) + 7) % 7) + (day.n - 1) * 7;
}

/** The dates of period `k` (all of them, before `start` included), in order. */
function periodDates(rule: Rule, start: number, k: number): number[] {
  switch (rule.type) {
    case 'Daily':
      return [start + k * rule.interval];
    case 'Weekly': {
      const m0 = start - weekdayIndex(start);
      const week = m0 + k * rule.interval * 7;
      const wds = rule.weekdays.length > 0 ? rule.weekdays : [WEEKDAYS[weekdayIndex(start)]!];
      const idx = [...new Set(wds.map((w: Weekday) => WEEKDAYS.indexOf(w)))].sort((a, b) => a - b);
      return idx.map((i) => week + i);
    }
    case 'Monthly': {
      const [sy, sm] = civilFromDays(start);
      const mi = sy * 12 + (sm - 1) + k * rule.interval;
      const y = Math.floor(mi / 12);
      const d = dayInMonth(y, mi - y * 12 + 1, rule.day);
      return d === null ? [] : [d];
    }
    case 'Yearly': {
      const [sy] = civilFromDays(start);
      const d = dayInMonth(sy + k * rule.interval, rule.month, rule.day);
      return d === null ? [] : [d];
    }
  }
}

/** The period index a date falls in (or the one before it), at least 0. */
function periodOf(rule: Rule, start: number, day: number): number {
  let k: number;
  switch (rule.type) {
    case 'Daily':
      k = Math.floor((day - start) / rule.interval);
      break;
    case 'Weekly': {
      const m0 = start - weekdayIndex(start);
      k = Math.floor(Math.floor((day - m0) / 7) / rule.interval);
      break;
    }
    case 'Monthly': {
      const [sy, sm] = civilFromDays(start);
      const [y, m] = civilFromDays(day);
      k = Math.floor((y * 12 + m - (sy * 12 + sm)) / rule.interval);
      break;
    }
    case 'Yearly':
      k = Math.floor((civilFromDays(day)[0] - civilFromDays(start)[0]) / rule.interval);
      break;
  }
  return Math.max(0, k);
}

/** The series date of period `k` dropped if before `start` or past the calendar. */
function seriesIn(rule: Rule, start: number, k: number): number[] {
  return periodDates(rule, start, k).filter((d) => d >= start && inCalendar(d));
}

/** The first series date on or after `day`, ignoring `ends`; null past the calendar. */
function firstOnOrAfterUnbounded(r: Recurrence, day: number): number | null {
  const start = parseDate(r.start)!;
  const from = Math.max(day, start);
  if (from > MAX_DAY) return null;
  for (let k = periodOf(r.rule, start, from), n = 0; n < 4; k++, n++) {
    const hit = seriesIn(r.rule, start, k).find((d) => d >= from);
    if (hit !== undefined) return hit;
  }
  return null;
}

/** The `n`th date of the series (1-based), counted from its first date on or after `start`. */
function nthDate(r: Recurrence, n: number): number | null {
  const start = parseDate(r.start)!;
  const p0 = seriesIn(r.rule, start, 0);
  if (n <= p0.length) return p0[n - 1] ?? null;
  const per = r.rule.type === 'Weekly' ? periodDates(r.rule, start, 0).length : 1;
  const rest = n - p0.length;
  const k = 1 + Math.floor((rest - 1) / per);
  const dates = periodDates(r.rule, start, k);
  const d = dates[(rest - 1) % per];
  return d !== undefined && inCalendar(d) ? d : null;
}

/** The last date `ends` allows, or null for none (a `Count` past the calendar has none). */
export function seriesEnd(r: Recurrence): number | null {
  if (r.ends === null) return null;
  if (r.ends.type === 'Until') return parseDate(r.ends.date)!;
  return nthDate(r, r.ends.n);
}

/** The first series date on or after `day`, within `ends` (2.8.2), or null. */
export function firstOnOrAfter(r: Recurrence, day: number): number | null {
  const d = firstOnOrAfterUnbounded(r, day);
  if (d === null) return null;
  const end = seriesEnd(r);
  return end !== null && d > end ? null : d;
}

/** Every series date from `from` to `to` (inclusive), within `ends`. */
export function seriesBetween(r: Recurrence, from: number, to: number): number[] {
  const out: number[] = [];
  let d = firstOnOrAfter(r, from);
  while (d !== null && d <= to) {
    out.push(d);
    d = firstOnOrAfter(r, d + 1);
  }
  return out;
}

/**
 * The occurrence an open task shows (2.8.4): for `FromSchedule`, a slot
 * before today shows on the first series date on or after today, or
 * stays if the series has ended; `FromCompletion` stays.
 */
export function effectiveOccurrence(r: Recurrence, slot: number, today: number): number {
  if (slot >= today || r.anchor === 'FromCompletion') return slot;
  return firstOnOrAfter(r, today) ?? slot;
}

/** A `When` moved to another date, keeping its time of day and zone (`with_date`). */
export function whenWithDate(w: When, day: number): When {
  if (w.type === 'Date') return { type: 'Date', date: formatDate(day) };
  const at = formatDateTime(withDay(parseDateTime(w.at)!, day));
  return w.type === 'Floating' ? { type: 'Floating', at } : { type: 'Zoned', at, tz: w.tz };
}

/** A `When` shifted by `days` (null if it would leave the calendar). */
function shiftWhen(w: When, days: number): When | null {
  const d = whenDate(w) + days;
  return inCalendar(d) ? whenWithDate(w, d) : null;
}

/** What a tick needs of a task. */
export interface TickTask {
  readonly state?: TaskState;
  readonly recurrence: Recurrence | null;
  readonly plannedFor: When | null;
  readonly occurrence: string | null;
  readonly deadline?: When | null;
}

/** What a tick needs of a sub-task (shown under the task, in display order). */
export interface TickSubtask {
  readonly state: TaskState;
  readonly recurrence: Recurrence | null;
  readonly plannedFor: When | null;
  readonly deadline: When | null;
}

/** The writes of a tick on one sub-task: `State(Open)` if it was closed, and moved dates. */
export interface SubtaskWrites {
  readonly index: number;
  readonly reset: boolean;
  readonly plannedFor?: When;
  readonly deadline?: When;
}

export type Completion =
  | { readonly finish: true }
  | {
      readonly finish: false;
      readonly plannedFor: When;
      readonly occurrence: string;
      /** The days the task moved, by which open dates of sub-tasks move. */
      readonly jump: number;
      /** One entry per sub-task that changes: the reset ones first, then those that only move. */
      readonly subtasks: readonly SubtaskWrites[];
    };

/**
 * Completing a task at `nowMs` on a device in `tz` (2.8.3). `finish`: one
 * op `[State(Done { at })]`. Otherwise the task's op is
 * `[State(Open), PlannedFor(plannedFor), Occurrence(occurrence)]`,
 * followed by one op per sub-task in `subtasks`.
 */
export function completeTask(task: TickTask, nowMs: number, tz: string, subtasks: readonly TickSubtask[] = []): Completion {
  const r = task.recurrence;
  const planned = task.plannedFor;
  if (r === null || !recurrenceValid(r) || planned === null) return { finish: true };
  const plannedDay = whenDate(planned);
  const today = dateAt(planned.type === 'Zoned' ? planned.tz : tz, nowMs);
  const slot = task.occurrence !== null ? parseDate(task.occurrence)! : plannedDay;
  let current = slot;
  if (plannedDay < today && slot < today && r.anchor === 'FromSchedule') {
    current = firstOnOrAfter(r, today) ?? slot;
  }
  let next: number | null;
  if (r.anchor === 'FromSchedule') {
    next = firstOnOrAfter(r, Math.max(current, today) + 1);
  } else {
    const iv = r.rule.interval;
    switch (r.rule.type) {
      case 'Daily':
        next = today + iv;
        break;
      case 'Weekly':
        next = today + iv * 7;
        break;
      case 'Monthly':
        next = addMonths(today, iv);
        break;
      case 'Yearly':
        next = addMonths(today, iv * 12);
        break;
    }
    if (next !== null && !inCalendar(next)) next = null;
    if (next !== null && r.ends?.type === 'Until' && next > parseDate(r.ends.date)!) next = null;
  }
  if (next === null) return { finish: true };
  const jump = next - plannedDay;
  const resets: SubtaskWrites[] = [];
  const moves: SubtaskWrites[] = [];
  subtasks.forEach((s, index) => {
    const reset = s.state.type !== 'Open';
    let plannedFor: When | undefined;
    let deadline: When | undefined;
    if (jump !== 0 && (s.recurrence === null || !recurrenceValid(s.recurrence))) {
      if (s.plannedFor !== null) plannedFor = shiftWhen(s.plannedFor, jump) ?? undefined;
      if (s.deadline !== null) deadline = shiftWhen(s.deadline, jump) ?? undefined;
    }
    const w: SubtaskWrites = {
      index,
      reset,
      ...(plannedFor !== undefined ? { plannedFor } : {}),
      ...(deadline !== undefined ? { deadline } : {}),
    };
    if (reset) resets.push(w);
    else if (plannedFor !== undefined || deadline !== undefined) moves.push(w);
  });
  return {
    finish: false,
    plannedFor: whenWithDate(planned, next),
    occurrence: formatDate(next),
    jump,
    subtasks: [...resets, ...moves],
  };
}

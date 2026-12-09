/**
 * Dates of the proleptic Gregorian calendar (2-merge.md §2.8.1) as day
 * numbers (days since 1970-01-01), and the text forms ops carry
 * (3-ops.md §3.3: `"YYYY-MM-DD"`, `"YYYY-MM-DDTHH:MM:SS[.fff]"`).
 *
 * Browser-safe: no Node APIs.
 */

import { WEEKDAYS, type Weekday } from '../model/types.ts';
import { isWhiteSpace } from '../model/text.ts';

/** The calendar's range: `-262143-01-01` to `+262142-12-31` (3-ops.md §3.3, 2-merge.md §2.8.1). */
export const MIN_YEAR = -262143;
export const MAX_YEAR = 262142;

/** Days from 1970-01-01 to `y-m-d` (Howard Hinnant's algorithm). */
export function daysFromCivil(y: number, m: number, d: number): number {
  const yy = m <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

/** `[y, m, d]` of a day number. */
export function civilFromDays(z: number): [number, number, number] {
  const zz = z + 719468;
  const era = Math.floor(zz / 146097);
  const doe = zz - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const m = mp < 10 ? mp + 3 : mp - 9;
  return [yoe + era * 400 + (m <= 2 ? 1 : 0), m, d];
}

export function isLeap(y: number): boolean {
  return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
}

export function daysInMonth(y: number, m: number): number {
  return [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1]!;
}

/** The first and last day numbers of the calendar. */
export const MIN_DAY = daysFromCivil(MIN_YEAR, 1, 1);
export const MAX_DAY = daysFromCivil(MAX_YEAR, 12, 31);

/** Whether a day number is in the calendar. */
export function inCalendar(day: number): boolean {
  return day >= MIN_DAY && day <= MAX_DAY;
}

/** 0 = Monday … 6 = Sunday. */
export function weekdayIndex(day: number): number {
  return (((day + 3) % 7) + 7) % 7; // 1970-01-01 was a Thursday
}

export function weekdayOf(day: number): Weekday {
  return WEEKDAYS[weekdayIndex(day)]!;
}

function pad(n: number, width: number): string {
  return String(n).padStart(width, '0');
}

/**
 * A year as chrono writes it (3-ops.md §3.3 "Dates and times"): 4 digits
 * for 0–9999, else its sign and at least 4 digits (`+10000`, `-0001`).
 */
function yearText(y: number): string {
  if (y >= 0 && y <= 9999) return pad(y, 4);
  return (y < 0 ? '-' : '+') + pad(Math.abs(y), 4);
}

/** The text of a day number. */
export function formatDate(day: number): string {
  const [y, m, d] = civilFromDays(day);
  return `${yearText(y)}-${pad(m, 2)}-${pad(d, 2)}`;
}

const DATE_RE = /^([+-]\d{4,6}|\d{4})-(\d{2})-(\d{2})$/;

/** The day number of a date's text, or null unless it is a date in its one spelling. */
export function parseDate(text: string): number | null {
  const m = DATE_RE.exec(text);
  if (m === null) return null;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (y < MIN_YEAR || y > MAX_YEAR || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo)) return null;
  const day = daysFromCivil(y, mo, d);
  return formatDate(day) === text ? day : null;
}

/**
 * A date and time of day: a day number and nanoseconds into the day.
 * `leap` marks chrono's leap second: the time is second 59 of its minute
 * plus one second, written `:60` (3-ops.md §3.3), so it sorts after
 * `:59.999999999` and before the next minute.
 */
export interface DateTime {
  readonly day: number;
  readonly nanos: bigint;
  readonly leap?: boolean;
}

const NANOS_PER_DAY = 86_400_000_000_000n;
const DATETIME_RE = /^(.+)T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{3}|\d{6}|\d{9}))?$/;

function dateTimeOf(day: number, h: number, mi: number, s: number, fracNanos: bigint): DateTime | null {
  if (h > 23 || mi > 59 || s > 60) return null;
  const leap = s === 60;
  const nanos = BigInt((h * 60 + mi) * 60 + (leap ? 59 : s)) * 1_000_000_000n + fracNanos;
  return leap ? { day, nanos, leap } : { day, nanos };
}

/**
 * Parses `"YYYY-MM-DDTHH:MM:SS"` with a fraction only when it isn't 0, in
 * 3, 6 or 9 digits, the fewest that hold it; `SS` may be `60`, a leap
 * second on any day and minute (3-ops.md §3.3). Null for any other spelling.
 */
export function parseDateTime(text: string): DateTime | null {
  const m = DATETIME_RE.exec(text);
  if (m === null) return null;
  const day = parseDate(m[1]!);
  if (day === null) return null;
  const frac = m[5] ?? '';
  const out = dateTimeOf(day, Number(m[2]), Number(m[3]), Number(m[4]), frac === '' ? 0n : BigInt(frac.padEnd(9, '0')));
  return out !== null && formatDateTime(out) === text ? out : null;
}

/** The text of a date and time, in its one spelling. */
export function formatDateTime(dt: DateTime): string {
  const secs = Number(dt.nanos / 1_000_000_000n);
  const frac = dt.nanos % 1_000_000_000n;
  let f = '';
  if (frac !== 0n) {
    const nine = pad(Number(frac), 9);
    f = frac % 1_000_000n === 0n ? `.${nine.slice(0, 3)}` : frac % 1000n === 0n ? `.${nine.slice(0, 6)}` : `.${nine}`;
  }
  const h = Math.floor(secs / 3600);
  const mi = Math.floor((secs % 3600) / 60);
  const s = dt.leap === true ? 60 : secs % 60;
  return `${formatDate(dt.day)}T${pad(h, 2)}:${pad(mi, 2)}:${pad(s, 2)}${f}`;
}

// ---- chrono's lenient reading, for `0x01` (3-ops.md §3.3)

/** A cursor over text read the way chrono's parser reads a date or time. */
class Lenient {
  readonly #t: string[];
  #i = 0;
  constructor(text: string) {
    this.#t = [...text];
  }
  #space(): void {
    while (this.#i < this.#t.length && isWhiteSpace(this.#t[this.#i]!)) this.#i++;
  }
  /** White space, then `c`. */
  lit(c: string): boolean {
    this.#space();
    if (this.#t[this.#i] !== c) return false;
    this.#i++;
    return true;
  }
  /** White space, then 1 to `max` digits, or if `signed` a sign and any number. */
  num(max: number, signed = false): number | null {
    this.#space();
    let sign = 1;
    if (signed && (this.#t[this.#i] === '+' || this.#t[this.#i] === '-')) {
      sign = this.#t[this.#i] === '-' ? -1 : 1;
      this.#i++;
      max = Infinity; // after a sign, every digit that follows
    }
    let digits = '';
    while (digits.length < max && /[0-9]/.test(this.#t[this.#i] ?? '')) digits += this.#t[this.#i++];
    return digits === '' ? null : sign * Number(digits);
  }
  /** `.` and digits, of which the first nine count; 0 if there is no `.`. */
  fraction(): bigint | null {
    if (this.#t[this.#i] !== '.') return 0n;
    this.#i++;
    let digits = '';
    while (/[0-9]/.test(this.#t[this.#i] ?? '')) digits += this.#t[this.#i++];
    if (digits === '') return null;
    return BigInt(digits.slice(0, 9).padEnd(9, '0'));
  }
  /** White space, then the end. */
  end(): boolean {
    this.#space();
    return this.#i === this.#t.length;
  }
}

function lenientDay(r: Lenient): number | null {
  // A year is one to four digits, or a sign and any number (3-ops.md §3.3).
  const y = r.num(4, true);
  if (y === null || !r.lit('-')) return null;
  const mo = r.num(2);
  if (mo === null || !r.lit('-')) return null;
  const d = r.num(2);
  if (d === null) return null;
  if (y < MIN_YEAR || y > MAX_YEAR || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo)) return null;
  return daysFromCivil(y, mo, d);
}

/**
 * A date read as the reference reads one in `0x01`, with chrono's parser
 * (3-ops.md §3.3): a year of one to four digits, or a sign and any
 * number of digits; one-digit months and days; white space before any
 * number or `-` and at the end. Null if it doesn't read.
 */
export function parseDateLenient(text: string): number | null {
  const r = new Lenient(text);
  const day = lenientDay(r);
  return day !== null && r.end() ? day : null;
}

/** A date and time read as the reference reads one in `0x01` (see {@link parseDateLenient}). */
export function parseDateTimeLenient(text: string): DateTime | null {
  const r = new Lenient(text);
  const day = lenientDay(r);
  if (day === null || !r.lit('T')) return null;
  const h = r.num(2);
  if (h === null || !r.lit(':')) return null;
  const mi = r.num(2);
  if (mi === null || !r.lit(':')) return null;
  const s = r.num(2);
  if (s === null) return null;
  const frac = r.fraction();
  if (frac === null || !r.end()) return null;
  return dateTimeOf(day, h, mi, s, frac);
}

/** Milliseconds of a date-time read as if it were UTC. */
export function dateTimeAsUtcMs(dt: DateTime): number {
  return dt.day * 86_400_000 + Number(dt.nanos / 1_000_000n) + (dt.leap === true ? 1000 : 0);
}

/** The same time of day on another day. */
export function withDay(dt: DateTime, day: number): DateTime {
  return dt.leap === true ? { day, nanos: dt.nanos, leap: true } : { day, nanos: dt.nanos };
}

export { NANOS_PER_DAY };

/** Adds `months` to a date, keeping the day or the month's last day. */
export function addMonths(day: number, months: number): number | null {
  const [y, m, d] = civilFromDays(day);
  const idx = y * 12 + (m - 1) + months;
  const ny = Math.floor(idx / 12);
  const nm = idx - ny * 12 + 1;
  if (ny < MIN_YEAR || ny > MAX_YEAR) return null;
  return daysFromCivil(ny, nm, Math.min(d, daysInMonth(ny, nm)));
}

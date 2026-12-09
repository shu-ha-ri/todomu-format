/**
 * Times, zones and daylight saving (2-merge.md §2.8.5, 1-model.md §1.1).
 *
 * Zone rules come from the host's `Intl` (ICU) time zone data: a web API,
 * so this runs in a browser too.
 *
 * Zone names (2-merge.md §2.8.5): `Intl` can't list its names exactly
 * (it lists only canonical ones, and takes any name in any case, and
 * offsets), so this reader carries the reference's list (`TZ_NAMES`, from
 * docs/spec/vectors/tz-names.json) and knows a name only if it is on it
 * byte for byte, and the host takes it; it asks `Intl` only for the rules.
 * A link keeps its own name: only the rules come from its target.
 *
 * Browser-safe: no Node APIs.
 */

import type { When } from '../model/types.ts';
import { dateTimeAsUtcMs, parseDate, parseDateTime } from './calendar.ts';
import { TZ_NAMES } from './tz-names.ts';

const DAY_MS = 86_400_000;
const formats = new Map<string, Intl.DateTimeFormat | null>();
let names: Set<string> | undefined;

function format(tz: string): Intl.DateTimeFormat | null {
  let f = formats.get(tz);
  if (f === undefined) {
    try {
      f = new Intl.DateTimeFormat('en-US', {
        timeZone: tz,
        hourCycle: 'h23',
        era: 'short',
        year: 'numeric',
        month: 'numeric',
        day: 'numeric',
        hour: 'numeric',
        minute: 'numeric',
        second: 'numeric',
      });
    } catch {
      f = null;
    }
    formats.set(tz, f);
  }
  return f;
}

/**
 * Whether this reader knows the zone `name`: on its list byte for byte,
 * and one the host has rules for (a name it knows but can't follow has
 * none, 2-merge.md §2.8.5).
 */
export function zoneKnown(name: string): boolean {
  names ??= new Set(TZ_NAMES);
  return names.has(name) && format(name) !== null;
}

function zone(tz: string): Intl.DateTimeFormat {
  const f = zoneKnown(tz) ? format(tz) : null;
  if (f === null) throw new RangeError(`unknown time zone: ${tz}`);
  return f;
}

/** The zone's offset from UTC, in ms, at the instant `utcMs`. */
export function offsetMs(tz: string, utcMs: number): number {
  const parts = zone(tz).formatToParts(new Date(utcMs));
  const get = (t: string): number => Number(parts.find((p) => p.type === t)!.value);
  const era = parts.find((p) => p.type === 'era')?.value;
  let year = get('year');
  if (era !== undefined && /^B/.test(era)) year = 1 - year;
  const d = new Date(0);
  d.setUTCFullYear(year, get('month') - 1, get('day'));
  d.setUTCHours(get('hour'), get('minute'), get('second'), 0);
  const utcSecs = Math.floor(utcMs / 1000) * 1000;
  return d.getTime() - utcSecs;
}

/**
 * The instant of a wall-clock time (ms, read as if UTC) in `tz`. A time
 * that happens twice is the earlier; one that doesn't exist moves forward
 * by the gap.
 */
export function localToUtc(tz: string, localMs: number): number {
  const before = offsetMs(tz, localMs - DAY_MS);
  const after = offsetMs(tz, localMs + DAY_MS);
  const fits: number[] = [];
  for (const o of new Set([before, after])) {
    const u = localMs - o;
    if (offsetMs(tz, u) === o) fits.push(u);
  }
  if (fits.length > 0) return Math.min(...fits);
  return localMs - before; // in a gap: forward by its length
}

/** The date (a day number) at the instant `utcMs` in `tz`. */
export function dateAt(tz: string, utcMs: number): number {
  return Math.floor((utcMs + offsetMs(tz, utcMs)) / DAY_MS);
}

/** The date a `When` is written for, in its own zone (a day number). */
export function whenDate(w: When): number {
  if (w.type === 'Date') return parseDate(w.date)!;
  return parseDateTime(w.at)!.day;
}

/** The zone a `When` counts its days in: its own if zoned, else the device's. */
export function whenZone(w: When, deviceTz: string): string {
  return w.type === 'Zoned' ? w.tz : deviceTz;
}

/**
 * Turns a `When` into an instant (2.8.5): a `Date` at midnight on the
 * device, a floating time in the device's zone, a zoned time in its own
 * zone. `localDate` is the device's date at that instant.
 */
export function resolveWhen(w: When, deviceTz: string): { utcMs: number; localDate: number } {
  let utcMs: number;
  if (w.type === 'Date') utcMs = localToUtc(deviceTz, parseDate(w.date)! * DAY_MS);
  else {
    const local = dateTimeAsUtcMs(parseDateTime(w.at)!);
    utcMs = localToUtc(w.type === 'Zoned' ? w.tz : deviceTz, local);
  }
  return { utcMs, localDate: dateAt(deviceTz, utcMs) };
}

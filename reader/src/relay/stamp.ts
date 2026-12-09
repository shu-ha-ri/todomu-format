/**
 * Receive stamps (6-relay.md §6.5): the relay serves each entry as
 * `0x01 ‖ hour(4, BE) ‖ entry`, `hour = floor(ms / 3,600,000)` by its
 * clock. A device keeps the entry stamped. The entry itself is §4's
 * business: here it is opaque bytes.
 *
 * Browser-safe: no Node APIs.
 */

import { CodecError, concat, readU32be, u32be } from '../bytes.ts';

/** `RECEIVED_V1`, the stamp's version byte. */
export const RECEIVED_V1 = 0x01;

const HOUR_MS = 3_600_000;

/** The hour an entry received at `ms` is stamped with. */
export function hourOf(ms: number): number {
  return Math.floor(ms / HOUR_MS);
}

/** Stamps `entry` as the relay does. */
export function stampEntry(receivedAtMs: number, entry: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(RECEIVED_V1), u32be(hourOf(receivedAtMs)), entry);
}

/** A served entry this reader refuses: `UnsupportedVersion(v)` or `Malformed`. */
export class ServedEntryRefused extends CodecError {
  /** As the vectors write it: `UnsupportedVersion(2)`, `Malformed`. */
  readonly refusal: string;

  constructor(refusal: string) {
    super('served-entry-refused', refusal);
    this.name = 'ServedEntryRefused';
    this.refusal = refusal;
  }
}

/** A served entry, split: its hour and the entry as uploaded. */
export interface ServedEntry {
  readonly hour: number;
  readonly entry: Uint8Array;
}

/**
 * Splits a served entry. A stamp version this reader doesn't know is
 * `UnsupportedVersion(v)`; too short to hold its hour and an entry's
 * first byte, `Malformed`. A list stops at such an entry (§6.13): its
 * cursor doesn't move past it.
 *
 * Whether the entry decodes is checked by the log (4-log.md), not here.
 */
export function parseServedEntry(served: Uint8Array): ServedEntry {
  if (served.length === 0) throw new ServedEntryRefused('Malformed');
  if (served[0] !== RECEIVED_V1) throw new ServedEntryRefused(`UnsupportedVersion(${served[0]})`);
  // An entry starts with its own version byte (4-log.md §4.3), so a
  // stamp with nothing after it is malformed too.
  if (served.length < 6) throw new ServedEntryRefused('Malformed');
  return { hour: readU32be(served, 1), entry: served.slice(5) };
}


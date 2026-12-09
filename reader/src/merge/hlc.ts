/**
 * The hybrid logical clock (2-merge.md §2.2): order, issuing (send),
 * observing (receive) and the receive cap.
 *
 * Browser-safe: no Node APIs.
 */

import { compare } from '../bytes.ts';
import type { Hlc } from '../model/types.ts';

const U32_MAX = 0xffff_ffff;
/** `DEFAULT_MAX_DRIFT_MS`: a remote clock further ahead than this isn't observed. */
export const MAX_DRIFT_MS = 86_400_000n;
/** `PIN_GRACE_MS`: what the cap adds after the end of the receive hour. */
export const PIN_GRACE_MS = 600_000n;
export const HOUR_MS = 3_600_000n;

/** Orders by `wallMs`, then `counter`, then `device` bytes. */
export function compareHlc(a: Hlc, b: Hlc): number {
  if (a.wallMs !== b.wallMs) return a.wallMs < b.wallMs ? -1 : 1;
  if (a.counter !== b.counter) return a.counter < b.counter ? -1 : 1;
  return compare(a.device, b.device);
}

export function maxHlc(a: Hlc, b: Hlc): Hlc {
  return compareHlc(a, b) >= 0 ? a : b;
}

/** Issues a clock for a new op (§2.2.2); returns it, the new `last`. */
export function hlcSend(last: Hlc, physicalMs: bigint): Hlc {
  let wall = last.wallMs > physicalMs ? last.wallMs : physicalMs;
  let counter = wall === last.wallMs ? last.counter + 1 : 0;
  if (counter > U32_MAX) {
    wall += 1n;
    counter = 0;
  }
  return { wallMs: wall, counter, device: last.device };
}

/**
 * Observes `remote` at `physicalMs` (§2.2.3). Returns the new `last`
 * (with the device's own id) and whether `remote` was observed (not more
 * than 24 h ahead).
 */
export function hlcReceive(last: Hlc, remote: Hlc, physicalMs: bigint): { last: Hlc; observed: boolean } {
  if (remote.wallMs > physicalMs + MAX_DRIFT_MS) return { last, observed: false };
  const ahead = remote.wallMs > last.wallMs || (remote.wallMs === last.wallMs && remote.counter > last.counter);
  return { last: ahead ? { wallMs: remote.wallMs, counter: remote.counter, device: last.device } : last, observed: true };
}

/** The latest wall time an op received in `hour` may claim (§2.2.4). */
export function latestMs(hour: number | bigint): bigint {
  return (BigInt(hour) + 1n) * HOUR_MS + PIN_GRACE_MS;
}

/** Caps a clock by its receive hour: only `wallMs` changes (§2.2.4). */
export function capHlc(hlc: Hlc, hour: number | bigint): Hlc {
  const latest = latestMs(hour);
  return hlc.wallMs > latest ? { wallMs: latest, counter: hlc.counter, device: hlc.device } : hlc;
}

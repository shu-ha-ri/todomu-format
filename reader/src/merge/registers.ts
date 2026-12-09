/**
 * Registers (2-merge.md §2.3): a value and the clock that wrote it, last
 * writer wins (`≥`). Every register also carries `seq`, the order it was
 * written in on this device, so two registers written with equal clocks
 * (2.2.5) can still be told apart: the one applied later is newer.
 *
 * Browser-safe: no Node APIs.
 */

import { toHex } from '../bytes.ts';
import type { Hlc } from '../model/types.ts';
import { compareHlc } from './hlc.ts';

export interface Reg<T> {
  readonly value: T;
  readonly hlc: Hlc;
  readonly seq: number;
}

let seqCounter = 0;

/** The next write sequence number. */
export function nextSeq(): number {
  return ++seqCounter;
}

/** Last writer wins: `value` at `hlc` replaces `reg` if it is empty or `hlc ≥` its clock. */
export function lww<T>(reg: Reg<T> | undefined, value: T, hlc: Hlc): Reg<T> {
  return reg === undefined || compareHlc(hlc, reg.hlc) >= 0 ? { value, hlc, seq: nextSeq() } : reg;
}

/** Sets `map[key]` by last writer wins. */
export function lwwSet<K, T>(map: Map<K, Reg<T>>, key: K, value: T, hlc: Hlc): void {
  map.set(key, lww(map.get(key), value, hlc));
}

/** Whether `a` is newer than `b` (by clock, then by when it was applied). */
export function newer(a: Reg<unknown>, b: Reg<unknown> | undefined): boolean {
  if (b === undefined) return true;
  const c = compareHlc(a.hlc, b.hlc);
  return c !== 0 ? c > 0 : a.seq > b.seq;
}

/** Map keys for ids. */
export const hex = toHex;

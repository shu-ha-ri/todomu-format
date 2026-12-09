/**
 * The log's chain and heads (4-log.md §4.7.1).
 *
 * Browser-safe: no Node APIs.
 */

import { concat, u64be } from '../bytes.ts';
import { label, sha256 } from '../keys/index.ts';

const CHAIN_LABEL = label('todomu/v1/log-chain\0');

/** `SHA-256("todomu/v1/log-chain\0" ‖ list_id)`: the chain before position 0. */
export function chainStart(listId: Uint8Array): Uint8Array {
  return sha256(CHAIN_LABEL, listId);
}

/** `SHA-256("todomu/v1/log-chain\0" ‖ chain_{n-1} ‖ u64be(n) ‖ bytes_n)`. */
export function chainNext(previous: Uint8Array, position: number, stored: Uint8Array): Uint8Array {
  return sha256(concat(CHAIN_LABEL, previous, u64be(position), stored));
}

/**
 * The heads of a log read from `start` with the chain `base` before it:
 * `base`, then the chain after each entry. `stored` are the entries
 * exactly as served, stamps included.
 */
export function chainOver(base: Uint8Array, start: number, stored: readonly Uint8Array[]): Uint8Array[] {
  const out = [base];
  let c = base;
  stored.forEach((bytes, i) => {
    c = chainNext(c, start + i, bytes);
    out.push(c);
  });
  return out;
}

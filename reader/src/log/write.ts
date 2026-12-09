/**
 * Writing: what a device needs to author an entry (4-log.md §4.3.3, §4.4,
 * §4.7.2). Sealing itself is {@link LogJudge.writeOp}, which seals under
 * the current epoch's key; this adds the head to a `0x01` op.
 *
 * Browser-safe: no Node APIs.
 */

import { concat } from '../bytes.ts';
import { Writer } from '../postcard.ts';
import type { Sealer } from './envelope.ts';
import type { Identity } from './keys.ts';

/**
 * A `0x01` op with its head (4.7.2): the op's postcard (version, clock,
 * kind and fields), then `0x00` for none or `0x01 ‖ varint(len) ‖ hash`.
 * A `0x02` op carries its head as key 5 of its map (3-ops.md).
 */
export function withHead0x01(op: Uint8Array, head: { len: number | bigint; hash: Uint8Array } | null): Uint8Array {
  const w = new Writer();
  w.option(head, (w, h) => w.varU64(h.len).fixed(h.hash, 32));
  return concat(op, w.finish());
}

/** A member's sealer, from their identity. */
export function memberSealer(identity: Identity): Sealer {
  return { kind: 'member', userId: identity.userId, signSeed: identity.signSeed };
}

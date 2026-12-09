/**
 * What a device keeps across launches: its identity, its device id and
 * clock (2-merge.md §2.2.2: `last` MUST be kept), its session, and what it
 * has read of each list's log. Plain JSON, so a caller can store it as it
 * likes; it holds secrets (the seed, the recovery secret), so it MUST be
 * stored where only the user can read it.
 *
 * Browser-safe: no Node APIs.
 */

import { concat, fromHex, toHex, utf8, fromUtf8 } from '../bytes.ts';
import { aeadOpen, aeadSeal, hkdf, KeyError, label, NONCE_LEN, random, uuidV4 } from '../keys/index.ts';
import type { Session } from '../relay/client.ts';

/** One list's log as this device has read it. */
export interface ListState {
  /** The expected creator (4.6.1), hex. */
  readonly creator: string;
  /** Where the log starts: 0, or the base of a compacted log (4.8.5). */
  readonly start: number;
  /** The stored entries read, as served, hex. */
  readonly entries: readonly string[];
  /** Sealed blobs uploaded and not yet seen in the log, hex (4.7.3). */
  readonly uploaded: readonly string[];
  /** Positions where the log accepted an op of this device's. */
  readonly own: readonly number[];
}

export interface DeviceState {
  readonly version: 1;
  /** The relay's origin. */
  readonly origin: string;
  /** SECRET. The identity seed, hex. */
  readonly seed: string;
  /** SECRET. The recovery secret, hex, or null (a paired device may have none). */
  readonly recoverySecret: string | null;
  /** This device's id (2.1), hex. */
  readonly device: string;
  /** The clock's `last` (2.2.2): wall ms as a decimal string, and the counter. */
  readonly clock: { readonly wallMs: string; readonly counter: number };
  /** Whether this identity has had a session from this relay (6.3). */
  readonly registered: boolean;
  /** SECRET (sealed). The session, sealed under a key from the seed, hex. */
  readonly session: string | null;
  /** Per list id (hex). */
  readonly lists: Readonly<Record<string, ListState>>;
}

/** A new device's state: a fresh device id and a clock at `(0, 0)` (2.2.2). */
export function newDeviceState(origin: string, seed: Uint8Array, recoverySecret: Uint8Array | null): DeviceState {
  return {
    version: 1,
    origin,
    seed: toHex(seed),
    recoverySecret: recoverySecret === null ? null : toHex(recoverySecret),
    device: toHex(uuidV4(random(16))),
    clock: { wallMs: '0', counter: 0 },
    registered: false,
    session: null,
    lists: {},
  };
}

/** Reads a stored state, checking its shape. */
export function readDeviceState(json: unknown): DeviceState {
  const s = json as DeviceState;
  const hex = (v: unknown, n: number): boolean => typeof v === 'string' && v.length === 2 * n && /^[0-9a-f]*$/.test(v);
  if (
    s === null ||
    typeof s !== 'object' ||
    s.version !== 1 ||
    typeof s.origin !== 'string' ||
    !hex(s.seed, 32) ||
    !(s.recoverySecret === null || hex(s.recoverySecret, 32)) ||
    !hex(s.device, 16) ||
    typeof s.clock?.wallMs !== 'string' ||
    typeof s.clock?.counter !== 'number' ||
    typeof s.lists !== 'object'
  ) {
    throw new Error('the stored state does not read');
  }
  return s;
}

// The session token is a secret, kept sealed (6-relay.md §6.3 Sessions).
// The key is this reader's own: nobody else reads what a device stores.
const SESSION_INFO = label('todomu-reader/v1/stored-session');

function sessionKey(seed: Uint8Array): Uint8Array {
  return hkdf(seed, undefined, SESSION_INFO);
}

export function sealSession(seed: Uint8Array, session: Session): string {
  const plain = utf8(
    JSON.stringify({ ...session, subject: toHex(session.subject), list: session.list === null ? null : toHex(session.list) }),
  );
  const nonce = random(NONCE_LEN);
  return toHex(concat(nonce, aeadSeal(sessionKey(seed), nonce, SESSION_INFO, plain)));
}

/** The stored session, or null if it doesn't open. */
export function openSession(seed: Uint8Array, sealed: string): Session | null {
  try {
    const b = fromHex(sealed);
    const plain = aeadOpen(sessionKey(seed), b.subarray(0, NONCE_LEN), SESSION_INFO, b.subarray(NONCE_LEN));
    const j = JSON.parse(fromUtf8(plain));
    return { ...j, subject: fromHex(j.subject), list: j.list === null ? null : fromHex(j.list) };
  } catch (e) {
    if (e instanceof KeyError || e instanceof SyntaxError) return null;
    throw e;
  }
}

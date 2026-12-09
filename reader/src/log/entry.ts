/**
 * Stored entries and receive stamps (4-log.md §4.2) and log entries
 * (§4.3): decoding and encoding.
 *
 * Browser-safe: no Node APIs.
 */

import { concat, readU32be, u32be } from '../bytes.ts';
import { PostcardError, Reader, Writer } from '../postcard.ts';

/** Why a stored entry or log entry doesn't decode (§4.3.8). */
export class EntryError extends Error {
  /** `UnsupportedVersion` (with {@link version}) or `Malformed`. */
  override readonly name: 'UnsupportedVersion' | 'Malformed';
  readonly version: number | undefined;

  constructor(name: 'UnsupportedVersion' | 'Malformed', detail?: string, version?: number) {
    super(detail === undefined ? name : `${name}: ${detail}`);
    this.name = name;
    this.version = version;
  }

  /** As the vectors write it: `UnsupportedVersion(2)` or `Malformed`. */
  get display(): string {
    return this.name === 'UnsupportedVersion' ? `UnsupportedVersion(${this.version})` : 'Malformed';
  }
}

/** The stamp version (`RECEIVED_V1`). */
export const RECEIVED_V1 = 0x01;
/** The log entry version (`ENTRY_ENCODING_V1`). */
export const ENTRY_ENCODING_V1 = 0x01;
/** The first byte of a snapshot's blob (`SNAPSHOT_MARK`). */
export const SNAPSHOT_MARK = 0xfe;
/** The grace after the end of the hour (`PIN_GRACE_MS`). */
export const PIN_GRACE_MS = 600_000;
const HOUR_MS = 3_600_000;

// ---------------------------------------------------------------------------
// Log entries (§4.3)

export type GrantTo = { readonly member: Uint8Array } | { readonly link: Uint8Array };

export type LogEntry =
  | { readonly kind: 'Op'; readonly blob: Uint8Array }
  | { readonly kind: 'Snapshot'; readonly snapshot: Uint8Array }
  | {
      readonly kind: 'KeyEpoch';
      readonly announcement: Uint8Array;
      readonly memberWraps: readonly (readonly [Uint8Array, Uint8Array])[];
      readonly linkWraps: readonly (readonly [Uint8Array, Uint8Array])[];
    }
  | {
      readonly kind: 'KeyGrant';
      readonly to: GrantTo;
      readonly wraps: readonly (readonly [number, Uint8Array])[];
      readonly signerSign: Uint8Array;
      readonly signerAgree: Uint8Array;
      readonly signature: Uint8Array;
    }
  | { readonly kind: 'Owners'; readonly statement: Uint8Array }
  | { readonly kind: 'Invite'; readonly to: Uint8Array; readonly sealed: Uint8Array }
  | { readonly kind: 'Moved'; readonly statement: Uint8Array };

/** Tags of §4.3.2. A snapshot is tag 0 with a blob starting `0xFE`. */
export const ENTRY_TAGS = { Op: 0, KeyEpoch: 1, KeyGrant: 2, Owners: 3, Invite: 4, Moved: 5 } as const;

/**
 * Decodes a log entry. Bytes after the entry are ignored (§4.3.1). Throws
 * {@link EntryError}.
 */
export function decodeEntry(bytes: Uint8Array): LogEntry {
  if (bytes.length === 0) throw new EntryError('Malformed', 'empty entry');
  if (bytes[0] !== ENTRY_ENCODING_V1) throw new EntryError('UnsupportedVersion', undefined, bytes[0]);
  const r = new Reader(bytes.subarray(1));
  try {
    const tag = r.variant();
    switch (tag) {
      case 0: {
        const blob = r.bytes();
        if (blob.length > 0 && blob[0] === SNAPSHOT_MARK) return { kind: 'Snapshot', snapshot: blob.slice(1) };
        return { kind: 'Op', blob };
      }
      case 1: {
        const announcement = r.bytes();
        const memberWraps = r.seq((r) => [r.fixed(32), r.bytes()] as const);
        const linkWraps = r.seq((r) => [r.uuid(), r.bytes()] as const);
        return { kind: 'KeyEpoch', announcement, memberWraps, linkWraps };
      }
      case 2: {
        const toTag = r.variant();
        let to: GrantTo;
        if (toTag === 0) to = { member: r.fixed(32) };
        else if (toTag === 1) to = { link: r.uuid() };
        else throw new EntryError('Malformed', `grant target ${toTag}`);
        const wraps = r.seq((r) => [r.varU32(), r.bytes()] as const);
        const signerSign = r.fixed(32);
        const signerAgree = r.fixed(32);
        const signature = r.bytes();
        if (signature.length !== 64) throw new EntryError('Malformed', `signature of ${signature.length} bytes`);
        return { kind: 'KeyGrant', to, wraps, signerSign, signerAgree, signature };
      }
      case 3:
        return { kind: 'Owners', statement: r.bytes() };
      case 4: {
        const to = r.fixed(32);
        return { kind: 'Invite', to, sealed: r.bytes() };
      }
      case 5:
        return { kind: 'Moved', statement: r.bytes() };
      default:
        throw new EntryError('Malformed', `unknown tag ${tag}`);
    }
  } catch (e) {
    if (e instanceof PostcardError) throw new EntryError('Malformed', e.message);
    throw e;
  }
}

/** Encodes a log entry, in the shortest form. */
export function encodeEntry(entry: LogEntry): Uint8Array {
  const w = new Writer().u8(ENTRY_ENCODING_V1);
  switch (entry.kind) {
    case 'Op':
      w.variant(0).bytes(entry.blob);
      break;
    case 'Snapshot':
      w.variant(0).bytes(concat(Uint8Array.of(SNAPSHOT_MARK), entry.snapshot));
      break;
    case 'KeyEpoch':
      w.variant(1)
        .bytes(entry.announcement)
        .seq(entry.memberWraps, (w, [u, b]) => w.fixed(u, 32).bytes(b))
        .seq(entry.linkWraps, (w, [l, b]) => w.uuid(l).bytes(b));
      break;
    case 'KeyGrant':
      w.variant(2);
      if ('member' in entry.to) w.variant(0).fixed(entry.to.member, 32);
      else w.variant(1).uuid(entry.to.link);
      w.seq(entry.wraps, (w, [e, b]) => w.varU32(e).bytes(b))
        .fixed(entry.signerSign, 32)
        .fixed(entry.signerAgree, 32)
        .bytes(entry.signature);
      break;
    case 'Owners':
      w.variant(3).bytes(entry.statement);
      break;
    case 'Invite':
      w.variant(4).fixed(entry.to, 32).bytes(entry.sealed);
      break;
    case 'Moved':
      w.variant(5).bytes(entry.statement);
      break;
  }
  return w.finish();
}

// ---------------------------------------------------------------------------
// Stored entries (§4.2)

/** A stored entry as the relay serves it. */
export interface Received {
  /** Hours since the Unix epoch, by the relay's clock. */
  readonly hour: number;
  /** The log entry's bytes, as uploaded. */
  readonly entryBytes: Uint8Array;
}

/**
 * Reads a stored entry's stamp. Throws {@link EntryError}.
 * Empty is `Malformed`, then the version (`UnsupportedVersion`), then
 * the length (`Malformed`), as 4.2 says.
 */
export function decodeReceived(bytes: Uint8Array): Received {
  if (bytes.length === 0) throw new EntryError('Malformed', 'empty stored entry');
  if (bytes[0] !== RECEIVED_V1) throw new EntryError('UnsupportedVersion', undefined, bytes[0]);
  if (bytes.length < 5) throw new EntryError('Malformed', 'stored entry shorter than 5 bytes');
  return { hour: readU32be(bytes, 1), entryBytes: bytes.subarray(5) };
}

/** `01 ‖ hour(4, BE) ‖ entry`. */
export function encodeReceived(hour: number, entryBytes: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(RECEIVED_V1), u32be(hour), entryBytes);
}

/** `floor(ms / 3 600 000)`. */
export function hourOf(ms: number): number {
  return Math.floor(ms / HOUR_MS);
}

/** The cap: `(hour + 1) × 3 600 000 + 600 000`. */
export function latestMs(hour: number): number {
  return (hour + 1) * HOUR_MS + PIN_GRACE_MS;
}

/** `min(wall_ms, latest_ms)`. */
export function capWallMs(wallMs: bigint, hour: number): bigint {
  const latest = BigInt(latestMs(hour));
  return wallMs < latest ? wallMs : latest;
}

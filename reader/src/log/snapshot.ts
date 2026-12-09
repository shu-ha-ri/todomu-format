/**
 * Snapshots (4-log.md §4.8): the head, the body, the key history and the
 * sealed state's layout.
 *
 * Browser-safe: no Node APIs.
 */

import { concat, equal, readU64be, u64be } from '../bytes.ts';
import { PostcardError, Reader, Writer } from '../postcard.ts';
import { ed25519Sign as edSign, label, sha256, verifyStrict as edVerifyStrict } from '../keys/index.ts';
import { userIdOf, type Identity } from './keys.ts';
import type { Hlc, SnapshotAdmin } from './model.ts';

/** `SNAPSHOT_V1`. */
export const SNAPSHOT_V1 = 0x01;
/** The head's length. */
export const SNAPSHOT_HEAD_LEN = 217;
/** `MAX_SNAPSHOT_ENTRY`: 16 MiB. */
export const MAX_SNAPSHOT_ENTRY = 16 * 1024 * 1024;

/** One item of the key history (§4.8.1). */
export type HistoryItem =
  | { readonly kind: 'Epoch'; readonly position: number; readonly bytes: Uint8Array }
  | { readonly kind: 'Owners'; readonly position: number; readonly bytes: Uint8Array }
  | { readonly kind: 'Moved'; readonly position: number; readonly bytes: Uint8Array; readonly pin: Uint8Array | null };

export interface SnapshotBody {
  readonly framing: readonly HistoryItem[];
  readonly epoch: number;
  readonly memberWraps: readonly (readonly [Uint8Array, Uint8Array])[];
  readonly linkWraps: readonly (readonly [Uint8Array, Uint8Array])[];
  readonly sealed: Uint8Array;
}

export interface Snapshot {
  readonly listId: Uint8Array;
  readonly position: number;
  readonly chain: Uint8Array;
  readonly bodyHash: Uint8Array;
  readonly writerSign: Uint8Array;
  readonly writerAgree: Uint8Array;
  readonly writer: Uint8Array;
  readonly body: SnapshotBody;
}

/** A snapshot that fails 4.8.4's first table: `BadSnapshot(why)`. */
export class SnapshotError extends Error {
  readonly why: string;

  constructor(why: string) {
    super(why);
    this.name = 'SnapshotError';
    this.why = why;
  }
}

function readHistoryItem(r: Reader): HistoryItem {
  const tag = r.variant();
  // Positions are u64 varints, kept as numbers (exact below 2^53).
  const position = Number(r.varU64());
  if (tag === 0) return { kind: 'Epoch', position, bytes: r.bytes() };
  if (tag === 1) return { kind: 'Owners', position, bytes: r.bytes() };
  if (tag === 2) {
    const bytes = r.bytes();
    return { kind: 'Moved', position, bytes, pin: r.option((r) => r.bytes()) };
  }
  throw new PostcardError('out-of-range', `history item ${tag}`);
}

function writeHistoryItem(w: Writer, item: HistoryItem): void {
  if (item.kind === 'Epoch') w.variant(0).varU64(item.position).bytes(item.bytes);
  else if (item.kind === 'Owners') w.variant(1).varU64(item.position).bytes(item.bytes);
  else w.variant(2).varU64(item.position).bytes(item.bytes).option(item.pin, (w, p) => w.bytes(p));
}

/** Two key histories, item by item and byte by byte. */
export function historiesEqual(a: readonly HistoryItem[], b: readonly HistoryItem[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((x, i) => {
    const w1 = new Writer();
    writeHistoryItem(w1, x);
    const w2 = new Writer();
    writeHistoryItem(w2, b[i]!);
    return equal(w1.finish(), w2.finish());
  });
}

/** Decodes a snapshot's body. Throws a postcard error. */
export function decodeSnapshotBody(body: Uint8Array): SnapshotBody {
  const r = new Reader(body);
  const framing = r.seq(readHistoryItem);
  const epoch = r.varU32();
  const memberWraps = r.seq((r) => [r.fixed(32), r.bytes()] as const);
  const linkWraps = r.seq((r) => [r.uuid(), r.bytes()] as const);
  const sealed = r.bytes();
  // Bytes after `sealed` are ignored (4.8.1); they are still hashed.
  return { framing, epoch, memberWraps, linkWraps, sealed };
}

/** Encodes a snapshot's body. */
export function encodeSnapshotBody(body: SnapshotBody): Uint8Array {
  return new Writer()
    .seq(body.framing, writeHistoryItem)
    .varU32(body.epoch)
    .seq(body.memberWraps, (w, [u, b]) => w.fixed(u, 32).bytes(b))
    .seq(body.linkWraps, (w, [l, b]) => w.uuid(l).bytes(b))
    .bytes(body.sealed)
    .finish();
}

/**
 * Parses a snapshot (`Snapshot::parse`): 4.8.4's first table, in order.
 * `position` is where the entry sits. Throws {@link SnapshotError}.
 */
export function parseSnapshot(snapshot: Uint8Array, listId: Uint8Array, position: number): Snapshot {
  if (snapshot.length < SNAPSHOT_HEAD_LEN || snapshot[0] !== SNAPSHOT_V1) throw new SnapshotError('unreadable snapshot head');
  const writerSign = snapshot.slice(89, 121);
  const writerAgree = snapshot.slice(121, 153);
  // Only the writer's `sign` key is checked, by the signature (4.4.3).
  if (!edVerifyStrict(writerSign, concat(label('todomu/v1/snapshot\0'), snapshot.subarray(0, 153)), snapshot.subarray(153, 217))) {
    throw new SnapshotError('bad snapshot signature');
  }
  const sListId = snapshot.slice(1, 17);
  if (!equal(sListId, listId)) throw new SnapshotError('snapshot of another list');
  const sPosition = readU64be(snapshot, 17);
  if (sPosition !== BigInt(position)) throw new SnapshotError('snapshot out of place');
  const bodyHash = snapshot.slice(57, 89);
  const bodyBytes = snapshot.subarray(SNAPSHOT_HEAD_LEN);
  if (!equal(sha256(bodyBytes), bodyHash)) throw new SnapshotError("snapshot body doesn't match its head");
  let body: SnapshotBody;
  try {
    body = decodeSnapshotBody(bodyBytes);
  } catch (e) {
    if (e instanceof PostcardError) throw new SnapshotError('unreadable snapshot body');
    throw e;
  }
  return {
    listId: sListId,
    position,
    chain: snapshot.slice(25, 57),
    bodyHash,
    writerSign,
    writerAgree,
    writer: userIdOf(writerSign, writerAgree),
    body,
  };
}

/** Writes a snapshot: head ‖ body, the head signed by `writer`. */
export function writeSnapshot(
  writer: Identity,
  listId: Uint8Array,
  position: number,
  chain: Uint8Array,
  body: SnapshotBody,
): Uint8Array {
  const bodyBytes = encodeSnapshotBody(body);
  const head = concat(Uint8Array.of(SNAPSHOT_V1), listId, u64be(position), chain, sha256(bodyBytes), writer.sign, writer.agree);
  const sig = edSign(writer.signSeed, concat(label('todomu/v1/snapshot\0'), head));
  return concat(head, sig, bodyBytes);
}

// ---------------------------------------------------------------------------
// The sealed state (§4.8.2)

export interface SnapshotState {
  readonly keys: readonly (readonly [number, Uint8Array])[];
  readonly epochUsers: readonly (readonly Uint8Array[])[];
  readonly epochLinks: readonly (readonly Uint8Array[])[];
  readonly epochClassic: readonly boolean[];
  readonly writers: readonly (readonly [Uint8Array, readonly (readonly [Uint8Array, number])[]])[];
  readonly admin: SnapshotAdmin;
  readonly ops: readonly Uint8Array[];
}

function readHlc(r: Reader): Hlc {
  return { wallMs: r.varU64(), counter: r.varU32(), device: r.uuid() };
}

/**
 * Decodes the sealed state's plaintext: `0x01 ‖ postcard(StateWire)`.
 * Returns null for a version this reader doesn't know or bytes that don't
 * decode: a state it can't open (4.8.2).
 */
export function decodeSnapshotState(plaintext: Uint8Array): SnapshotState | null {
  if (plaintext.length === 0 || plaintext[0] !== 0x01) return null;
  const r = new Reader(plaintext.subarray(1));
  try {
    const keys = r.seq((r) => [r.varU32(), r.fixed(32)] as const);
    const epochUsers = r.seq((r) => r.seq((r) => r.fixed(32)));
    const epochLinks = r.seq((r) => r.seq((r) => r.uuid()));
    const epochClassic = r.seq((r) => r.bool());
    const writers = r.seq((r) => [r.fixed(32), r.seq((r) => [r.uuid(), r.varU32()] as const)] as const);
    const created = r.bool();
    const members = r.seq((r) => {
      const user = r.fixed(32);
      const sign = r.fixed(32);
      const agree = r.fixed(32);
      const role = r.variant();
      if (role > 2) throw new PostcardError('out-of-range', `role ${role}`);
      return { user, sign, agree, role, displayName: r.option((r) => r.text()) };
    });
    const links = r.seq((r) => ({
      id: r.uuid(),
      createdBy: r.fixed(32),
      label: r.option((r) => r.text()),
      revoked: r.bool(),
      authKey: r.fixed(32),
      agreeKey: r.fixed(32),
    }));
    const removals = r.seq((r) => ({ user: r.fixed(32), by: r.option((r) => r.fixed(32)), when: readHlc(r) }));
    const recovery = r.seq((r) => ({ user: r.fixed(32), key: r.fixed(32), pin: r.option((r) => r.bytes()) }));
    const moves = r.seq((r) => ({ old: r.fixed(32), new: r.fixed(32) }));
    const kemKeys = r.seq((r) => ({ user: r.fixed(32), key: r.bytes() }));
    const ops = r.seq((r) => r.bytes());
    return {
      keys,
      epochUsers,
      epochLinks,
      epochClassic,
      writers,
      admin: { created, members, links, removals, recovery, moves, kemKeys },
      ops,
    };
  } catch (e) {
    if (e instanceof PostcardError) return null;
    throw e;
  }
}

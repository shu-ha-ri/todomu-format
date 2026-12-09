/**
 * The sealed envelope (4-log.md §4.4): the sealed blob (§4.4.1), its
 * padding (§4.4.2) and the signed inner envelope (§4.4.3). Opening and
 * sealing.
 *
 * Browser-safe: no Node APIs.
 */

import { concat, equal, readU32be, u32be } from '../bytes.ts';
import { KeyError, aeadOpen, aeadSeal, ed25519Sign as edSign, label, pad, random as randomBytes, unpad, verifyStrict as edVerifyStrict } from '../keys/index.ts';
import { userIdOf } from './keys.ts';

/** `SEALED_V1`. */
export const SEALED_V1 = 0x01;
/** `ENVELOPE_V1`. */
export const ENVELOPE_V1 = 0x01;
/** `OP_CONTEXT`. */
export const OP_CONTEXT = 'todomu/v1/list-log-op';
/** `SNAPSHOT_CONTEXT`. */
export const SNAPSHOT_CONTEXT = 'todomu/v1/list-snapshot';
/** Version, epoch, nonce and tag: every blob is at least this long. */
export const BLOB_OVERHEAD = 45;

export type EnvelopeErrorName =
  | 'Malformed'
  | 'UnsupportedVersion'
  | 'UnknownEpoch'
  | 'DecryptionFailed'
  | 'UnknownSigner'
  | 'BadSignature';

/** Why a blob or an inner envelope doesn't open. */
export class EnvelopeError extends Error {
  override readonly name: EnvelopeErrorName;

  constructor(name: EnvelopeErrorName, detail?: string) {
    super(detail === undefined ? name : `${name}: ${detail}`);
    this.name = name;
  }
}

// ---------------------------------------------------------------------------
// The sealed blob (§4.4.1)

/** `"todomu/v1/item" ‖ 0x01 ‖ list_id(16) ‖ epoch(4) ‖ context`. */
export function blobAad(listId: Uint8Array, epoch: number, context: string): Uint8Array {
  return concat(label('todomu/v1/item'), Uint8Array.of(0x01), listId, u32be(epoch), label(context));
}

/**
 * Reads a blob's version and epoch (§4.4.1, step 1), unauthenticated.
 * Throws `Malformed` (empty, or shorter than 5) or `UnsupportedVersion`.
 */
export function blobEpoch(blob: Uint8Array): number {
  if (blob.length === 0) throw new EnvelopeError('Malformed', 'empty blob');
  if (blob[0] !== SEALED_V1) throw new EnvelopeError('UnsupportedVersion', `blob version ${blob[0]}`);
  if (blob.length < 5) throw new EnvelopeError('Malformed', 'blob shorter than 5 bytes');
  return readU32be(blob, 1);
}

/**
 * Opens a sealed blob (§4.4.1, steps 1–5). `keyFor` gives the key of an
 * epoch, or undefined. Returns the epoch and the unpadded plaintext.
 */
export function openBlob(
  blob: Uint8Array,
  listId: Uint8Array,
  context: string,
  keyFor: (epoch: number) => Uint8Array | undefined,
): { epoch: number; plaintext: Uint8Array } {
  const epoch = blobEpoch(blob);
  if (blob.length < BLOB_OVERHEAD) throw new EnvelopeError('Malformed', 'blob shorter than 45 bytes');
  const key = keyFor(epoch);
  if (key === undefined) throw new EnvelopeError('UnknownEpoch', `epoch ${epoch}`);
  let padded: Uint8Array;
  try {
    padded = aeadOpen(key, blob.subarray(5, 29), blobAad(listId, epoch, context), blob.subarray(29));
  } catch (e) {
    if (e instanceof KeyError) throw new EnvelopeError('DecryptionFailed');
    throw e;
  }
  try {
    return { epoch, plaintext: unpad(padded) };
  } catch (e) {
    if (e instanceof KeyError) throw new EnvelopeError('Malformed', 'bad padding');
    throw e;
  }
}

/** Seals `plaintext` (padded first). A fresh nonce unless one is given. */
export function sealBlob(
  key: Uint8Array,
  listId: Uint8Array,
  epoch: number,
  context: string,
  plaintext: Uint8Array,
  nonce: Uint8Array = randomBytes(24),
): Uint8Array {
  const sealed = aeadSeal(key, nonce, blobAad(listId, epoch, context), pad(plaintext));
  return concat(Uint8Array.of(SEALED_V1), u32be(epoch), nonce, sealed);
}

// ---------------------------------------------------------------------------
// The signed inner envelope (§4.4.3)

export type Author =
  | { readonly kind: 'member'; readonly userId: Uint8Array }
  | {
      readonly kind: 'guest';
      readonly linkId: Uint8Array;
      readonly guestKey: Uint8Array;
      readonly certSig: Uint8Array;
    };

/** The author's bytes: `0x01 ‖ user_id` or `0x02 ‖ link_id ‖ guest_key ‖ guest_cert_sig`. */
export function authorBytes(author: Author): Uint8Array {
  return author.kind === 'member'
    ? concat(Uint8Array.of(0x01), author.userId)
    : concat(Uint8Array.of(0x02), author.linkId, author.guestKey, author.certSig);
}

/** The signer directory (§4.4.3 step 3), built from the judged state. */
export interface SignerDirectory {
  /** A member's keys, if their record's keys give their `UserId`. */
  member(userId: Uint8Array): { sign: Uint8Array; agree: Uint8Array } | undefined;
  /** A live link's auth key: not revoked, its creator still a member. */
  link(linkId: Uint8Array): Uint8Array | undefined;
}

/** The message an op's signature covers. */
export function opSignedMessage(
  listId: Uint8Array,
  epoch: number,
  context: string,
  author: Uint8Array,
  payload: Uint8Array,
): Uint8Array {
  const ctx = label(context);
  return concat(label('todomu/v1/op\0'), listId, u32be(epoch), u32be(ctx.length), ctx, author, payload);
}

/** `"todomu/v1/guest-cert\0" ‖ list_id ‖ link_id ‖ guest_key`. */
export function guestCertMessage(listId: Uint8Array, linkId: Uint8Array, guestKey: Uint8Array): Uint8Array {
  return concat(label('todomu/v1/guest-cert\0'), listId, linkId, guestKey);
}

/** An opened inner envelope. */
export interface Opened {
  readonly epoch: number;
  readonly author: Author;
  readonly payload: Uint8Array;
}

/** Splits the inner envelope: version, author, signature, payload (§4.4.3 steps 1–2). */
export function splitInner(inner: Uint8Array): { author: Author; authorRaw: Uint8Array; signature: Uint8Array; payload: Uint8Array } {
  if (inner.length === 0) throw new EnvelopeError('Malformed', 'empty envelope');
  if (inner[0] !== ENVELOPE_V1) throw new EnvelopeError('UnsupportedVersion', `envelope version ${inner[0]}`);
  if (inner.length < 2) throw new EnvelopeError('Malformed', 'no author');
  const kind = inner[1]!;
  let authorLen: number;
  if (kind === 0x01) authorLen = 33;
  else if (kind === 0x02) authorLen = 113;
  else throw new EnvelopeError('Malformed', `author kind ${kind}`);
  if (inner.length < 1 + authorLen + 64) throw new EnvelopeError('Malformed', 'short envelope');
  const authorRaw = inner.slice(1, 1 + authorLen);
  const author: Author =
    kind === 0x01
      ? { kind: 'member', userId: authorRaw.slice(1, 33) }
      : { kind: 'guest', linkId: authorRaw.slice(1, 17), guestKey: authorRaw.slice(17, 49), certSig: authorRaw.slice(49, 113) };
  return {
    author,
    authorRaw,
    signature: inner.slice(1 + authorLen, 1 + authorLen + 64),
    payload: inner.slice(1 + authorLen + 64),
  };
}

/**
 * Opens a blob and the inner envelope inside it (§4.4.1, §4.4.3), checking
 * the signer against `directory`. Throws {@link EnvelopeError}.
 */
export function openEnvelope(
  blob: Uint8Array,
  listId: Uint8Array,
  context: string,
  keyFor: (epoch: number) => Uint8Array | undefined,
  directory: SignerDirectory,
): Opened {
  const { epoch, plaintext } = openBlob(blob, listId, context, keyFor);
  return openInner(plaintext, listId, epoch, context, directory);
}

/** Opens an inner envelope already taken out of its blob. */
export function openInner(
  inner: Uint8Array,
  listId: Uint8Array,
  epoch: number,
  context: string,
  directory: SignerDirectory,
): Opened {
  const { author, authorRaw, signature, payload } = splitInner(inner);
  let signKey: Uint8Array;
  if (author.kind === 'member') {
    const keys = directory.member(author.userId);
    if (keys === undefined) throw new EnvelopeError('UnknownSigner');
    // 4.4.3 step 3: keys that don't give the author's user id are
    // BadSignature; the judge's own directory never holds such keys.
    if (!equal(userIdOf(keys.sign, keys.agree), author.userId)) throw new EnvelopeError('BadSignature', 'keys');
    signKey = keys.sign;
  } else {
    const auth = directory.link(author.linkId);
    if (auth === undefined) throw new EnvelopeError('UnknownSigner');
    if (!edVerifyStrict(auth, guestCertMessage(listId, author.linkId, author.guestKey), author.certSig)) {
      throw new EnvelopeError('BadSignature', 'guest certificate');
    }
    signKey = author.guestKey;
  }
  if (!edVerifyStrict(signKey, opSignedMessage(listId, epoch, context, authorRaw, payload), signature)) {
    throw new EnvelopeError('BadSignature');
  }
  return { epoch, author, payload };
}

/** Who seals: a member's signing seed, or a guest's key and certificate. */
export type Sealer =
  | { readonly kind: 'member'; readonly userId: Uint8Array; readonly signSeed: Uint8Array }
  | {
      readonly kind: 'guest';
      readonly linkId: Uint8Array;
      readonly guestSeed: Uint8Array;
      readonly guestKey: Uint8Array;
      readonly certSig: Uint8Array;
    };

/** Signs `payload` and seals it (§4.4): the blob of an `Op` entry. */
export function sealEnvelope(
  key: Uint8Array,
  listId: Uint8Array,
  epoch: number,
  context: string,
  sealer: Sealer,
  payload: Uint8Array,
  nonce?: Uint8Array,
): Uint8Array {
  const author: Author =
    sealer.kind === 'member'
      ? { kind: 'member', userId: sealer.userId }
      : { kind: 'guest', linkId: sealer.linkId, guestKey: sealer.guestKey, certSig: sealer.certSig };
  const raw = authorBytes(author);
  const seed = sealer.kind === 'member' ? sealer.signSeed : sealer.guestSeed;
  const signature = edSign(seed, opSignedMessage(listId, epoch, context, raw, payload));
  const inner = concat(Uint8Array.of(ENVELOPE_V1), raw, signature, payload);
  return sealBlob(key, listId, epoch, context, inner, nonce);
}

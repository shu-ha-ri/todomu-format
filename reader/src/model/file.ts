/**
 * The file chunk cipher (1-model.md §1.10.1).
 *
 * Browser-safe: no Node APIs.
 */

import { concat, equal, u32be, utf8 } from '../bytes.ts';
import { KeyError, aeadOpen, aeadSeal, hkdf, sha256 } from '../keys/primitives.ts';
import type { Bytes } from './types.ts';

/** Plaintext bytes per chunk: 1 MiB. */
export const CHUNK_SIZE = 1024 * 1024;
const LABEL = utf8('todomu/v1/file-chunk');
const VERSION = 0x01;

function chunkKey(key: Bytes): Bytes {
  return hkdf(key, undefined, LABEL);
}

function nonceAndAad(fileId: Bytes, index: number, last: boolean): { nonce: Bytes; aad: Bytes } {
  const l = Uint8Array.of(last ? 1 : 0);
  const i = u32be(index);
  return {
    nonce: concat(fileId, i, l, new Uint8Array(3)),
    aad: concat(LABEL, Uint8Array.of(0x00, VERSION), fileId, i, l),
  };
}

/** How many chunks a file of `size` bytes has: `max(1, ceil(size / 1 MiB))`. */
export function chunkCount(size: bigint): number {
  const m = BigInt(CHUNK_SIZE);
  return size === 0n ? 1 : Number((size + m - 1n) / m);
}

/** One sealed chunk. */
export function sealChunk(key: Bytes, fileId: Bytes, index: number, last: boolean, plaintext: Bytes): Bytes {
  const { nonce, aad } = nonceAndAad(fileId, index, last);
  const sealed = aeadSeal(chunkKey(key), nonce, aad, plaintext);
  return concat(Uint8Array.of(VERSION), sealed);
}

/** Seals a whole file: its chunks, in order, and their hashes. */
export function sealFile(key: Bytes, fileId: Bytes, plaintext: Bytes): { chunks: Bytes[]; hashes: Bytes[] } {
  const n = chunkCount(BigInt(plaintext.length));
  const chunks: Bytes[] = [];
  for (let i = 0; i < n; i++) {
    const part = plaintext.subarray(i * CHUNK_SIZE, Math.min(plaintext.length, (i + 1) * CHUNK_SIZE));
    chunks.push(sealChunk(key, fileId, i, i === n - 1, part));
  }
  return { chunks, hashes: chunks.map((c) => sha256(c)) };
}

/**
 * Opens chunk `index` of a file record (`key`, `fileId`, `size`,
 * `hashes`). Returns null when it is refused: the hash count doesn't fit
 * the size, the index is out of range, the hash doesn't match (checked
 * before decrypting), the length is wrong, the version isn't `0x01`, or
 * the AEAD fails. `last` comes from the chunk's place in `hashes`.
 */
export function openChunk(
  key: Bytes,
  fileId: Bytes,
  size: bigint,
  hashes: readonly Bytes[],
  index: number,
  chunk: Bytes,
): Bytes | null {
  const count = chunkCount(size);
  if (hashes.length !== count || index < 0 || index >= count) return null;
  if (!equal(sha256(chunk), hashes[index]!)) return null;
  const last = index === count - 1;
  const plainLen = last ? Number(size - BigInt(count - 1) * BigInt(CHUNK_SIZE)) : CHUNK_SIZE;
  if (chunk.length !== plainLen + 17) return null;
  if (chunk[0] !== VERSION) return null;
  const { nonce, aad } = nonceAndAad(fileId, index, last);
  try {
    return aeadOpen(chunkKey(key), nonce, aad, chunk.subarray(1));
  } catch (e) {
    if (e instanceof KeyError) return null;
    throw e;
  }
}

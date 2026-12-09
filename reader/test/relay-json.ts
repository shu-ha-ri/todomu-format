/**
 * Relay values as 6-relay.json writes them (`variant`/`route` plus
 * snake_case fields, bytes as hex), for the relay tests and scripts.
 */

import { toHex } from '../src/bytes.ts';
import type { Request, Response } from '../src/relay/index.ts';

const hex = toHex;

/** A response as the vectors write it: `variant` plus snake_case fields. */
export function responseJson(r: Response): Record<string, unknown> {
  switch (r.variant) {
    case 'Challenge':
      return {
        variant: r.variant,
        origin: r.origin,
        purpose: r.purpose,
        nonce: hex(r.nonce),
        issued_at_ms: r.issuedAtMs,
        pow_bits: r.powBits,
      };
    case 'Session':
      return { variant: r.variant, token: r.token, expires_in_ms: r.expiresInMs, list: r.list && hex(r.list) };
    case 'Lists':
      return {
        variant: r.variant,
        lists: r.lists.map((l) => ({ id: hex(l.id), len: l.len, creator: hex(l.creator), invite: l.invite })),
      };
    case 'Appended':
      return { variant: r.variant, len: r.len };
    case 'Entries':
      return { variant: r.variant, entries: r.entries.map(hex), len: r.len, base: r.base };
    case 'Done':
      return { variant: r.variant };
    case 'Changed':
      return { variant: r.variant, lists: r.lists.map(hex) };
    case 'Error':
      return { variant: r.variant, code: r.code, retry_after_ms: r.retryAfterMs };
    case 'Compacted':
      return r.retryAfterMs === null
        ? { variant: r.variant, code: 'NoAccess', base: r.base }
        : { variant: r.variant, code: 'NoAccess', base: r.base, retry_after_ms: r.retryAfterMs };
    case 'Pairing':
      return { variant: r.variant, blob: hex(r.blob) };
    case 'WebPushKey':
      return { variant: r.variant, key: hex(r.key) };
    case 'Moves':
      return { variant: r.variant, statements: r.statements.map(hex) };
    case 'Chunk':
      return { variant: r.variant, chunk: hex(r.chunk) };
    case 'Have':
      return { variant: r.variant, have: [...r.have] };
    case 'Wanted':
      return { variant: r.variant, lists: r.lists.map((l) => ({ list: hex(l.list), hashes: l.hashes.map(hex) })) };
    case 'Help':
      return { variant: r.variant, parts: r.parts.map(hex) };
  }
}

/** A request as the vectors write it: `route` plus snake_case fields. */
export function requestJson(r: Request): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(r)) {
    const key = k.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
    out[key] = jsonValue(v);
  }
  return out;
}

function jsonValue(v: unknown): unknown {
  if (v instanceof Uint8Array) return hex(v);
  if (Array.isArray(v)) return v.map(jsonValue);
  if (v !== null && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, jsonValue(x)]));
  }
  return v;
}


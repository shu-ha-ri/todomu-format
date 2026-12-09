/**
 * Owner statements (4-log.md §4.5.2): parse, verify and sign.
 *
 * Browser-safe: no Node APIs.
 */

import { KeyError, makeOwnersStatement, readOwnersStatement } from '../keys/index.ts';
import { StatementError, type Identity, type PublicIdentity } from './keys.ts';

/** `OWNERS_V1`. */
export const OWNERS_V1 = 0x01;

export interface OwnerStatement {
  readonly listId: Uint8Array;
  /** The statement's number. */
  readonly number: number;
  readonly signer: PublicIdentity;
  readonly signerUserId: Uint8Array;
  readonly owners: readonly Uint8Array[];
}

/**
 * Parses and verifies an owner statement. Throws a {@link StatementError}:
 * `UnsupportedVersion`, `Malformed`, or `BadSignature`.
 */
export function parseOwners(wire: Uint8Array): OwnerStatement {
  if (wire.length === 0) throw new StatementError('Malformed', 'empty statement');
  if (wire[0] !== OWNERS_V1) throw new StatementError('UnsupportedVersion');
  try {
    const o = readOwnersStatement(wire);
    return { listId: o.listId, number: o.number, signer: o.signer, signerUserId: o.signerUserId, owners: o.owners };
  } catch (e) {
    if (!(e instanceof KeyError)) throw e;
    throw new StatementError(e.reason === 'bad-signature' ? 'BadSignature' : 'Malformed', e.message);
  }
}

/** Writes and signs an owner statement. `owners` are sorted here. */
export function signOwners(signer: Identity, listId: Uint8Array, number: number, owners: readonly Uint8Array[]): Uint8Array {
  return makeOwnersStatement(signer, { listId, number, owners });
}

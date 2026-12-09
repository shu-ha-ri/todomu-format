/**
 * Links and the keys they carry (5-keys.md): share links, their keys and
 * guest certificates (§5.6); contact links, their ids and invite tags
 * (§5.8); the invitation link (§5.8); pairing links and the pairing blob
 * (§5.3).
 */

import { concat, fromUtf8, toHex, utf8 } from '../bytes.ts';
import { trim as trimWhiteSpace } from '../model/text.ts';
import { authMessage, type AuthChallenge, type PublicIdentity, checkKeys } from './identity.ts';
import {
  KeyError,
  NONCE_LEN,
  TAG_LEN,
  aeadOpen,
  aeadSeal,
  base64url,
  constantTimeEqual,
  ed25519Public,
  ed25519Sign,
  fromBase64url,
  hkdf,
  hmacSha256,
  isContributory,
  kemKeyPair,
  label,
  random as osRandom,
  verifyStrict,
  x25519Agree,
  x25519Public,
  type Random,
} from './primitives.ts';

// ---------------------------------------------------------------- URL pieces

/**
 * A link's text split at its first `#`: what comes before (without a
 * query string) and the fragment, or no fragment.
 */
function splitLink(text: string): { path: string; fragment: string | null } {
  const hash = text.indexOf('#');
  const before = hash < 0 ? text : text.slice(0, hash);
  const q = before.indexOf('?');
  return { path: q < 0 ? before : before.slice(0, q), fragment: hash < 0 ? null : text.slice(hash + 1) };
}

/** Decodes a fragment of exactly `chars` characters to `bytes` bytes. */
function fragmentBytes(fragment: string, chars: number, bytes: number): Uint8Array {
  if (fragment.length !== chars) throw new KeyError('bad-link', `fragment of ${fragment.length} characters`);
  const out = fromBase64url(fragment);
  if (out.length !== bytes) throw new KeyError('bad-link', `fragment of ${out.length} bytes`);
  return out;
}

function trimBase(base: string): string {
  return base.endsWith('/') ? base.slice(0, -1) : base;
}

/**
 * A UUID in any form the reference accepts (§5.6): simple (32 hex digits),
 * hyphenated, braced or `urn:uuid:`; hex in either case.
 * Braced and urn wrap the hyphenated form, hex is in either case, and
 * the `urn:uuid:` prefix is lower case only (§5.6's table).
 */
export function parseUuid(text: string): Uint8Array {
  let t = text;
  if (t.startsWith('urn:uuid:')) t = t.slice(9);
  else if (t.startsWith('{') && t.endsWith('}')) t = t.slice(1, -1);
  else if (/^[0-9A-Fa-f]{32}$/.test(t)) return hexBytes(t);
  if (!/^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/.test(t)) {
    throw new KeyError('bad-link', `not a UUID: ${JSON.stringify(text)}`);
  }
  return hexBytes(t.replaceAll('-', ''));
}

function hexBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

// ---------------------------------------------------------------- share links (§5.6)

/** A share link's keys, derived from its secret and id. */
export interface LinkKeys {
  readonly linkId: Uint8Array;
  readonly secret: Uint8Array;
  /** The Ed25519 auth key's seed, and its public half. */
  readonly authSeed: Uint8Array;
  readonly auth: Uint8Array;
  readonly agreeSecret: Uint8Array;
  readonly agree: Uint8Array;
  readonly kem: { readonly ek: Uint8Array; readonly dk: Uint8Array };
}

/** Derives a link's keys from its secret, salted with its id. */
export function linkKeys(secret: Uint8Array, linkId: Uint8Array): LinkKeys {
  if (secret.length !== 32) throw new KeyError('bad-length', 'link secret');
  if (linkId.length !== 16) throw new KeyError('bad-length', 'link id');
  const authSeed = hkdf(secret, linkId, label('todomu/v1/link-auth'));
  const agreeSecret = hkdf(secret, linkId, label('todomu/v1/link-agree'));
  return {
    linkId: linkId.slice(),
    secret: secret.slice(),
    authSeed,
    auth: ed25519Public(authSeed),
    agreeSecret,
    agree: x25519Public(agreeSecret),
    kem: kemKeyPair(hkdf(secret, linkId, label('todomu/v1/link-kem'), 64)),
  };
}

/** What a share URL carries. */
export interface ShareUrl {
  readonly linkId: Uint8Array;
  readonly secret: Uint8Array;
  readonly listId: Uint8Array;
  /** The creator's user id. */
  readonly creator: Uint8Array;
}

/** `<base>/l/<link_id, 32 lower-case hex>#base64url(secret ‖ list_id ‖ creator)`. */
export function formatShareUrl(base: string, link: ShareUrl): string {
  return `${trimBase(base)}/l/${toHex(link.linkId)}#${base64url(concat(link.secret, link.listId, link.creator))}`;
}

/**
 * Parses a share URL (§5.6): the fragment is required, exactly 107
 * characters of canonical base64url, 80 bytes; the link id is the path
 * segment after the last `/l/`, ignoring a query string and one trailing
 * `/`; more path after it is refused. The host isn't checked.
 */
export function parseShareUrl(url: string): ShareUrl {
  const { path, fragment } = splitLink(url);
  if (fragment === null) throw new KeyError('bad-link', 'no fragment');
  const at = path.lastIndexOf('/l/');
  if (at < 0) throw new KeyError('bad-link', 'no /l/ in the path');
  let id = path.slice(at + 3);
  if (id.endsWith('/')) id = id.slice(0, -1);
  if (id.includes('/')) throw new KeyError('bad-link', 'more path after the link id');
  const linkId = parseUuid(id);
  const b = fragmentBytes(fragment, 107, 80);
  return { linkId, secret: b.slice(0, 32), listId: b.slice(32, 48), creator: b.slice(48, 80) };
}

export const GUEST_CERT_DOMAIN = label('todomu/v1/guest-cert\0');

export function guestCertMessage(listId: Uint8Array, linkId: Uint8Array, guestKey: Uint8Array): Uint8Array {
  return concat(GUEST_CERT_DOMAIN, listId, linkId, guestKey);
}

/** A browser's own guest key: `random(32)` as an Ed25519 seed. */
export function newGuestKey(rng: Random = osRandom): { seed: Uint8Array; public: Uint8Array } {
  const seed = rng(32);
  return { seed, public: ed25519Public(seed) };
}

/** The link's auth key certifies a guest key. */
export function signGuestCert(link: LinkKeys, listId: Uint8Array, guestKey: Uint8Array): Uint8Array {
  return ed25519Sign(link.authSeed, guestCertMessage(listId, link.linkId, guestKey));
}

/** Checks a guest certificate with the link record's auth key (strictly). */
export function verifyGuestCert(
  authKey: Uint8Array,
  listId: Uint8Array,
  linkId: Uint8Array,
  guestKey: Uint8Array,
  signature: Uint8Array,
): boolean {
  return verifyStrict(authKey, guestCertMessage(listId, linkId, guestKey), signature);
}

/** A guest signs a sign-in challenge (purpose 3) with its link's auth key. */
export function signAuthAsGuest(link: LinkKeys, c: AuthChallenge): Uint8Array {
  return ed25519Sign(link.authSeed, authMessage(c));
}

// ---------------------------------------------------------------- contact links (§5.8)

export interface ContactLink extends PublicIdentity {
  /** 16 bytes. */
  readonly secret: Uint8Array;
  /** `HMAC-SHA256(secret, "todomu/v1/contact-link-id")[0..16]`. */
  readonly linkId: Uint8Array;
}

/** A contact link's id, which names it without giving its secret. */
export function contactLinkId(secret: Uint8Array): Uint8Array {
  if (secret.length !== 16) throw new KeyError('bad-length', 'contact secret');
  return hmacSha256(secret, label('todomu/v1/contact-link-id')).slice(0, 16);
}

/** `<base>/contact#base64url(sign ‖ agree ‖ secret(16))`. */
export function formatContactLink(base: string, keys: PublicIdentity, secret: Uint8Array): string {
  return `${trimBase(base)}/contact#${base64url(concat(keys.sign, keys.agree, secret))}`;
}

/**
 * Reads a contact link: what follows the last `#` (or the whole text),
 * trimmed, MUST be 107 characters; the keys MUST be valid.
 */
export function parseContactLink(text: string): ContactLink {
  const hash = text.lastIndexOf('#');
  const fragment = trimWhiteSpace(hash < 0 ? text : text.slice(hash + 1));
  const b = fragmentBytes(fragment, 107, 80);
  const sign = b.slice(0, 32);
  const agree = b.slice(32, 64);
  const secret = b.slice(64, 80);
  checkKeys({ sign, agree }, 'contact link');
  return { sign, agree, secret, linkId: contactLinkId(secret) };
}

/** The tag that proves an invite came through a contact link. User ids, 32 bytes each. */
export function inviteTag(
  secret: Uint8Array,
  listId: Uint8Array,
  creator: Uint8Array,
  inviter: Uint8Array,
  invitee: Uint8Array,
): Uint8Array {
  return hmacSha256(secret, concat(label('todomu/v1/invite'), listId, creator, inviter, invitee));
}

/** Compares a tag with the one `secret` makes, in constant time. */
export function inviteTagMatches(
  tag: Uint8Array,
  secret: Uint8Array,
  listId: Uint8Array,
  creator: Uint8Array,
  inviter: Uint8Array,
  invitee: Uint8Array,
): boolean {
  return constantTimeEqual(tag, inviteTag(secret, listId, creator, inviter, invitee));
}

// ---------------------------------------------------------------- the invitation link (§5.8)

/** `<base>/join#base64url(list_id ‖ creator)`. */
export function formatInvitationLink(base: string, listId: Uint8Array, creator: Uint8Array): string {
  return `${trimBase(base)}/join#${base64url(concat(listId, creator))}`;
}

/**
 * Reads an invitation link (§5.8): what follows the last `#` (or the
 * whole text), trimmed of White_Space; nothing before it is checked.
 */
export function parseInvitationLink(text: string): { listId: Uint8Array; creator: Uint8Array } {
  const hash = text.lastIndexOf('#');
  const b = fragmentBytes(trimWhiteSpace(hash < 0 ? text : text.slice(hash + 1)), 64, 48);
  return { listId: b.slice(0, 16), creator: b.slice(16, 48) };
}

// ---------------------------------------------------------------- pairing (§5.3)

/** What a pairing link carries. */
export interface PairingLink {
  /** 16 bytes. */
  readonly channel: Uint8Array;
  /** The new device's one-time X25519 public key. */
  readonly public: Uint8Array;
}

/** `<base>/pair#base64url(channel(16) ‖ X25519(s, 9)(32))`. */
export function formatPairingLink(base: string, link: PairingLink): string {
  return `${trimBase(base)}/pair#${base64url(concat(link.channel, link.public))}`;
}

/**
 * Reads a pairing link (§5.3 step 1): trimmed of White_Space, split at the
 * first `#` (required: the fragment alone isn't read); what is before it,
 * every trailing `/` removed, ends in `/pair` (so a query is refused); the
 * fragment is exactly 64 characters and the key contributory.
 */
export function parsePairingLink(url: string): PairingLink {
  const b = fragmentBytes(trimmedFragment(url, '/pair', false), 64, 48);
  const pk = b.slice(16, 48);
  if (!isContributory(pk)) throw new KeyError('bad-key', 'low-order key');
  return { channel: b.slice(0, 16), public: pk };
}

/**
 * The fragment of a pairing or help link (§5.3, §5.13): the text trimmed
 * of Unicode White_Space and split at its first `#`. Before the `#`, with
 * every trailing `/` removed, the text MUST end in `suffix` (a help link's
 * may also be empty). Without a `#`, the whole text is the fragment if
 * `aloneOk`, else the link is refused.
 */
export function trimmedFragment(text: string, suffix: string, aloneOk: boolean): string {
  const t = trimWhiteSpace(text);
  const hash = t.indexOf('#');
  if (hash < 0) {
    if (aloneOk) return t;
    throw new KeyError('bad-link', 'no #');
  }
  const before = t.slice(0, hash).replace(/\/+$/, '');
  if (!(aloneOk && t.slice(0, hash) === '') && !before.endsWith(suffix)) {
    throw new KeyError('bad-link', before.includes('?') ? 'a query' : `not ${suffix}`);
  }
  return t.slice(hash + 1);
}

/** A new device's pairing request: the channel, its one-time secret and the link's public part. */
export function newPairingRequest(rng: Random = osRandom): { channel: Uint8Array; secret: Uint8Array; public: Uint8Array } {
  const secret = rng(32);
  return { channel: rng(16), secret, public: x25519Public(secret) };
}

/** What a pairing blob carries. */
export interface PairingPayload {
  readonly seed: Uint8Array;
  /** 32 bytes, or null for an identity without one. */
  readonly recoverySecret: Uint8Array | null;
  /** The relay's origin. */
  readonly origin: string;
}

export const PAIRING_PAYLOAD_MAX = 2048;

function pairingKey(shared: Uint8Array, ephPk: Uint8Array, devicePk: Uint8Array, channel: Uint8Array): Uint8Array {
  return hkdf(shared, concat(ephPk, devicePk), concat(label('todomu/v1/pairing'), channel));
}

/** Seals the identity to a pairing link (the device that holds it). */
export function sealPairing(
  payload: PairingPayload,
  to: PairingLink,
  rnd: { eph?: Uint8Array; nonce?: Uint8Array } = {},
  rng: Random = osRandom,
): Uint8Array {
  if (payload.seed.length !== 32) throw new KeyError('bad-length', 'seed');
  const rs = payload.recoverySecret;
  if (rs !== null && rs.length !== 32) throw new KeyError('bad-length', 'recovery secret');
  const plain = concat(payload.seed, Uint8Array.of(rs === null ? 0 : 32), rs ?? new Uint8Array(0), utf8(payload.origin));
  if (plain.length > PAIRING_PAYLOAD_MAX) throw new KeyError('too-long', `payload of ${plain.length} bytes`);
  const eph = rnd.eph ?? rng(32);
  const ephPk = x25519Public(eph);
  const nonce = rnd.nonce ?? rng(NONCE_LEN);
  const key = pairingKey(x25519Agree(eph, to.public), ephPk, to.public, to.channel);
  return concat(Uint8Array.of(0x01), ephPk, nonce, aeadSeal(key, nonce, concat(Uint8Array.of(0x01), to.channel), plain));
}

/**
 * Opens a pairing blob with the new device's stored request (`channel(16)
 * ‖ X25519 secret(32)`), and reads `seed ‖ n ‖ secret ‖ origin`.
 * A payload over 2048 bytes is read: the limit binds the sealer (§5.3
 * step 3). The recovery secret is kept unchecked.
 */
export function openPairing(request: Uint8Array, blob: Uint8Array): PairingPayload {
  if (request.length !== 48) throw new KeyError('bad-length', 'pairing request');
  if (blob.length === 0 || blob[0] !== 0x01) throw new KeyError('unknown-version', 'pairing blob');
  if (blob.length < 1 + 32 + NONCE_LEN + TAG_LEN) throw new KeyError('bad-length', 'pairing blob');
  const channel = request.subarray(0, 16);
  const secret = request.subarray(16, 48);
  const devicePk = x25519Public(secret);
  const ephPk = blob.subarray(1, 33);
  let shared: Uint8Array;
  try {
    shared = x25519Agree(secret, ephPk);
  } catch {
    throw new KeyError('decryption-failed');
  }
  const plain = aeadOpen(
    pairingKey(shared, ephPk, devicePk, channel),
    blob.subarray(33, 57),
    concat(Uint8Array.of(0x01), channel),
    blob.subarray(57),
  );
  if (plain.length < 33) throw new KeyError('bad-payload', 'too short');
  const n = plain[32]!;
  if (n !== 0 && n !== 32) throw new KeyError('bad-payload', `n is ${n}`);
  if (plain.length < 33 + n) throw new KeyError('bad-payload', 'too short for the secret');
  return {
    seed: plain.slice(0, 32),
    recoverySecret: n === 32 ? plain.slice(33, 65) : null,
    origin: fromUtf8(plain.subarray(33 + n)),
  };
}

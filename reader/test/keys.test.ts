/**
 * Every vector kind of docs/spec/vectors/5-keys.json, through src/keys.
 * A refusal matches any refusal (vectors README, 5-keys.json); only
 * `first_unknown_word` must match as well.
 */

import assert from 'node:assert/strict';
import { fromHex, toHex } from '../src/bytes.ts';
import {
  Identity,
  KeyError,
  PhraseError,
  combineParts,
  commitsTo,
  encodePhrase,
  inboxOf,
  inviteCameThrough,
  keyCommitment,
  linkKeys,
  openHelp,
  openInvite,
  openLinkWrap,
  openMemberWrap,
  openPairing,
  parseContactLink,
  parsePairingLink,
  parseShareUrl,
  readKeyAnnouncement,
  readOwnersStatement,
  readPhrase,
  readRecoveryPin,
  readSignedKemKey,
  recoveryPublicKey,
  verifyKeyGrant,
  verifyMove,
  type GrantTarget,
} from '../src/keys/index.ts';
import { testVectors } from './vectors.ts';

const h = fromHex;
const hx = toHex;

/** Runs `fn`; on a refusal vector it must throw a KeyError, else its result is compared. */
function outcome<T>(expect: any, fn: () => T, check: (r: T) => void): void {
  if (expect !== null && typeof expect === 'object' && 'refused' in expect) {
    assert.throws(fn, KeyError, `expected a refusal: ${expect.refused}`);
    return;
  }
  check(fn());
}

testVectors('5-keys', 'phrase-encode', (v) => {
  assert.equal(encodePhrase(v.input.kind, h(v.input.data)), v.expect.phrase);
});

testVectors('5-keys', 'phrase-read', (v) => {
  if ('refused' in v.expect) {
    assert.throws(
      () => readPhrase(v.input.text),
      (e: unknown) => e instanceof PhraseError && e.firstUnknownWord === v.expect.first_unknown_word,
    );
    return;
  }
  const r = readPhrase(v.input.text);
  assert.deepEqual({ kind: r.kind, data: hx(r.data), seed: hx(r.seed) }, v.expect);
});

testVectors('5-keys', 'identity-keys', (v) => {
  const id = new Identity(h(v.input.seed));
  assert.deepEqual(
    {
      sign: hx(id.sign),
      agree: hx(id.agree),
      user_id: hx(id.userId),
      kem_ek: hx(id.kem.ek),
      signed_kem_key: hx(id.signedKemKey()),
    },
    v.expect,
  );
});

testVectors('5-keys', 'recovery-secret', (v) => {
  const secret = h(v.input.recovery_secret);
  const id = Identity.fromRecoverySecret(secret);
  assert.deepEqual(
    { seed: hx(id.seed), user_id: hx(id.userId), recovery_key: hx(recoveryPublicKey(secret)) },
    v.expect,
  );
});

testVectors('5-keys', 'signed-kem-key', (v) => {
  outcome(v.expect, () => readSignedKemKey(h(v.input.bytes)), (r) => assert.equal(hx(r.userId), v.expect.user_id));
});

testVectors('5-keys', 'inbox', (v) => {
  const r = inboxOf(h(v.input.seed));
  assert.deepEqual({ list_id: hx(r.listId), epoch: r.epoch, key: hx(r.key) }, v.expect);
});

testVectors('5-keys', 'link-keys', (v) => {
  const k = linkKeys(h(v.input.secret), h(v.input.link_id));
  assert.deepEqual({ auth: hx(k.auth), agree: hx(k.agree), kem_ek: hx(k.kem.ek) }, v.expect);
});

testVectors('5-keys', 'key-commitment', (v) => {
  assert.equal(hx(keyCommitment(h(v.input.list_id), v.input.epoch, h(v.input.key))), v.expect.commitment);
});

testVectors('5-keys', 'member-wrap-open', (v) => {
  const id = new Identity(h(v.input.seed));
  outcome(
    v.expect,
    () => openMemberWrap(id, h(v.input.list_id), v.input.epoch, h(v.input.wrap)),
    (key) => assert.equal(hx(key), v.expect.key),
  );
});

testVectors('5-keys', 'link-wrap-open', (v) => {
  const link = linkKeys(h(v.input.secret), h(v.input.link_id));
  outcome(
    v.expect,
    () => openLinkWrap(link, h(v.input.list_id), v.input.epoch, h(v.input.wrap)),
    (key) => assert.equal(hx(key), v.expect.key),
  );
});

testVectors('5-keys', 'share-url-parse', (v) => {
  outcome(
    v.expect,
    () => parseShareUrl(v.input.url),
    (r) =>
      assert.deepEqual(
        { link_id: hx(r.linkId), secret: hx(r.secret), list_id: hx(r.listId), creator: hx(r.creator) },
        v.expect,
      ),
  );
});

testVectors('5-keys', 'key-announcement', (v) => {
  outcome(
    v.expect,
    () => readKeyAnnouncement(h(v.input.bytes)),
    (a) => {
      const got: Record<string, unknown> = {
        list_id: hx(a.listId),
        epoch: a.epoch,
        commitment: hx(a.commitment),
        reason: a.reason,
        signer_user_id: hx(a.signerUserId),
        recipients: a.recipients.map(hx),
        links: a.links.map(hx),
      };
      if (v.input.key !== undefined) got['commits'] = commitsTo(a, h(v.input.key));
      assert.deepEqual(got, v.expect);
    },
  );
});

testVectors('5-keys', 'key-grant', (v) => {
  const t = v.input.target;
  const target: GrantTarget = 'member' in t ? { member: h(t.member) } : { link: h(t.link) };
  outcome(
    v.expect,
    () =>
      verifyKeyGrant({
        listId: h(v.input.list_id),
        target,
        wraps: v.input.wraps.map((w: { epoch: number; wrap: string }) => ({ epoch: w.epoch, wrap: h(w.wrap) })),
        signerSign: h(v.input.signer_sign),
        signerAgree: h(v.input.signer_agree),
        signature: h(v.input.signature),
      }),
    (user) => assert.equal(hx(user), v.expect.signer_user_id),
  );
});

testVectors('5-keys', 'owners-statement', (v) => {
  outcome(
    v.expect,
    () => readOwnersStatement(h(v.input.bytes)),
    (s) =>
      assert.deepEqual(
        { list_id: hx(s.listId), number: s.number, signer_user_id: hx(s.signerUserId), owners: s.owners.map(hx) },
        v.expect,
      ),
  );
});

testVectors('5-keys', 'pairing-link', (v) => {
  outcome(
    v.expect,
    () => parsePairingLink(v.input.url),
    (r) => assert.deepEqual({ channel: hx(r.channel), public: hx(r.public) }, v.expect),
  );
});

testVectors('5-keys', 'pairing-open', (v) => {
  outcome(
    v.expect,
    () => openPairing(h(v.input.request), h(v.input.blob)),
    (p) =>
      assert.deepEqual(
        { seed: hx(p.seed), recovery_secret: p.recoverySecret === null ? null : hx(p.recoverySecret), origin: p.origin },
        v.expect,
      ),
  );
});

testVectors('5-keys', 'contact-link', (v) => {
  outcome(
    v.expect,
    () => parseContactLink(v.input.url),
    (c) =>
      assert.deepEqual(
        { sign: hx(c.sign), agree: hx(c.agree), secret: hx(c.secret), link_id: hx(c.linkId) },
        v.expect,
      ),
  );
});

testVectors('5-keys', 'invite-open', (v) => {
  const me = new Identity(h(v.input.seed));
  outcome(
    v.expect,
    () => openInvite(me, h(v.input.list_id), h(v.input.sealed)),
    (inv) =>
      assert.deepEqual(
        {
          creator: hx(inv.creator),
          inviter_user_id: hx(inv.inviterUserId),
          role: inv.role,
          kind: inv.kind,
          list_name: inv.listName,
          profile: inv.profile,
          through: inviteCameThrough(inv, h(v.input.contact_secret)),
          invite_id: hx(inv.inviteId),
        },
        v.expect,
      ),
  );
});

testVectors('5-keys', 'recovery-pin', (v) => {
  outcome(
    v.expect,
    () => readRecoveryPin(h(v.input.bytes)),
    (p) => assert.deepEqual({ user_id: hx(p.userId), recovery: hx(p.recovery) }, v.expect),
  );
});

testVectors('5-keys', 'move', (v) => {
  outcome(
    v.expect,
    () => verifyMove(h(v.input.bytes), h(v.input.pinned_recovery)),
    (m) =>
      assert.deepEqual(
        { old_user_id: hx(m.oldUserId), new_user_id: hx(m.newUserId), new_recovery: hx(m.newRecovery) },
        v.expect,
      ),
  );
});

testVectors('5-keys', 'helper-combine', (v) => {
  outcome(
    v.expect,
    () => combineParts(v.input.parts.map(h)),
    (r) => assert.deepEqual({ recovery_secret: hx(r.recoverySecret), owner: hx(r.owner) }, v.expect),
  );
});

testVectors('5-keys', 'help-open', (v) => {
  outcome(v.expect, () => openHelp(h(v.input.request), h(v.input.blob)), (part) => assert.equal(hx(part), v.expect.part));
});

/**
 * The writing side of src/keys and its state helpers: what this reader
 * makes, it reads back; the bookkeeping of §5.4, §5.5, §5.7 and §5.12
 * behaves as the spec's sentences say. (The vectors are in keys.test.ts.)
 */

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { compare, concat, fromHex, toHex } from '../src/bytes.ts';
import * as K from '../src/keys/index.ts';

const person = (n: number) => new K.Identity(new Uint8Array(32).fill(n));
const LIST = fromHex('11111111111141119111111111111111');
const KEY = new Uint8Array(32).fill(0x22);
const seq = (start: number) => {
  let i = start;
  return (n: number) => new Uint8Array(n).map(() => i++ & 255);
};

describe('primitives', () => {
  test('base64url round-trips every length and refuses what is not canonical', () => {
    for (let n = 0; n < 20; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + n) & 255);
      assert.deepEqual(K.fromBase64url(K.base64url(b)), b);
    }
    assert.throws(() => K.fromBase64url('AB'), K.KeyError); // trailing bits of "B" not zero
    assert.throws(() => K.fromBase64url('AA=='), K.KeyError);
    assert.throws(() => K.fromBase64url('A+'), K.KeyError);
    assert.throws(() => K.fromBase64url('AAAAA'), K.KeyError);
  });

  test('strict verification refuses a non-canonical S and a small-order key', () => {
    const id = person(1);
    const msg = new Uint8Array([1, 2, 3]);
    const sig = id.signBytes(msg);
    assert.ok(K.verifyStrict(id.sign, msg, sig));
    // S + L: the same point equation, a non-canonical S.
    const L = (1n << 252n) + 27742317777372353535851937790883648493n;
    let s = 0n;
    for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(sig[i]!);
    s += L;
    const bad = sig.slice();
    for (let i = 32; i < 64; i++, s >>= 8n) bad[i] = Number(s & 255n);
    assert.equal(s, 0n);
    assert.equal(K.verifyStrict(id.sign, msg, bad), false);
    // The identity point as a public key is of small order.
    const identityPoint = fromHex('01' + '00'.repeat(31));
    assert.equal(K.isValidEd25519Public(identityPoint), false);
    assert.equal(K.verifyStrict(identityPoint, msg, sig), false);
  });

  test('X25519 refuses an all-zero shared secret', () => {
    assert.equal(K.isContributory(new Uint8Array(32)), false);
    assert.equal(K.isContributory(person(1).agree), true);
    assert.throws(() => K.x25519Agree(new Uint8Array(32).fill(7), new Uint8Array(32)), K.KeyError);
  });
});

describe('the identity', () => {
  test('a new recovery secret never reads as a seed phrase', () => {
    let calls = 0;
    // The first draw has agreeing checksums (vector a-seed-whose-checksums-agree-has-no-phrase).
    const rng = (n: number) => (calls++ === 0 ? fromHex('0061' + '00'.repeat(30)) : new Uint8Array(n).fill(0x5a));
    const s = K.newRecoverySecret(rng);
    assert.equal(calls, 2);
    const back = K.readPhrase(K.encodePhrase('recovery', s)!);
    assert.equal(back.kind, 'recovery');
    assert.deepEqual(back.data, s);
  });

  test('a phrase of an unknown word names its position, counting from 1', () => {
    const words = K.encodePhrase('seed', new Uint8Array(32).fill(1))!.split(' ');
    words[4] = 'abcd';
    assert.throws(() => K.readPhrase(words.join(' ')), (e: unknown) => e instanceof K.PhraseError && e.firstUnknownWord === 5);
  });

  test('the sign-in message and its signature', () => {
    const id = person(1);
    const c = { purpose: K.AuthPurpose.SignIn, issuedAtMs: 1_700_000_000_000, nonce: new Uint8Array(32).fill(9), origin: 'https://relay.example' };
    const m = K.authMessage(c);
    assert.equal(toHex(m.subarray(0, 15)), toHex(K.label('todomu/v1/auth\0')));
    assert.equal(m.length, 15 + 1 + 1 + 8 + 32 + 2 + 21);
    assert.ok(K.verifyAuth(id.sign, c, K.signAuth(id, c)));
    assert.equal(K.verifyAuth(id.sign, { ...c, purpose: 1 }, K.signAuth(id, c)), false);
  });

  test('keys must give the user id', () => {
    const a = person(1);
    assert.ok(K.keysGiveUserId(a, a.userId));
    assert.equal(K.keysGiveUserId({ sign: a.sign, agree: person(2).agree }, a.userId), false);
  });
});

describe('wraps', () => {
  test('member wraps of both versions open for their recipient only', () => {
    const to = person(2);
    for (const v of [1, 2] as const) {
      const w = K.makeMemberWrap(v, { agree: to.agree, ek: to.kem.ek }, LIST, 3, KEY);
      assert.equal(w.length, v === 1 ? K.WRAP_V1_LEN : K.WRAP_V2_LEN);
      assert.deepEqual(K.openMemberWrap(to, LIST, 3, w), KEY);
      assert.throws(() => K.openMemberWrap(person(3), LIST, 3, w), K.KeyError);
      assert.throws(() => K.openMemberWrap(to, LIST, 4, w), K.KeyError);
    }
  });

  test('sealing to a low-order key fails', () => {
    assert.throws(() => K.makeMemberWrap(1, { agree: new Uint8Array(32) }, LIST, 0, KEY), K.KeyError);
  });

  test('link wraps bind the link id', () => {
    const link = K.linkKeys(new Uint8Array(32).fill(0x33), fromHex('44444444444444448444444444444444'));
    const other = K.linkKeys(new Uint8Array(32).fill(0x33), fromHex('45454545454545458545454545454545'));
    for (const v of [1, 2] as const) {
      const w = K.makeLinkWrap(v, { agree: link.agree, ek: link.kem.ek }, link.linkId, LIST, 1, KEY);
      assert.deepEqual(K.openLinkWrap(link, LIST, 1, w), KEY);
      assert.throws(() => K.openLinkWrap(other, LIST, 1, w), K.KeyError);
    }
  });
});

describe('statements', () => {
  test('an announcement round-trips, sorted, and commits to its key', () => {
    const a = person(1);
    const bytes = K.makeKeyAnnouncement(a, {
      listId: LIST,
      epoch: 0,
      key: KEY,
      reason: K.Reason.Created,
      recipients: [person(2).userId, a.userId, a.userId],
      links: [],
    });
    assert.equal(bytes.length, 126 + 64 + 64);
    const r = K.readKeyAnnouncement(bytes);
    assert.ok(K.commitsTo(r, KEY));
    assert.equal(r.recipients.length, 2);
    assert.ok(compare(r.recipients[0]!, r.recipients[1]!) < 0);
    const tampered = bytes.slice();
    tampered[20] = tampered[20]! ^ 1;
    assert.throws(() => K.readKeyAnnouncement(tampered), K.KeyError);
  });

  test('an owner statement round-trips; an empty one is refused', () => {
    const a = person(1);
    const s = K.readOwnersStatement(K.makeOwnersStatement(a, { listId: LIST, number: 7, owners: [a.userId] }));
    assert.equal(s.number, 7);
    assert.equal(s.bytes.length, 153 + 32);
    assert.throws(() => K.makeOwnersStatement(a, { listId: LIST, number: 1, owners: [] }), K.KeyError);
  });

  test('a grant verifies only with its exact target and wraps', () => {
    const a = person(1);
    const g = K.makeKeyGrant(a, LIST, { member: person(2).userId }, [{ epoch: 0, wrap: new Uint8Array(105) }]);
    assert.deepEqual(K.verifyKeyGrant(g), a.userId);
    assert.throws(() => K.verifyKeyGrant({ ...g, target: { member: person(3).userId } }), K.KeyError);
  });

  test('a pin and a move, judged against the pinned key', () => {
    const oldSecret = new Uint8Array(32).fill(0x5a);
    const newSecret = new Uint8Array(32).fill(0x5b);
    const old = K.Identity.fromRecoverySecret(oldSecret);
    const nw = K.Identity.fromRecoverySecret(newSecret);
    const pin = K.makeRecoveryPin(old, oldSecret);
    assert.equal(pin.length, K.PIN_LEN);
    assert.deepEqual(K.readRecoveryPin(pin).recovery, K.recoveryPublicKey(oldSecret));
    const move = K.makeMove(old, oldSecret, nw, newSecret);
    assert.equal(move.length, K.MOVE_LEN);
    assert.deepEqual(K.verifyMove(move, K.recoveryPublicKey(oldSecret)).newUserId, nw.userId);
    assert.deepEqual(K.verifyMoveToMe(move, nw.userId).oldUserId, old.userId);
    assert.throws(() => K.verifyMoveToMe(move, old.userId), K.KeyError);

    const pins = new K.RecoveryPins();
    assert.deepEqual(pins.judgeMove(move), { refused: 'UnpinnedMove' });
    assert.ok(pins.pin(pin));
    assert.equal(pins.pin(K.makeRecoveryPin(old, newSecret)), false, 'the first pin counts');
    const v = pins.judgeMove(move);
    assert.ok('accepted' in v);
    assert.deepEqual(pins.judgeMove(move), { refused: 'MovedAlready' });
    assert.deepEqual(pins.pinned(nw.userId), K.recoveryPublicKey(newSecret));
    assert.equal(pins.current(old.userId), toHex(nw.userId));
    assert.deepEqual(new K.RecoveryPins().judgeMove(new Uint8Array(10)), { refused: 'BadMove' });
  });
});

describe('links', () => {
  test('a share URL round-trips, in every UUID form', () => {
    const link = { linkId: fromHex('44444444444444448444444444444444'), secret: KEY, listId: LIST, creator: person(1).userId };
    const url = K.formatShareUrl('https://todomu.app/', link);
    assert.deepEqual(K.parseShareUrl(url), link);
    const frag = url.slice(url.indexOf('#'));
    for (const id of ['{44444444-4444-4444-8444-444444444444}', 'urn:uuid:44444444-4444-4444-8444-444444444444', '44444444444444448444444444444444'.toUpperCase()]) {
      assert.deepEqual(K.parseShareUrl(`https://x/l/${id}${frag}`).linkId, link.linkId);
    }
    assert.throws(() => K.parseShareUrl(`https://x/l/${toHex(link.linkId)}/more${frag}`), K.KeyError);
  });

  test('a guest certificate is checked with the link auth key', () => {
    const link = K.linkKeys(new Uint8Array(32).fill(0x33), fromHex('44444444444444448444444444444444'));
    const guest = K.newGuestKey(seq(1));
    const cert = K.signGuestCert(link, LIST, guest.public);
    assert.ok(K.verifyGuestCert(link.auth, LIST, link.linkId, guest.public, cert));
    assert.equal(K.verifyGuestCert(link.auth, fromHex('12121212121242129212121212121212'), link.linkId, guest.public, cert), false);
  });

  test('contact, invitation, pairing and help links round-trip', () => {
    const p = person(2);
    const secret = new Uint8Array(16).fill(0x55);
    const c = K.parseContactLink(`  ${K.formatContactLink('https://todomu.app', p, secret)}\n`);
    assert.deepEqual([c.sign, c.agree, c.secret], [p.sign, p.agree, secret]);
    assert.deepEqual(K.parseInvitationLink(K.formatInvitationLink('https://t', LIST, p.userId)), { listId: LIST, creator: p.userId });
    const req = K.newPairingRequest(seq(9));
    assert.deepEqual(K.parsePairingLink(K.formatPairingLink('https://t', req)), { channel: req.channel, public: req.public });
    const help = K.newHelpRequest(seq(3));
    const link = K.formatHelpLink('https://t', help);
    assert.deepEqual(K.parseHelpLink(link), { requestId: help.requestId, public: help.public });
    assert.deepEqual(K.parseHelpLink(link.slice(link.indexOf('#') + 1)), { requestId: help.requestId, public: help.public });
    assert.throws(() => K.parseHelpLink(link.replace('/help', '/pair')), K.KeyError);
    assert.equal(K.helpWords(help).length, 5);
  });

  test('the pairing blob carries the seed, the secret and the origin', () => {
    const req = K.newPairingRequest(seq(9));
    const request = concat(req.channel, req.secret);
    for (const recoverySecret of [null, new Uint8Array(32).fill(0x5a)]) {
      const blob = K.sealPairing({ seed: KEY, recoverySecret, origin: 'https://relay.todomu.app' }, req);
      assert.deepEqual(K.openPairing(request, blob), { seed: KEY, recoverySecret, origin: 'https://relay.todomu.app' });
    }
    assert.throws(() => K.sealPairing({ seed: KEY, recoverySecret: null, origin: 'x'.repeat(2048) }, req), K.KeyError);
  });
});

describe('the sealed invite', () => {
  const inviter = person(1);
  const invitee = person(2);
  const secret = new Uint8Array(16).fill(0x55);
  const base = {
    listId: LIST,
    creator: inviter.userId,
    invitee,
    role: 2 as const,
    tag: K.inviteTag(secret, LIST, inviter.userId, inviter.userId, invitee.userId),
    listName: 'Groceries',
    profile: { name: 'Anna', avatar: 'fox', colour: 'green' },
    kind: 0 as 0 | 1 | 2,
  };

  test('round-trips, and the tag names the link', () => {
    const inv = K.openInvite(invitee, LIST, K.sealInvite(inviter, base));
    assert.equal(inv.listName, 'Groceries');
    assert.ok(K.inviteCameThrough(inv, secret));
    assert.equal(K.inviteCameThrough(inv, new Uint8Array(16)), false);
  });

  test('the sealer cleans the name and drops what is not valid', () => {
    const open = (over: Partial<typeof base> & { profile?: K.InviteProfile | null }) =>
      K.openInvite(invitee, LIST, K.sealInvite(inviter, { ...base, ...over }));
    assert.equal(open({ listName: 'Trip\nto\tRome' }).listName, 'Trip to Rome');
    assert.equal(open({ listName: 'a'.repeat(1023) + 'é' }).listName, 'a'.repeat(1023));
    assert.deepEqual(open({ profile: { name: 'Anna', avatar: 'Fox!', colour: 'green' } }).profile, { name: 'Anna', avatar: null, colour: 'green' });
    assert.equal(open({ profile: { name: 'Anna', avatar: 'fox', colour: '' } }).profile, null);
    assert.equal(open({ kind: 2, listName: '' }).kind, 2);
  });

  test('padding: 256 at least, then Padmé', () => {
    assert.deepEqual([K.paddedLen(1), K.paddedLen(256), K.paddedLen(257), K.paddedLen(513), K.paddedLen(1000)], [256, 256, 272, 544, 1024]);
    assert.deepEqual(K.unpad(K.pad(new Uint8Array([1, 0]))), new Uint8Array([1, 0]));
    assert.throws(() => K.unpad(new Uint8Array(4)), K.KeyError);
  });
});

describe('helpers', () => {
  test('every k of n parts rebuild the secret; fewer do not', () => {
    const secret = new Uint8Array(32).fill(0x5a);
    for (const n of [2, 3, 4, 5]) {
      const parts = K.splitSecret(secret, n, seq(n));
      const k = K.thresholdFor(n);
      for (let i = 0; i + k <= n; i++) assert.deepEqual(K.combineParts(parts.slice(i, i + k)).recoverySecret, secret);
      assert.throws(() => K.combineParts(parts.slice(0, k - 1)), K.KeyError);
    }
  });

  test('a mixed bag finds the split that is whole; parts of someone else stop it', () => {
    const secret = new Uint8Array(32).fill(0x5a);
    const a = K.splitSecret(secret, 3, seq(1));
    const b = K.splitSecret(secret, 5, seq(100));
    assert.deepEqual(K.recoverFromParts([b[0]!, a[0]!, b[1]!, a[2]!]).recoverySecret, secret);
    const other = K.splitSecret(new Uint8Array(32).fill(0x5b), 2, seq(7));
    assert.throws(() => K.recoverFromParts([a[0]!, a[1]!, other[0]!]), K.KeyError);
  });

  test('GF(2⁸): the AES field', () => {
    assert.equal(K.gfMul(0x57, 0x83), 0xc1); // FIPS 197 §4.2
    for (let a = 1; a < 256; a++) assert.equal(K.gfMul(a, K.gfInv(a)), 1);
  });

  test('a part sealed to a request opens with it', () => {
    const part = K.splitSecret(new Uint8Array(32).fill(0x5a), 2, seq(1))[0]!;
    const r = K.newHelpRequest(seq(50));
    const blob = K.sealHelp(part, r);
    assert.equal(blob.length, K.HELP_BLOB_LEN);
    assert.deepEqual(K.openHelp(concat(r.requestId, r.secret), blob), part);
  });
});

describe('keyring and key owners', () => {
  test('one key per epoch; past 2³²−1 refused', () => {
    const ring = new K.Keyring();
    ring.add(0, KEY);
    ring.add(0, KEY);
    assert.throws(() => ring.add(0, new Uint8Array(32)), K.KeyError);
    assert.throws(() => ring.add(2 ** 32, KEY), K.KeyError);
    ring.add(1, new Uint8Array(32));
    assert.equal(ring.current, 1);
  });

  test('a candidate counts only under a committing announcement', () => {
    const a = person(1);
    const b = person(2);
    const ann = K.readKeyAnnouncement(
      K.makeKeyAnnouncement(a, { listId: LIST, epoch: 0, key: KEY, reason: 1, recipients: [a.userId, b.userId], links: [] }),
    );
    const c = new K.KeyCandidates();
    c.add(0, new Uint8Array(32).fill(0x23)); // a relay's key
    assert.equal(c.committed(ann), undefined);
    c.addWrap({ identity: b }, LIST, 0, K.makeMemberWrap(1, b, LIST, 0, KEY));
    assert.deepEqual(c.committed(ann), KEY);
  });

  test('key owners follow the genesis, rotations, statements and moves', () => {
    const [a, b, c] = [person(1), person(2), person(3)];
    const ann = (by: K.Identity, epoch: number, recipients: Uint8Array[]) =>
      K.readKeyAnnouncement(K.makeKeyAnnouncement(by, { listId: LIST, epoch, key: KEY, reason: 2, recipients, links: [] }));
    const o = new K.KeyOwners();
    o.genesis(ann(a, 0, [a.userId, b.userId]));
    assert.deepEqual([...o.owners], [toHex(a.userId)]);
    o.statement([a.userId, b.userId], 1);
    assert.equal(o.nextStatement, 2);
    o.rotation(ann(a, 1, [b.userId, c.userId])); // a gave itself nothing
    assert.deepEqual([...o.owners], [toHex(b.userId)]);
    o.rotation(ann(b, 2, [c.userId])); // none left: the signer stays
    assert.deepEqual([...o.owners], [toHex(b.userId)]);
    o.move(b.userId, c.userId);
    assert.deepEqual([...o.owners], [toHex(c.userId)]);
  });

  test('epoch holders: announced and granted', () => {
    const [a, b] = [person(1), person(2)];
    const ann = K.readKeyAnnouncement(K.makeKeyAnnouncement(a, { listId: LIST, epoch: 0, key: KEY, reason: 1, recipients: [a.userId], links: [] }));
    const hold = new K.EpochHolders();
    hold.announced(ann);
    assert.deepEqual(hold.missing(b.userId, 1), [0]);
    hold.granted({ member: b.userId }, [0, 5]);
    assert.deepEqual(hold.missing(b.userId, 1), []);
  });
});

describe('roles and upkeep', () => {
  test('role numbers', () => {
    assert.equal(K.roleFromOp(0), 'owner');
    assert.equal(K.roleFromInvite(3), 'viewer');
    assert.equal(K.roleToInvite('editor'), 2);
    assert.equal(K.roleFromOp(3), undefined);
  });

  test('who may write what', () => {
    const tasks = { kind: 0 as const };
    assert.ok(K.mayWrite('task', { guest: true }, tasks));
    assert.equal(K.mayWrite('task', { role: 'viewer' }, tasks), false);
    assert.equal(K.mayWrite('task', { role: 'owner' }, { kind: 2 }), false);
    assert.ok(K.mayWrite('comment-delete', { role: 'owner' }, tasks));
    assert.equal(K.mayWrite('comment-delete', { role: 'editor' }, tasks), false);
    assert.ok(K.mayWrite('comment-delete', { role: 'editor' }, { kind: 0, isAuthor: true }));
    assert.ok(K.mayWrite('own-fields', { role: 'viewer' }, tasks));
    assert.ok(K.mayWrite('help-sent', { role: 'viewer' }, { kind: 2 }));
    assert.equal(K.mayWrite('share-link', { role: 'owner' }, { kind: 1 }), false);
    assert.equal(K.mayWrite('document', { role: 'editor' }, tasks), false);
    assert.ok(K.mayWrite('document', { role: 'editor' }, { kind: 1 }));
    assert.equal(K.mayWrite('list-extension', { guest: true }, tasks), false);
    assert.equal(K.mayWrite('task', { none: true }, tasks), false);
    assert.ok(K.keepsAnOwner(['viewer', null, 'owner']));
    assert.equal(K.keepsAnOwner(['editor', null]), false);
  });

  test('a link is live while not revoked and its creator is a member', () => {
    const members = new Set(['aa']);
    assert.ok(K.isLinkLive({ revoked: false, creator: 'aa' }, (u) => members.has(u)));
    assert.equal(K.isLinkLive({ revoked: false, creator: 'bb' }, (u) => members.has(u)), false);
    assert.equal(K.isLinkLive({ revoked: true, creator: 'aa' }, (u) => members.has(u)), false);
  });

  test('my key goes out once every device in use reads 0x02', () => {
    const wraps = new Map([['d1', 2], ['d2', 1]]);
    assert.equal(K.readyForHybrid('d1', new Map([['d2', 1000]]), 1500, wraps), false);
    assert.equal(K.readyForHybrid('d1', new Map([['d2', 700]]), 1500, wraps), true); // quiet for 800 hours
    assert.equal(K.readyForHybrid('d2', new Map(), 1500, wraps), false);
  });

  const base: K.UpkeepState = {
    epochCount: 1,
    currentHolders: { members: new Set(['aa', 'bb']), links: new Set() },
    members: [
      { user: 'aa', role: 'owner', publishedKey: true },
      { user: 'bb', role: 'editor', publishedKey: false },
    ],
    liveLinks: [],
    missing: new Map(),
    keyOwners: new Set(['aa']),
    nextStatement: 1,
    currentClassic: true,
    writesHybrid: true,
  };

  test('upkeep rotates away from someone removed, hybrid where published', () => {
    const p = K.planUpkeep({ ...base, members: [base.members[0]!], currentHolders: { members: new Set(['aa', 'bb']), links: new Set(['cc']) } });
    assert.deepEqual(p.rotate, { epoch: 1, reason: 2, members: [{ id: 'aa', version: 2 }], links: [] });
    const q = K.planUpkeep({ ...base, currentHolders: { members: new Set(['aa', 'bb']), links: new Set(['cc']) } });
    assert.equal(q.rotate?.reason, 3);
    assert.deepEqual(q.rotate?.members, [{ id: 'aa', version: 2 }, { id: 'bb', version: 1 }]);
  });

  test('upkeep switches to hybrid once everyone published and no link is live', () => {
    assert.equal(K.planUpkeep(base).rotate, undefined);
    const all = base.members.map((m) => ({ ...m, publishedKey: true }));
    assert.equal(K.planUpkeep({ ...base, members: all }).rotate?.reason, 4);
    assert.equal(K.planUpkeep({ ...base, members: all, liveLinks: ['cc'], currentHolders: { members: new Set(['aa', 'bb']), links: new Set(['cc']) } }).rotate, undefined);
  });

  test('upkeep grants in pieces of 32, and writes owner statements', () => {
    const epochs = Array.from({ length: 40 }, (_, i) => i);
    const p = K.planUpkeep({ ...base, epochCount: 41, missing: new Map([['bb', epochs]]) });
    assert.deepEqual(p.grants.map((g) => g.epochs.length), [32, 8]);
    assert.equal(p.owners, undefined);
    const q = K.planUpkeep({ ...base, members: [base.members[0]!, { ...base.members[1]!, role: 'owner' }] });
    assert.deepEqual(q.owners, { number: 1, owners: ['aa', 'bb'] });
  });

  test('a move hands the record over, or leaves the new one removed', () => {
    type M = { role: K.Role | null; user: string };
    const rekey = (m: M): M => ({ ...m, user: 'new' });
    const a = new Map<string, M>([['old', { role: 'owner', user: 'old' }]]);
    K.applyMoveToMembers(a, 'old', 'new', rekey);
    assert.deepEqual([...a], [['new', { role: 'owner', user: 'new' }]]);
    const b = new Map<string, M>([['old', { role: null, user: 'old' }]]);
    K.applyMoveToMembers(b, 'old', 'new', rekey);
    assert.deepEqual([...b], [['new', { role: null, user: 'new' }]]);
    const c = new Map<string, M>([['old', { role: 'owner', user: 'old' }], ['new', { role: 'viewer', user: 'new' }]]);
    K.applyMoveToMembers(c, 'old', 'new', rekey);
    assert.deepEqual([...c], [['new', { role: 'viewer', user: 'new' }]]);
  });
});

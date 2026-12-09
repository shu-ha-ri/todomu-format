/**
 * Section 1 (the data model): the 1-model.json vectors. Field writes go
 * through the op codec and a {@link ListReplica}, so "stands" means what
 * a reader reads back after merging the write.
 */

import assert from 'node:assert/strict';
import { fromHex, toHex } from '../src/bytes.ts';
import { ListReplica } from '../src/merge/index.ts';
import { inboxOf } from '../src/keys/index.ts';
import { documentKindName, openChunk, sealFile, tagName, type Attachment, type Hlc, type Place } from '../src/model/index.ts';
import { decodeOp, encodeOp, type FieldWrite, type Op } from '../src/ops/index.ts';
import { expandBytes, expandText, testVectors } from './vectors.ts';

const DEVICE = fromHex('d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0');
const LIST = fromHex('a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1');
const TASK = fromHex('b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2');
const DOC = fromHex('c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3');
const FILE = fromHex('e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4');
const VIEW = fromHex('f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5');

/** Keys and user id from the person vectors (their keys give the user id). */
const OWNER = {
  user: fromHex('bbc7c0c0fd87cf26bee1a8da783e68996bfeda061b5b0cb5ed406db0249cf29a'),
  keys: {
    sign: fromHex('ac265a43f012476439ea270ea8e987dda1590120bdb04c91ccaaa4d5651ca852'),
    agree: fromHex('997626500b98b2047067cd10f55ba847f36cc93339210b10903d80b70189675f'),
  },
};

const at = (ms: number): Hlc => ({ wallMs: BigInt(ms), counter: 0, device: DEVICE });

function field(name: string, key: number, value: unknown, id?: unknown): FieldWrite {
  return id === undefined ? { kept: false, key, name, value } : { kept: false, key, name, id, value };
}

/** An op, sent through the `0x02` codec so the write is what a reader would decode. */
function op(kind: number, ms: number, fields: FieldWrite[], id: Uint8Array | null = null): Op {
  return decodeOp(encodeOp({ hlc: at(ms), kind, id, parent: null, fields, head: null }, 2));
}

const createList = (fields: FieldWrite[] = []): Op => op(0, 1000, [field('Name', 0, 'L'), ...fields]);

// ---- tag names ----

testVectors<{ name: string | { repeat: string; times: number } }, { stored: string | null; write_stands: boolean }>(
  '1-model',
  'tag-name',
  (v) => {
    const name = expandText(v.input.name);
    assert.equal(tagName(name), v.expect.stored);
    const list = new ListReplica(LIST);
    list.apply(createList());
    list.apply(op(2, 2000, [field('Title', 0, 't'), field('Tag', 14, true, name)], TASK));
    assert.equal(list.task(TASK)!.tags.includes(name), v.expect.write_stands);
  },
);

// ---- field writes ----

interface JsonAttachment {
  chunks: number;
  media_type: string;
  name: string;
  places: ('relay' | { link: string } | { inline: string | { repeat: string; times: number } })[];
  size: number;
  thumbnail: string | { repeat: string; times: number } | null;
}

function attachmentFromJson(j: JsonAttachment): Attachment {
  const places: Place[] = j.places.map((p) =>
    p === 'relay' ? { type: 'Relay' } : 'link' in p ? { type: 'Link', url: p.link } : { type: 'Inline', bytes: expandBytes(p.inline) },
  );
  return {
    name: j.name,
    mediaType: j.media_type,
    size: BigInt(j.size),
    fileId: FILE,
    key: new Uint8Array(32).fill(0x44),
    chunks: Array.from({ length: j.chunks }, (_, i) => new Uint8Array(32).fill(i % 256)),
    thumbnail: j.thumbnail === null ? null : expandBytes(j.thumbnail),
    places,
  };
}

function view(name: string) {
  return { name, sortKey: 'V', lists: [], tags: [], dates: 0n, flaggedOnly: false, state: 0n, sort: 0n, group: 0n, extensions: [] };
}

testVectors<{ field: string; value: any }, { stands: boolean; profile?: unknown }>('1-model', 'field-write', (v) => {
  const { field: which, value } = v.input;
  const list = new ListReplica(LIST);
  const text = (): string => expandText(value);
  switch (which) {
    case 'list-name':
      list.apply(createList());
      list.apply(op(1, 2000, [field('Name', 0, text())]));
      assert.equal(list.list().name === text(), v.expect.stands);
      return;
    case 'task-title':
    case 'task-notes': {
      list.apply(createList());
      list.apply(op(2, 2000, [field('Title', 0, 't')], TASK));
      const f = which === 'task-title' ? field('Title', 0, text()) : field('Notes', 1, text());
      list.apply(op(3, 3000, [f], TASK));
      const t = list.task(TASK)!;
      assert.equal((which === 'task-title' ? t.title : t.notes) === text(), v.expect.stands);
      return;
    }
    case 'task-attachment': {
      list.apply(createList());
      list.apply(op(2, 2000, [field('Title', 0, 't'), field('Attachment', 13, attachmentFromJson(value), FILE)], TASK));
      assert.equal(list.task(TASK)!.attachments.length === 1, v.expect.stands);
      return;
    }
    case 'document-title':
    case 'file-text': {
      list.apply(createList([field('Kind', 25, 1)]));
      list.apply(op(4, 2000, [field('Title', 0, 'Passport'), field('Kind', 1, 0)], DOC));
      if (which === 'document-title') {
        list.apply(op(5, 3000, [field('Title', 0, text())], DOC));
        assert.equal(list.document(DOC)!.title === text(), v.expect.stands);
      } else {
        const file = attachmentFromJson({ chunks: 1, media_type: 'application/pdf', name: 'scan.pdf', places: ['relay'], size: 5, thumbnail: null });
        list.apply(op(5, 3000, [field('File', 5, file, FILE), field('FileText', 10, text(), FILE)], DOC));
        assert.equal(list.document(DOC)!.files[0]?.text === text(), v.expect.stands);
      }
      return;
    }
    case 'all-day-reminder-time':
      list.apply(createList([field('Personal', 6, true), field('AllDayReminderTime', 18, 600)]));
      list.apply(op(1, 2000, [field('AllDayReminderTime', 18, value)]));
      assert.equal(list.personalFields().allDayReminderTime === value, v.expect.stands);
      return;
    case 'my-profile':
      list.apply(createList([field('Personal', 6, true)]));
      list.apply(op(1, 2000, [field('MyProfile', 10, value)]));
      assert.equal(list.personalFields().myProfile !== null, v.expect.stands);
      if (v.expect.stands) assert.deepEqual(list.personalFields().myProfile, value);
      return;
    case 'saved-view-name':
      list.apply(createList([field('Personal', 6, true)]));
      list.apply(op(1, 2000, [field('View', 26, view(text()), VIEW)]));
      assert.equal(list.personalFields().views.get(toHex(VIEW))?.name === text(), v.expect.stands);
      return;
    case 'person': {
      list.apply(createList([field('Personal', 6, true)]));
      const user = fromHex(value.user);
      const person = { keys: { sign: fromHex(value.sign), agree: fromHex(value.agree) }, profile: value.profile };
      list.apply(op(1, 2000, [field('Person', 19, person, user)]));
      const got = list.personalFields().people.get(value.user);
      assert.equal(got !== undefined, v.expect.stands);
      if (v.expect.profile !== undefined) assert.deepEqual(got!.profile, v.expect.profile);
      return;
    }
    default:
      assert.fail(`unknown field ${which}`);
  }
});

// ---- comments ----

testVectors<{ text: string | { repeat: string; times: number } }, { accepted: boolean }>('1-model', 'comment-text', (v) => {
  const text = expandText(v.input.text);
  const author = { type: 'Member', user: OWNER.user } as const;
  const list = new ListReplica(LIST);
  const member = { user: OWNER.user, keys: OWNER.keys, role: 'Owner', displayName: null };
  const ctx = { author, creator: OWNER.user };
  assert.equal(list.receive(op(0, 1000, [field('Name', 0, 'L'), field('Member', 4, member, OWNER.user)]), ctx).accepted, true);
  assert.equal(list.receive(op(2, 2000, [field('Title', 0, 't')], TASK), ctx).accepted, true);
  const comment = fromHex('c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0');
  const r = list.receive(op(3, 3000, [field('Title', 0, 'u'), field('Comment', 16, { author, text }, comment)], TASK), ctx);
  assert.equal(r.accepted, v.expect.accepted);
  // A refused op is refused whole: the title change doesn't stand either.
  const t = list.task(TASK)!;
  assert.equal(t.title, v.expect.accepted ? 'u' : 't');
  assert.equal(t.comments.length, v.expect.accepted ? 1 : 0);
});

// ---- files, documents, the Inbox ----

testVectors<{ file_id: string; key: string; plaintext: string }, { chunks?: string[]; hashes: string[]; lengths: number[] }>(
  '1-model',
  'file-seal',
  (v) => {
    const r = sealFile(fromHex(v.input.key), fromHex(v.input.file_id), expandBytes(v.input.plaintext));
    if (v.expect.chunks !== undefined) assert.deepEqual(r.chunks.map(toHex), v.expect.chunks);
    assert.deepEqual(r.hashes.map(toHex), v.expect.hashes);
    assert.deepEqual(r.chunks.map((c) => c.length), v.expect.lengths);
  },
);

testVectors<
  { chunk: string; file_id: string; hashes: string[]; index: number; key: string; size: number },
  { plaintext: string | null }
>('1-model', 'file-chunk-open', (v) => {
  const i = v.input;
  const p = openChunk(fromHex(i.key), fromHex(i.file_id), BigInt(i.size), i.hashes.map(fromHex), i.index, fromHex(i.chunk));
  assert.equal(p === null ? null : toHex(p), v.expect.plaintext);
});

testVectors<{ number: number }, { kind: string }>('1-model', 'document-kind', (v) => {
  assert.equal(documentKindName(v.input.number), v.expect.kind);
});

testVectors<{ identity_seed: string }, { key: string; list_id: string }>('1-model', 'inbox', (v) => {
  const r = inboxOf(fromHex(v.input.identity_seed));
  assert.deepEqual({ key: toHex(r.key), list_id: toHex(r.listId) }, v.expect);
});

// ---- the sidebar layout and the export file (no vectors: the spec's own example) ----

import { test } from 'node:test';
import { arrange, decodeLayout, encodeLayout, inSequence, readExport, ExportRefused } from '../src/model/index.ts';

test('layout: the spec example reads and writes back', () => {
  const id = '00010203-0405-4607-8809-0a0b0c0d0e0f';
  const bytes = fromHex(`000124${toHex(new TextEncoder().encode(id))}00`);
  const layout = decodeLayout(bytes);
  assert.deepEqual(layout, { lists: [id], groups: [] });
  assert.deepEqual(encodeLayout(layout!), bytes);
  assert.equal(decodeLayout(fromHex('01')), null); // a later variant: kept, list order
});

test('layout: unknown ids skipped, first naming counts, unnamed lists follow in list order', () => {
  const g = { id: 'g', name: 'Work', collapsed: false, lists: ['b', 'a'] };
  const got = arrange(['a', 'b', 'c', 'd'], { lists: ['x', 'a', 'd'], groups: [g] });
  assert.deepEqual(got.ungrouped, ['a', 'd', 'c']);
  assert.deepEqual(got.groups[0]!.lists, ['b']);
  assert.deepEqual(arrange(['a', 'b'], null).ungrouped, ['a', 'b']);
});

test('layout as one sequence: ungrouped, then each group in order; archived after, in list order', () => {
  // 1-model.md §1.12.4 "Shown as one sequence". In list order: a b c d e f.
  const lists = ['a', 'b', 'c', 'd', 'e', 'f'].map((id) => ({ id, archived: id === 'b' || id === 'e' }));
  const layout = {
    lists: ['e', 'd'],
    groups: [
      { id: 'g1', name: 'Home', collapsed: true, lists: ['f', 'b'] },
      { id: 'g2', name: 'Work', collapsed: false, lists: ['a'] },
    ],
  };
  const got = inSequence(lists, layout);
  assert.deepEqual(got.shown, ['d', 'c', 'f', 'a']);
  assert.deepEqual(got.archived, ['b', 'e']);
  assert.deepEqual(inSequence(lists, null).shown, ['a', 'c', 'd', 'f']);
});

test('export: another format or a newer version is refused; unknown keys ignored', () => {
  const file = (o: object): string => JSON.stringify({ format: 'todomu-export', version: 1, exportedAt: 'x', core: '0', lists: [], ...o });
  assert.throws(() => readExport(file({ format: 'other' })), (e) => e instanceof ExportRefused && e.reason === 'format');
  assert.throws(() => readExport(file({ version: 2 })), (e) => e instanceof ExportRefused && e.reason === 'version');
  const r = readExport(file({ extra: 1, lists: [{ id: 'l', name: 'n', kind: 'tasks', later: true, tasks: [{ id: 't', title: 'T', x: 1 }] }] }));
  assert.deepEqual(r.lists[0]!.tasks, [{ id: 't', title: 'T' }]);
  assert.equal('later' in r.lists[0]!, false);
});

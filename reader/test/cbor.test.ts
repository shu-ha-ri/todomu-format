import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { fromHex, toHex } from '../src/bytes.ts';
import {
  CborError,
  asArray,
  asBool,
  asBytes,
  asInt,
  asMap,
  asText,
  asUint,
  asUintBig,
  cbor,
  decodeCbor,
  encodeCbor,
  isNull,
  rawOf,
  type CborItem,
  type CborReason,
} from '../src/cbor.ts';
import { parseDiag, toDiag } from './diag.ts';
import { peekVectors } from './vectors.ts';

const dec = (hex: string, maxNesting?: number) =>
  decodeCbor(fromHex(hex), maxNesting === undefined ? {} : { maxNesting });
const enc = (item: CborItem) => toHex(encodeCbor(item));

function refuses(reason: CborReason, fn: () => unknown): void {
  assert.throws(fn, (e: unknown) => {
    if (!(e instanceof CborError)) return false;
    assert.equal(e.reason, reason, e.message);
    return true;
  });
}

// RFC 8949 Appendix A, the examples within what ops use.
const APPENDIX_A: [string, string][] = [
  ['0', '00'],
  ['1', '01'],
  ['10', '0a'],
  ['23', '17'],
  ['24', '1818'],
  ['25', '1819'],
  ['100', '1864'],
  ['1000', '1903e8'],
  ['1000000', '1a000f4240'],
  ['1000000000000', '1b000000e8d4a51000'],
  ['18446744073709551615', '1bffffffffffffffff'],
  ['-18446744073709551616', '3bffffffffffffffff'],
  ['-1', '20'],
  ['-10', '29'],
  ['-100', '3863'],
  ['-1000', '3903e7'],
  ['false', 'f4'],
  ['true', 'f5'],
  ['null', 'f6'],
  ["h''", '40'],
  ["h'01020304'", '4401020304'],
  ['""', '60'],
  ['"a"', '6161'],
  ['"IETF"', '6449455446'],
  ['"\\"\\\\"', '62225c'],
  ['"ü"', '62c3bc'],
  ['"水"', '63e6b0b4'],
  ['"𐅑"', '64f0908591'],
  ['[]', '80'],
  ['[1, 2, 3]', '83010203'],
  ['[1, [2, 3], [4, 5]]', '8301820203820405'],
  [
    `[${Array.from({ length: 25 }, (_, i) => i + 1).join(', ')}]`,
    '98190102030405060708090a0b0c0d0e0f101112131415161718181819',
  ],
  ['{}', 'a0'],
  ['{1: 2, 3: 4}', 'a201020304'],
  ['{"a": 1, "b": [2, 3]}', 'a26161016162820203'],
  ['["a", {"b": "c"}]', '826161a161626163'],
  ['{"a": "A", "b": "B", "c": "C", "d": "D", "e": "E"}', 'a56161614161626142616361436164614461656145'],
];

describe('RFC 8949 Appendix A', () => {
  for (const [diag, hex] of APPENDIX_A) {
    test(`${diag} ⇄ ${hex}`, () => {
      const item = dec(hex);
      assert.equal(toDiag(item), diag);
      assert.equal(enc(item), hex);
      assert.equal(enc(parseDiag(diag)), hex);
    });
  }
});

describe('the deterministic form: what the decoder refuses', () => {
  test('integers, lengths and map sizes not in their shortest form', () => {
    refuses('not-shortest', () => dec('1817'));
    refuses('not-shortest', () => dec('190017'));
    refuses('not-shortest', () => dec('1900ff'));
    refuses('not-shortest', () => dec('1a0000ffff'));
    refuses('not-shortest', () => dec('1b00000000ffffffff'));
    refuses('not-shortest', () => dec('3817')); // -24 is 37
    refuses('not-shortest', () => dec('580161')); // h'61' with a 2-byte head
    refuses('not-shortest', () => dec('780161')); // "a" likewise
    refuses('not-shortest', () => dec('9800'));
    refuses('not-shortest', () => dec('b800'));
    // The smallest values of each head size are fine.
    assert.equal(asInt(dec('1818')), 24n);
    assert.equal(asInt(dec('190100')), 256n);
    assert.equal(asInt(dec('1a00010000')), 65536n);
    assert.equal(asInt(dec('1b0000000100000000')), 1n << 32n);
  });

  test('indefinite lengths, and a stray break', () => {
    for (const hex of ['5fff', '7fff', '9fff', 'bfff', 'ff', '9f01ff']) refuses('indefinite-length', () => dec(hex));
  });

  test('reserved additional information', () => {
    for (const hex of ['1c', '1d', '1e', '3c', '5c', '7c', '9c', 'bc', 'fc', 'fd', 'fe']) refuses('reserved', () => dec(hex));
  });

  test('tags', () => {
    refuses('tag', () => dec('c11a514b67b0'));
    refuses('tag', () => dec('d820644d696c6b'));
    refuses('tag', () => dec('d8'));
  });

  test('floats of every width', () => {
    refuses('float', () => dec('f93c00'));
    refuses('float', () => dec('fa47c35000'));
    refuses('float', () => dec('fb3ff199999999999a'));
  });

  test('simple values other than false, true, null', () => {
    for (const hex of ['f7', 'e0', 'f0', 'f3', 'f810', 'f820', 'f8ff']) refuses('simple', () => dec(hex));
  });

  test('text that is not UTF-8', () => {
    refuses('bad-utf8', () => dec('624dff'));
    refuses('bad-utf8', () => dec('62c080'));
    refuses('bad-utf8', () => dec('63eda080'));
    refuses('bad-utf8', () => dec('61c3'));
    refuses('bad-utf8', () => encodeCbor(cbor.text('\ud800')));
  });

  test('a leading byte-order mark is kept as part of the text', () => {
    const item = dec('64efbbbf61');
    assert.equal(asText(item), '﻿a');
    assert.equal(enc(item), '64efbbbf61');
  });

  test('map keys out of order or twice', () => {
    refuses('unsorted-keys', () => dec('a202000100'));
    refuses('duplicate-key', () => dec('a201000100'));
    // Order is of the encoded bytes: a shorter text sorts first.
    assert.equal(toDiag(dec('a261620162616102')), '{"b": 1, "aa": 2}');
    refuses('unsorted-keys', () => dec('a262616102616201'));
    // 10 (0a) < 100 (1864) < -1 (20).
    assert.equal(toDiag(dec('a30a0018640120f5')), '{10: 0, 100: 1, -1: true}');
    refuses('unsorted-keys', () => dec('a3186401 0a00 20f5'.replace(/ /g, '')));
    // Nested maps are checked too.
    refuses('duplicate-key', () => dec('81a201000100'));
  });

  test('items inside more than 32 arrays and maps', () => {
    const nested = (n: number) => '81'.repeat(n) + '00'; // 0 inside n arrays
    assert.equal(toDiag(dec(nested(32))), '['.repeat(32) + '0' + ']'.repeat(32));
    refuses('too-deep', () => dec(nested(33)));
    // An empty array is an item too: [] inside 32 is fine, inside 33 isn't.
    dec('81'.repeat(32) + '80');
    refuses('too-deep', () => dec('81'.repeat(33) + '80'));
    // Maps count, keys included.
    dec('a1' + '00'.repeat(1) + '81'.repeat(31) + '00');
    refuses('too-deep', () => dec('a1' + '00' + '81'.repeat(32) + '00'));
    // The limit can be set.
    dec(nested(2), 2);
    refuses('too-deep', () => dec(nested(3), 2));
  });

  test('exactly one item: nothing after it, nothing missing', () => {
    refuses('trailing-bytes', () => dec('0000'));
    refuses('trailing-bytes', () => dec('80f6'));
    for (const hex of ['', '18', '1900', '1a000000', '6261', '4201', '8201', 'a101', 'a2010203']) refuses('eof', () => dec(hex));
    refuses('eof', () => dec('9bffffffffffffffff'));
    refuses('eof', () => dec('5bffffffffffffffff'));
  });
});

describe('items and their bytes', () => {
  test('every decoded item keeps the bytes it was read from', () => {
    const item = dec('a2006161018243010203f6');
    assert.equal(toHex(item.raw!), 'a2006161018243010203f6');
    const [[k0, v0], [k1, v1]] = asMap(item) as [[CborItem, CborItem], [CborItem, CborItem]];
    assert.equal(toHex(k0.raw!), '00');
    assert.equal(toHex(v0.raw!), '6161');
    assert.equal(toHex(k1.raw!), '01');
    assert.equal(toHex(v1.raw!), '8243010203f6');
    assert.equal(toHex(asArray(v1)[0]!.raw!), '43010203');
    assert.equal(toHex(rawOf(v1)), '8243010203f6');
    assert.equal(toHex(rawOf(cbor.array([cbor.int(1)]))), '8101');
  });

  test('byte string values are copies, not views of the input', () => {
    const bytes = fromHex('420102');
    const v = asBytes(decodeCbor(bytes));
    bytes[1] = 9;
    assert.equal(toHex(v), '0102');
  });

  test('the encoder sorts map entries by their encoded keys and refuses duplicates', () => {
    const m = cbor.map([
      [cbor.int(-1), cbor.bool(true)],
      [cbor.text('aa'), cbor.int(2)],
      [cbor.int(100), cbor.int(1)],
      [cbor.text('b'), cbor.int(1)],
      [cbor.int(10), cbor.int(0)],
    ]);
    assert.equal(toDiag(dec(enc(m))), '{10: 0, 100: 1, -1: true, "b": 1, "aa": 2}');
    refuses('duplicate-key', () => encodeCbor(cbor.map([[cbor.int(1), cbor.null()], [cbor.int(1), cbor.null()]])));
  });

  test('the encoder writes the shortest heads at every boundary', () => {
    const cases: [bigint, string][] = [
      [23n, '17'], [24n, '1818'], [255n, '18ff'], [256n, '190100'], [65535n, '19ffff'],
      [65536n, '1a00010000'], [0xffff_ffffn, '1affffffff'], [1n << 32n, '1b0000000100000000'],
      [-24n, '37'], [-25n, '3818'], [-256n, '38ff'], [-257n, '390100'],
    ];
    for (const [n, hex] of cases) {
      assert.equal(enc(cbor.int(n)), hex);
      assert.equal(asInt(dec(hex)), n);
    }
    assert.equal(enc(cbor.bytes(new Uint8Array(24))), '5818' + '00'.repeat(24));
    assert.equal(enc(cbor.array(Array.from({ length: 256 }, () => cbor.null()))), '990100' + 'f6'.repeat(256));
  });

  test('the encoder refuses integers CBOR cannot hold', () => {
    refuses('out-of-range', () => encodeCbor(cbor.int(1n << 64n)));
    refuses('out-of-range', () => encodeCbor(cbor.int(-(1n << 64n) - 1n)));
    refuses('out-of-range', () => cbor.int(1.5));
    refuses('out-of-range', () => cbor.int(2 ** 60));
  });

  test('shape accessors', () => {
    assert.equal(asUint(dec('1903e8')), 1000);
    assert.equal(asUint(dec('18ff'), 255), 255);
    refuses('shape', () => asUint(dec('190100'), 255));
    refuses('shape', () => asUint(dec('20')));
    assert.equal(asUintBig(dec('1bffffffffffffffff')), (1n << 64n) - 1n);
    refuses('shape', () => asUintBig(dec('1b0000000100000000'), 0xffff_ffffn));
    assert.equal(asInt(dec('20')), -1n);
    assert.equal(toHex(asBytes(dec('4401020304'), 4)), '01020304');
    refuses('shape', () => asBytes(dec('4401020304'), 16));
    refuses('shape', () => asBytes(dec('80')));
    assert.equal(asArray(dec('83010203'), 3).length, 3);
    refuses('shape', () => asArray(dec('83010203'), 2));
    refuses('shape', () => asArray(dec('a0')));
    assert.equal(asBool(dec('f5')), true);
    refuses('shape', () => asBool(dec('01')));
    refuses('shape', () => asText(dec('4161')));
    refuses('shape', () => asMap(dec('80')));
    assert.equal(isNull(dec('f6')), true);
    assert.equal(isNull(dec('f4')), false);
  });
});

// Section 3's vectors borrowed for the codec alone; the op-* kinds belong
// to section 3's tests. Every 0x02 op body is deterministic CBOR, so it
// decodes and encodes back to the same bytes; the deterministic-form
// refusals of 3-ops.json fail here already, for the right reason.
describe('3-ops.json at the CBOR level', () => {
  const body = (hex: string) => fromHex(hex).subarray(1);
  const decodes = peekVectors('3-ops', 'op-decode').filter((v) => v.input.bytes.startsWith('02'));
  const encodes = peekVectors('3-ops', 'op-encode');
  const arrivals = peekVectors('3-ops', 'extension-arrival');

  test('every 0x02 op in the vectors round-trips byte for byte', () => {
    const all = [
      ...decodes.flatMap((v) => [v.input.bytes as string, v.expect.written as string]),
      ...encodes.map((v) => v.expect['0x02'] as string),
      ...arrivals.flatMap((v) => [...(v.input.before as string[]), v.input.op as string]),
    ].filter((hex) => !hex.startsWith('01')); // a `0x01` arrival is postcard
    assert.ok(all.length > 30);
    for (const hex of all) {
      assert.equal(toHex(encodeCbor(decodeCbor(body(hex)))), hex.slice(2));
    }
  });

  test('field ids and values print as the vectors write them', () => {
    let checked = 0;
    for (const v of [...decodes, ...encodes]) {
      const hex: string = v.kind === 'op-decode' ? v.input.bytes : v.expect['0x02'];
      const op = asMap(decodeCbor(body(hex)));
      const fields = asArray(op.find(([k]) => asInt(k) === 4n)![1]);
      const want: { id?: string; value: string }[] = v.kind === 'op-decode' ? v.expect.op.fields : v.input.op.fields;
      assert.equal(fields.length, want.length, v.name);
      fields.forEach((entry, i) => {
        const items = asArray(entry);
        const w = want[i]!;
        assert.equal(toDiag(items[items.length - 1]!), w.value, `${v.name} field ${i}`);
        if (w.id !== undefined) assert.equal(toDiag(items[1]!), w.id, `${v.name} field ${i} id`);
        // And the vector's notation parses back to the same bytes.
        assert.equal(toHex(encodeCbor(parseDiag(w.value))), toHex(items[items.length - 1]!.raw!));
        checked++;
      });
      const id = op.find(([k]) => asInt(k) === 2n);
      const wantId: string | undefined = v.kind === 'op-decode' ? v.expect.op.id : v.input.op.id;
      assert.equal(id && toDiag(id[1]), wantId, `${v.name} id`);
    }
    assert.ok(checked > 50);
  });

  const cborLevel: Record<string, CborReason> = {
    'map-keys-out-of-order': 'unsorted-keys',
    'duplicate-map-key': 'duplicate-key',
    'integer-not-in-shortest-form': 'not-shortest',
    'indefinite-length-array': 'indefinite-length',
    float: 'float',
    tag: 'tag',
    'text-not-utf8': 'bad-utf8',
    'nesting-too-deep': 'too-deep',
    'bytes-after-the-map': 'trailing-bytes',
  };
  const refusals = peekVectors('3-ops', 'op-refuse').filter((v) => v.input.bytes.startsWith('02'));

  for (const [name, reason] of Object.entries(cborLevel)) {
    test(`op-refuse ${name}: refused by the codec (${reason})`, () => {
      const v = refusals.find((x) => x.name === name);
      assert.ok(v, `no vector ${name}`);
      assert.equal(v.expect.error, 'Malformed');
      refuses(reason, () => decodeCbor(body(v.input.bytes)));
    });
  }

  test('the other 0x02 refusals are well-formed CBOR, refused by section 3’s rules', () => {
    const others = refusals.filter((v) => !(v.name in cborLevel));
    assert.ok(others.length > 15);
    for (const v of others) decodeCbor(body(v.input.bytes));
  });
});

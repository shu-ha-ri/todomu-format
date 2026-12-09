import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { fromHex, toHex } from '../src/bytes.ts';
import { PostcardError, Reader, Writer, decodePostcard, encodePostcard, type PostcardReason } from '../src/postcard.ts';
import { peekVectors } from './vectors.ts';

const r = (hex: string, countBytes?: 5 | 10) => new Reader(fromHex(hex), countBytes ? { countBytes } : {});
const w = (fn: (w: Writer) => void) => toHex(encodePostcard(fn));

function refuses(reason: PostcardReason, fn: () => unknown): void {
  assert.throws(fn, (e: unknown) => e instanceof PostcardError && e.reason === reason);
}

describe('fixed-size integers and bool', () => {
  test('u8 and i8 are one byte, i8 two’s complement', () => {
    assert.equal(w((x) => x.u8(0).u8(255).i8(-1).i8(-128).i8(127)), '00ffff807f');
    const rd = r('00ffff807f');
    assert.deepEqual([rd.u8(), rd.u8(), rd.i8(), rd.i8(), rd.i8()], [0, 255, -1, -128, 127]);
    rd.done();
  });

  test('bool is 00 or 01, anything else refused', () => {
    assert.equal(r('00').bool(), false);
    assert.equal(r('01').bool(), true);
    refuses('bad-bool', () => r('02').bool());
    refuses('bad-bool', () => r('ff').bool());
  });

  test('writers refuse values their type cannot hold', () => {
    refuses('out-of-range', () => new Writer().u8(256));
    refuses('out-of-range', () => new Writer().i8(128));
    refuses('out-of-range', () => new Writer().varU16(65536));
    refuses('out-of-range', () => new Writer().varU32(-1));
    refuses('out-of-range', () => new Writer().varU32(1.5));
    refuses('out-of-range', () => new Writer().varU64(1n << 64n));
    refuses('out-of-range', () => new Writer().varI64(1n << 63n));
  });
});

describe('varints', () => {
  test('writers write the shortest form', () => {
    assert.equal(w((x) => x.varU32(0)), '00');
    assert.equal(w((x) => x.varU32(127)), '7f');
    assert.equal(w((x) => x.varU32(128)), '8001');
    assert.equal(w((x) => x.varU32(300)), 'ac02');
    assert.equal(w((x) => x.varU64(1000)), 'e807');
    assert.equal(w((x) => x.varU16(0xffff)), 'ffff03');
    assert.equal(w((x) => x.varU32(0xffff_ffff)), 'ffffffff0f');
    assert.equal(w((x) => x.varU64((1n << 64n) - 1n)), 'ffffffffffffffffff01');
  });

  test('shortest forms read back', () => {
    for (const n of [0, 1, 127, 128, 255, 256, 16383, 16384, 0xffff]) {
      assert.equal(new Reader(encodePostcard((x) => x.varU16(n))).varU16(), n);
    }
    for (const n of [0, 1, 0x7fff_ffff, 0xffff_ffff]) {
      assert.equal(new Reader(encodePostcard((x) => x.varU32(n))).varU32(), n);
    }
    for (const n of [0n, 1n, 1n << 53n, (1n << 64n) - 1n]) {
      assert.equal(new Reader(encodePostcard((x) => x.varU64(n))).varU64(), n);
    }
  });

  test('a longer form is read, up to the type’s limit', () => {
    assert.equal(r('8100').varU32(), 1); // the v1-longer-varint-accepted case
    assert.equal(r('8080808000').varU32(), 0); // 5 bytes: u32’s limit
    assert.equal(r('808000').varU16(), 0); // 3 bytes: u16’s limit
    assert.equal(r('80808080808080808000').varU64(), 0n); // 10 bytes: u64’s limit
    assert.equal(r('8080808000').variant(), 0); // enum index: 5 bytes
  });

  test('a varint longer than its limit is refused', () => {
    refuses('varint-too-long', () => r('808080808000').varU32());
    refuses('varint-too-long', () => r('80808000').varU16());
    refuses('varint-too-long', () => r('8080808080808080808000').varU64());
    refuses('varint-too-long', () => r('808080808000').variant());
  });

  test('a last byte holding more bits than the type has is refused', () => {
    assert.equal(r('ffffffff0f').varU32(), 0xffff_ffff);
    refuses('varint-overflow', () => r('ffffffff10').varU32());
    refuses('varint-overflow', () => r('8080808010').varU32());
    assert.equal(r('ffff03').varU16(), 0xffff);
    refuses('varint-overflow', () => r('ffff04').varU16());
    assert.equal(r('ffffffffffffffffff01').varU64(), (1n << 64n) - 1n);
    refuses('varint-overflow', () => r('ffffffffffffffffff02').varU64());
    refuses('varint-overflow', () => r('8080808010').variant());
  });

  test('a varint cut short is eof', () => {
    refuses('eof', () => r('80').varU32());
    refuses('eof', () => r('').varU64());
  });

  test('signed varints are zig-zagged', () => {
    assert.equal(w((x) => x.varI32(0).varI32(-1).varI32(1).varI32(-2).varI32(2)), '0001020304');
    assert.equal(w((x) => x.varI32(-0x8000_0000)), 'ffffffff0f');
    assert.equal(w((x) => x.varI32(0x7fff_ffff)), 'feffffff0f');
    assert.equal(w((x) => x.varI16(-0x8000)), 'ffff03');
    assert.equal(w((x) => x.varI64(-(1n << 63n))), 'ffffffffffffffffff01');
    const rd = r('0001020304');
    assert.deepEqual([rd.varI32(), rd.varI32(), rd.varI32(), rd.varI32(), rd.varI32()], [0, -1, 1, -2, 2]);
    assert.equal(r('ffffffff0f').varI32(), -0x8000_0000);
    assert.equal(r('feffffff0f').varI32(), 0x7fff_ffff);
    assert.equal(r('ffff03').varI16(), -0x8000);
    assert.equal(r('ffffffffffffffffff01').varI64(), -(1n << 63n));
    assert.equal(r('feffffffffffffffff01').varI64(), (1n << 63n) - 1n);
    refuses('varint-overflow', () => r('ffffffff1f').varI32());
  });
});

describe('counts, byte strings and texts', () => {
  test('a byte string is a count and its bytes', () => {
    assert.equal(w((x) => x.bytes(fromHex('0a0b0c'))), '030a0b0c');
    assert.equal(w((x) => x.bytes(new Uint8Array())), '00');
    assert.equal(toHex(r('030a0b0c').bytes()), '0a0b0c');
    refuses('eof', () => r('040a0b0c').bytes());
  });

  test('a count reads up to 5 bytes by default (README Conventions), 10 as the native apps do', () => {
    const six = '808080808000'; // 0 in 6 bytes
    refuses('varint-too-long', () => r(six).count());
    assert.equal(r(six, 10).count(), 0);
    assert.equal(r('8080808000').count(), 0);
    refuses('varint-overflow', () => r('8080808010').count());
    refuses('varint-too-long', () => r('8080808080808080808000', 10).count());
  });

  test('a count larger than the bytes left is eof', () => {
    refuses('eof', () => r('ffffffffffffffffff01', 10).count());
    refuses('eof', () => r('ffffffff0f').count());
    refuses('eof', () => r('05000000').seq((x) => x.u8()));
  });

  test('text is UTF-8, strictly', () => {
    assert.equal(w((x) => x.text('Zahnärztin')), '0b5a61686ec3a4727a74696e');
    assert.equal(r('0b5a61686ec3a4727a74696e').text(), 'Zahnärztin');
    assert.equal(r('00').text(), '');
    refuses('bad-utf8', () => r('024dff').text());
    refuses('bad-utf8', () => r('02c080').text()); // overlong NUL
    refuses('bad-utf8', () => r('03eda080').text()); // a surrogate
    refuses('bad-utf8', () => r('01c3').text()); // cut inside a character
    refuses('bad-utf8', () => new Writer().text('\ud800'));
  });

  test('a leading byte-order mark is part of the text', () => {
    const t = r('04efbbbf61').text();
    assert.equal(t, '﻿a');
    assert.equal(w((x) => x.text(t)), '04efbbbf61');
  });

  test('a fixed-size array is its bytes with no count', () => {
    const k = fromHex('09'.repeat(32));
    assert.equal(w((x) => x.fixed(k, 32)), '09'.repeat(32));
    assert.deepEqual(r('09'.repeat(32)).fixed(32), k);
    refuses('eof', () => r('09'.repeat(31)).fixed(32));
    refuses('out-of-range', () => new Writer().fixed(k, 16));
  });

  test('a UUID is a byte string of exactly 16 bytes', () => {
    const id = fromHex('02020202020242028202020202020202');
    assert.equal(w((x) => x.uuid(id)), '10' + toHex(id));
    assert.deepEqual(r('10' + toHex(id)).uuid(), id);
    refuses('bad-uuid', () => r('0f' + '02'.repeat(15)).uuid());
    refuses('bad-uuid', () => r('11' + '02'.repeat(17)).uuid());
    refuses('bad-uuid', () => r('00').uuid());
    refuses('bad-uuid', () => new Writer().uuid(new Uint8Array(15)));
    // The count is a varint like any other: a longer form of 16 is read.
    assert.deepEqual(r('9000' + toHex(id)).uuid(), id);
  });
});

describe('Option, sequences, enums, the end', () => {
  test('an Option is 00, or 01 and the value; anything else refused', () => {
    assert.equal(w((x) => x.option(null, (y, v: string) => y.text(v))), '00');
    assert.equal(w((x) => x.option('x', (y, v) => y.text(v))), '010178');
    assert.equal(r('00').option((x) => x.text()), null);
    assert.equal(r('010178').option((x) => x.text()), 'x');
    refuses('bad-option', () => r('020178').option((x) => x.text()));
  });

  test('a sequence is a count and its items', () => {
    assert.equal(w((x) => x.seq([1, 300], (y, n) => y.varU32(n))), '0201ac02');
    assert.deepEqual(r('0201ac02').seq((x) => x.varU32()), [1, 300]);
    assert.deepEqual(r('00').seq((x) => x.varU32()), []);
  });

  test('an enum is its variant index, then the variant’s fields', () => {
    assert.equal(w((x) => x.variant(3).text('x')), '030178');
    const rd = r('030178');
    assert.equal(rd.variant(), 3);
    assert.equal(rd.text(), 'x');
  });

  test('done() refuses bytes left over; decodePostcard requires the end', () => {
    const rd = r('0100');
    rd.bool();
    refuses('trailing-bytes', () => rd.done());
    assert.equal(decodePostcard(fromHex('01'), (x) => x.bool()), true);
    refuses('trailing-bytes', () => decodePostcard(fromHex('0100'), (x) => x.bool()));
  });

  test('attempt() rolls back on a postcard error and passes other errors', () => {
    const rd = r('01ff');
    assert.equal(rd.attempt((x) => x.option((y) => y.varU64())), undefined);
    assert.equal(rd.offset, 0);
    assert.equal(rd.remaining, 2);
    assert.throws(() => rd.attempt(() => { throw new TypeError('not mine'); }), TypeError);
    assert.deepEqual(rd.rest(), fromHex('01ff'));
    assert.equal(rd.remaining, 0);
  });
});

// The 0x01 worked examples of 3-ops.md exercise the reader end to end. This
// is not the op decoder (section 3's tests own the op-* kinds): it reads
// only the shape of these few vectors, an UpdateTask of Title fields.
describe('the 0x01 examples of 3-ops.md, read with the cursor', () => {
  interface Head { len: bigint; hash: Uint8Array }
  function readTitleUpdate(bytes: Uint8Array) {
    const rd = new Reader(bytes);
    assert.equal(rd.u8(), 0x01);
    const hlc = { wall_ms: rd.varU64(), counter: rd.varU32(), device: toHex(rd.uuid()) };
    assert.equal(rd.variant(), 3); // UpdateTask
    const task = toHex(rd.uuid());
    const titles = rd.seq((x) => {
      assert.equal(x.variant(), 0); // Title
      return x.text();
    });
    // `more`: a head if it parses, else none; bytes after it are ignored.
    const head: Head | null =
      rd.remaining === 0
        ? null
        : (rd.attempt((x) => x.option((y) => ({ len: y.varU64(), hash: y.fixed(32) }))) ?? null);
    return { hlc, task, titles, head };
  }
  function writeTitleUpdate(op: ReturnType<typeof readTitleUpdate>): string {
    return w((x) => {
      x.u8(0x01).varU64(op.hlc.wall_ms).varU32(op.hlc.counter).uuid(fromHex(op.hlc.device));
      x.variant(3).uuid(fromHex(op.task));
      x.seq(op.titles, (y, t) => y.variant(0).text(t));
      x.option(op.head, (y, h) => y.varU64(h.len).fixed(h.hash, 32));
    });
  }

  const names = [
    'spec-v1-update-before-heads',
    'v1-head-that-doesnt-parse-is-no-head',
    'v1-bytes-after-more-ignored',
    'v1-longer-varint-accepted',
  ];
  for (const v of peekVectors('3-ops', 'op-decode').filter((v) => names.includes(v.name))) {
    test(v.name, () => {
      const op = readTitleUpdate(fromHex(v.input.bytes));
      const want = v.expect.op;
      assert.equal(op.hlc.wall_ms, BigInt(want.hlc.wall_ms));
      assert.equal(op.hlc.counter, want.hlc.counter);
      assert.equal(op.hlc.device, want.hlc.device);
      assert.equal(`h'${op.task}'`, want.id);
      assert.deepEqual(op.titles.map((t) => JSON.stringify(t)), want.fields.map((f: { value: string }) => f.value));
      assert.deepEqual(op.head && { len: Number(op.head.len), hash: toHex(op.head.hash) }, want.head);
      assert.equal(writeTitleUpdate(op), v.expect.written);
    });
  }

  test('all four were found', () => {
    assert.equal(peekVectors('3-ops', 'op-decode').filter((v) => names.includes(v.name)).length, 4);
  });

  test('v1-cut-short: a text cut short is eof', () => {
    const v = peekVectors('3-ops', 'op-refuse').find((x) => x.name === 'v1-cut-short')!;
    const rd = new Reader(fromHex(v.input.bytes));
    rd.u8();
    rd.varU64();
    rd.varU32();
    rd.uuid();
    rd.variant();
    rd.uuid();
    refuses('eof', () => rd.seq((x) => (x.variant(), x.text())));
  });
});

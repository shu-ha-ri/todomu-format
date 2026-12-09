# Gaps in the spec

What this reader, built from `docs/spec/` alone (#121), could not
determine from the spec, or where the spec and the vectors disagree. Each
gap names the assumption the code makes; the code marks it `GAP: G<n>`.

## G1: Which count limit an independent reader uses

- **Section:** README.md, Conventions → Postcard ("Varints").
- **Missing or unclear:** The spec says the reference reads a count (of a
  sequence, byte string or text) at the device's word size: up to 10
  bytes on a 64-bit device, 5 on a 32-bit one (the web app). It doesn't
  say which a new reader MUST use. A count written in 6 to 10 bytes is
  read by Todomu's native apps and refused by its web app, so two
  readers that each follow the spec can judge the same op or entry
  differently.
- **Assumed:** 10 bytes (the 64-bit reading) by default; a reader can
  pick 5 (`Reader` option `countBytes`).
- **Evidence:** None; the spec notes that only a writer breaking the
  shortest-form rule meets the difference.
- **Settled:** README Conventions: a reader MUST read counts up to 5 bytes and SHOULD refuse longer ones; the native/web difference is now a Known issue.

## G2: The integer range of CBOR items a reader keeps

- **Section:** 3-ops.md §3.3 (The deterministic form; the op map's
  `any`; extension values), §3.6.
- **Missing or unclear:** Kept fields, record ids, extension values and a
  view's `extensions` hold "any one CBOR item". The rules list what is
  refused (floats, tags, …) but not the integer range: whether an
  integer outside `i64`/`u64` (e.g. `3b ffffffffffffffff`, −2⁶⁴) is read
  and kept, or makes the op `Malformed`.
- **Assumed:** the whole CBOR range, −2⁶⁴ to 2⁶⁴−1, is read and kept.
- **Evidence:** None: no `0x02` op in 2-merge.json or 3-ops.json holds
  an integer outside −2⁶³…2⁶³−1.
- **Settled:** 3-ops.md §3.3: an item kept unread may hold any CBOR integer, −2⁶⁴ to 2⁶⁴−1.

## G3: A UUID whose length is a longer varint

- **Section:** README.md, Conventions → Postcard ("A UUID … is a byte
  string of length 16: `10` and its 16 bytes"; "Varints").
- **Missing or unclear:** Whether `90 00` ‖ 16 bytes (the length 16 as a
  two-byte varint) is a UUID. The UUID rule spells the length as the
  byte `10`; the varint rule says a reader MUST accept a longer form of a
  count.
- **Assumed:** accepted: the length is a count like any other.
- **Evidence:** None.
- **Settled:** README Conventions: the UUID length is a count like any other; `90 00` is read, `10` written.

## G4: The postcard type of `Nth`'s `n` in `0x01`

- **Section:** 3-ops.md §3.3 (CDDL `month-day`, `[2, n: int, weekday]`)
  and §3.5 ("The value types are the ones in the CDDL above").
- **Missing or unclear:** The CDDL gives `n` only as `int`. In postcard
  the Rust type decides the bytes: an `i8` is one byte (two's
  complement), an `i16`/`i32`/`i64` a zig-zagged varint. −1 is `ff` in
  one and `01` in the other. 1-model.md §1.4.2 gives the range (1..=4 or
  −1) but not the type.
- **Assumed:** `i8`.
- **Evidence:** 3-ops.json `update-task-let-go-monthly`: its `0x01`
  bytes hold `… 02 01 02 ff 03 467269 …` (Monthly, interval 1, Nth,
  `n` = `ff`, "Fri"), so `n` is one byte.
- **Settled:** 3-ops.md §3.3 "Integer types": `n` is `i8`.

## G5: Integer widths of other values in `0x01`

- **Section:** 3-ops.md §3.4 (field tables) and §3.5.
- **Missing or unclear:** Postcard needs each integer's Rust type: a
  `u8` is one raw byte, wider ones are varints whose length limit (3, 5
  or 10 bytes) and last-byte rule depend on the width. The tables give
  "uint (≤ 255)" (`DeviceWraps`, `OpsVersion`, `DeviceOps`; document
  `Kind`, `Date`'s which) without saying it is a `u8`, and plain `uint`
  for `interval`, `month`, `Day`, `Count`, `Before`'s minutes,
  `Declined`'s `invite` and `HelpSent`'s `at`, without a width. For
  values under 128 the bytes are the same either way; for larger ones,
  and for longer varint forms, they differ.
- **Assumed:** "≤ 255" is `u8` (one byte); "≤ 2³²−1" is `u32`; an
  attachment's `size` is `u64` (1-model.md §1.10); `HelpSent`'s `at`
  (ms) is `u64`; the rest `u32`. (For section 3's reader.)
- **Evidence:** 3-ops.json `u8-holding-256` calls `DeviceOps`' version a
  `u8` in its description. `AllDayReminderTime` is `u16` (1-model.md
  §1.12). No vector settles the others.
- **Settled:** 3-ops.md §3.3 "Integer types" gives every integer's type.

# todomu-client

The client API of the reference library: string ids, ISO dates, plain
records, one error type. Sync is sans-I/O: the client returns each HTTP call
for the caller to make.

The top of the stack, on all the crates below. Re-exported as the root of
the [`todomu`](../todomu) crate, whose docs say which parts are public; the
Todomu apps' bindings (`todomu-ffi`, `todomu-wasm`) wrap it.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

# todomu-store

A device's local storage: sealed key/value records, written incrementally,
in a SQLite file on native platforms (or handed to the caller to store, as
the web app does in IndexedDB).

Built on `todomu-sync`; `todomu-client` uses it. Part of the reference
library; most users want the [`todomu`](../todomu) crate, which re-exports
it as `todomu::store`.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

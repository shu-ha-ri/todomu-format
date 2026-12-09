# todomu-sync

Ops and the log, the per-field last-writer-wins replica that merges them,
local commands, and the sans-I/O sync engine
([docs/spec/2-merge.md](../../../docs/spec/2-merge.md),
[3-ops.md](../../../docs/spec/3-ops.md),
[4-log.md](../../../docs/spec/4-log.md)).

Built on `todomu-model`, `todomu-crypto` and `todomu-protocol`;
`todomu-store` and `todomu-client` use it. Part of the reference library;
most users want the [`todomu`](../todomu) crate, which re-exports it as
`todomu::sync`.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

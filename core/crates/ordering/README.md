# todomu-ordering

Fractional indexing: ordering keys that put lists and tasks in order
without conflicts when several devices move things at once
([docs/spec/1-model.md](../../../docs/spec/1-model.md)).

The bottom of the stack: no other Todomu crate below it. Part of the
reference library; most users want the [`todomu`](../todomu) crate, which
re-exports it as `todomu::ordering`.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

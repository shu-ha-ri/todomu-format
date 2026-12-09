# todomu-recurrence

Time values (`When`: a day, a local time or a time in a zone) and the
recurrence engine: pure, deterministic calendar maths
([docs/spec/1-model.md](../../../docs/spec/1-model.md)).

The bottom of the stack: no other Todomu crate below it. Part of the
reference library; most users want the [`todomu`](../todomu) crate, which
re-exports it as `todomu::recurrence`.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

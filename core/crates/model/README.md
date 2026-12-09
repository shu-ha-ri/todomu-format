# todomu-model

Todomu's core types and their rules: lists, tasks, sub-tasks, tags,
comments, documents, and the derived views (Today, Someday, saved views)
([docs/spec/1-model.md](../../../docs/spec/1-model.md)).

Built on `todomu-hlc`, `todomu-ordering` and `todomu-recurrence`; everything
above uses it. Part of the reference library; most users want the
[`todomu`](../todomu) crate, which re-exports it as `todomu::model`.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

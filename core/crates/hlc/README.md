# todomu-hlc

The hybrid logical clock that orders changes across devices
([docs/spec/1-model.md](../../../docs/spec/1-model.md)).

The bottom of the stack: no other Todomu crate below it. Used by
`todomu-model` and everything above. Part of the reference library; most
users want the [`todomu`](../todomu) crate, which re-exports it as
`todomu::hlc`.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

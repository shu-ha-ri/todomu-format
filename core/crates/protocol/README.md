# todomu-protocol

The relay's wire contract: requests, responses, their HTTP mapping and the
proof of work. No I/O
([docs/spec/6-relay.md](../../../docs/spec/6-relay.md)).

Built on `todomu-model` and `todomu-crypto`; `todomu-sync` and
`todomu-client` use it. Part of the reference library; most users want the
[`todomu`](../todomu) crate, which re-exports it as `todomu::protocol`.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

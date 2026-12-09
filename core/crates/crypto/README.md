# todomu-crypto

End-to-end encryption for Todomu: identities and recovery phrases, list
keys, sealing (XChaCha20-Poly1305), signatures (Ed25519), key wrapping
(X25519 with ML-KEM-768), invitations and share links
([docs/spec/5-keys.md](../../../docs/spec/5-keys.md)).

Built on `todomu-model`; `todomu-protocol`, `todomu-sync` and the crates
above use it. Part of the reference library; most users want the
[`todomu`](../todomu) crate, which re-exports it as `todomu::crypto`.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

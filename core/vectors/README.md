# todomu-vectors

The Todomu format's test vectors
([docs/spec/vectors/](../../docs/spec/vectors/README.md)): generated from the
reference library with fixed seeds, and checked against it.

```text
cargo run -p todomu-vectors -- --check   # check the files, write nothing
cargo run -p todomu-vectors              # write them again
```

It writes and checks `tz-names.json` beside them too: the time zone names
the reference knows, from `chrono-tz`.

The relay's vectors include a few that run the reference relay
(`todomu-relay`, the `relay` feature, on by default). Where that crate isn't
there, as in the library's own repository, they are skipped and the rest
are checked.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../LICENSE-MIT),
[LICENSE-APACHE](../LICENSE-APACHE)).

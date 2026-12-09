# The Todomu format

Todomu keeps task lists end-to-end encrypted: each list is a log of signed,
sealed changes, kept by everyone it is shared with, and a relay passes the
logs between devices without being able to read them. This repository holds
the format and its reference implementation, the same code the Todomu apps
run.

- [`docs/spec/`](docs/spec/README.md): the format spec, and its test vectors
  in [`docs/spec/vectors/`](docs/spec/vectors/README.md).
- [`core/crates/todomu/`](core/crates/todomu/README.md): the library, for
  Rust. Sans-I/O: it hands you each HTTP request for the relay and you send
  it. Its crate docs are the front page (`cargo doc -p todomu --open`); the
  crates under it are modules of it (`todomu::model`, `todomu::crypto`, ...).
- [`core/crates/wasm/`](core/crates/wasm/README.md): the library for
  JavaScript, the npm package `@todomu/core`
  (`core/crates/wasm/build-package.sh`).
- [`core/vectors/`](core/vectors/README.md): checks the test vectors against
  the library.
- [`reader/`](reader/README.md): a second, independent reader in TypeScript,
  written from the spec alone, without looking at the library. It passes the
  test vectors, and with a small command line it signs in, reads an
  account's lists and adds and completes tasks. Its end-to-end check against
  Todomu's relay (`reader/scripts/e2e.sh`) runs in Todomu's own repository,
  where the relay is.

```text
cargo test --workspace                     # the tests
cargo run -p todomu-vectors -- --check     # the test vectors
cargo doc -p todomu --no-deps --open       # the docs
(cd reader && npm ci && npm test)          # the independent reader
TODOMU_ORIGIN=https://... TODOMU_PHRASE_FILE=phrase.txt \
  cargo run -p todomu --example read_lists  # an example against a relay
```

Not here: the Todomu apps, the relay, and the architecture decision records
(see [`docs/adr/README.md`](docs/adr/README.md)). The relay's tests and the
six relay vectors that run Todomu's relay (`relay-challenge`,
`relay-exchange`) are therefore skipped here, as are the client's tests that
sync with it.

## Licence

The code (the library and the reader) and the test vectors: MIT OR Apache-2.0, at your option
([LICENSE-MIT](core/LICENSE-MIT), [LICENSE-APACHE](core/LICENSE-APACHE)).
The spec (`docs/spec/`, its vectors aside): CC BY 4.0.

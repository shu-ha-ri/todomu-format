# todomu

Todomu's reference library: read and write Todomu task lists from Rust.
The same code the Todomu apps run, and the reference implementation of the
format in [`docs/spec/`](../../../docs/spec/README.md).

It does no I/O of its own (sans-I/O): the client hands you each HTTP request
for the relay, you send it with your own HTTP stack and pass the answer back.
The crate root is the client API; the crates under it are modules
(`todomu::model`, `todomu::crypto`, `todomu::sync`, ...). The crate docs
(`cargo doc -p todomu --open`) are the front page: the sync loop, a quick
start, and which parts of the API are public.

Examples, against a relay (see `examples/common/mod.rs` for the settings):

```text
TODOMU_ORIGIN=http://127.0.0.1:8787 TODOMU_PHRASE_FILE=phrase.txt cargo run -p todomu --example read_lists
cargo run -p todomu --example add_task -- "Buy oat milk" --list Groceries
cargo run -p todomu --example extension_field -- "Buy oat milk" 15
```

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

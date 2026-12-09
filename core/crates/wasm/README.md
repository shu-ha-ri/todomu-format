# todomu-wasm

The reference library for JavaScript: `todomu-client` built for WebAssembly
with wasm-bindgen. Records cross as plain JS objects (camelCase fields,
`null` for absent values) with TypeScript declarations; errors are thrown as
`Error`s whose `name` is the error kind.

`build-package.sh` builds the npm package `@todomu/core` (see
[`package/README.md`](package/README.md)) into `target/npm/todomu-core`. The
Todomu web app builds the same crate its own way.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](../../LICENSE-MIT), [LICENSE-APACHE](../../LICENSE-APACHE)).

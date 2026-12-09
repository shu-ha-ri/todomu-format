#!/usr/bin/env bash
# Builds the npm package @todomu/core (issue #120) into target/npm/todomu-core:
# todomu-wasm for wasm32 with the size-optimised `wasm-release` profile, then
# wasm-bindgen twice, for browsers and bundlers (web/, ES module, `init()`
# first) and for Node (node/, CommonJS), and the package files from
# core/crates/wasm/package/. wasm-opt runs if it's installed.
#
# The web app builds the same crate its own way (apps/web/scripts/build-core.sh).
#
#   core/crates/wasm/build-package.sh
#   (cd target/npm/todomu-core && npm pack)   # a tarball to try it with
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
cd "$root"

want=$(cargo metadata --format-version 1 --locked |
  python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "wasm-bindgen"))')
have=$( (wasm-bindgen --version 2>/dev/null || true) | awk '{print $2}')
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen CLI is ${have:-missing} but the crate is $want:" >&2
  echo "  cargo install wasm-bindgen-cli --version $want --locked" >&2
  exit 1
fi

cargo build -q -p todomu-wasm --target wasm32-unknown-unknown --profile wasm-release
wasm=target/wasm32-unknown-unknown/wasm-release/todomu_wasm.wasm
out=target/npm/todomu-core
rm -rf "$out"
mkdir -p "$out"
wasm-bindgen --target web --out-dir "$out/web" "$wasm"
wasm-bindgen --target nodejs --out-dir "$out/node" "$wasm"
# The package is "type": "module"; the Node build is CommonJS, so .cjs.
mv "$out/node/todomu_wasm.js" "$out/node/todomu_wasm.cjs"
mv "$out/node/todomu_wasm.d.ts" "$out/node/todomu_wasm.d.cts"
if command -v wasm-opt >/dev/null; then
  # Only passes that remove things (see apps/web/scripts/build-core.sh).
  for f in "$out"/web/todomu_wasm_bg.wasm "$out"/node/todomu_wasm_bg.wasm; do
    wasm-opt --strip-debug --strip-producers --strip-target-features \
      --dce --vacuum --duplicate-function-elimination --remove-unused-module-elements \
      "$f" -o "$f"
  done
fi
cp "$here/package/package.json" "$here/package/README.md" "$out/"
cp core/LICENSE-MIT core/LICENSE-APACHE "$out/"
# It loads on its own: the Node build, and the browser build from its bytes.
node -e '
const core = require(process.argv[1] + "/node/todomu_wasm.cjs");
const c = new core.Client(core.newDeviceId(), core.newIdentitySeed(), "UTC");
c.addTask(c.inbox(), "check");
if (c.listTasks(c.inbox()).length !== 1) throw new Error("the Node build does not work");
' "$PWD/$out"
node --input-type=module -e '
import { readFile } from "node:fs/promises";
const dir = process.argv[1];
const m = await import(dir + "/web/todomu_wasm.js");
await m.default({ module_or_path: await readFile(dir + "/web/todomu_wasm_bg.wasm") });
if (m.coreVersion() !== process.argv[2]) throw new Error("the browser build does not work");
' "$PWD/$out" "$(node -p 'require(process.argv[1]).version' "$PWD/$out/package.json")"
echo "@todomu/core → $out"

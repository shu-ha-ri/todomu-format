# @todomu/core

Todomu's reference library for JavaScript: read and write Todomu task
lists, which are end-to-end encrypted and sync through a relay. It is the
Rust reference library (the `todomu` crate) built for WebAssembly, the same
code the Todomu apps run. The format is specified in `docs/spec/` of the
library's repository.

The library does no I/O of its own (sans-I/O): for a sync round it hands you
each HTTP request for the relay, you send it with `fetch` (or anything else)
and pass the answer back. Storage is yours too: `Client.openRecords` takes
the sealed records you stored and `takeWrites()` gives you the new ones.

Records are plain objects with camelCase fields and `null` for absent
values; the TypeScript declarations come with the package. Errors are thrown
as `Error`s whose `name` is the kind (`"UnknownTask"`, `"InvalidInput"`, ...).

## Node

```js
const core = require("@todomu/core"); // or: import core from "@todomu/core"

const client = new core.Client(core.newDeviceId(), core.newIdentitySeed(), "Europe/Berlin");
const list = client.createList("Groceries");
const milk = client.addTask(list, "Oat milk");
client.setDeadline(milk, "2026-12-24");
console.log(client.listTasks(list).map((t) => `${t.title} (due ${t.deadline})`));
```

## Browsers and bundlers

The module has to be loaded first:

```js
import init, { Client, restoreIdentity, newDeviceId } from "@todomu/core";

await init(); // fetches todomu_wasm_bg.wasm next to the module

const { identitySeed } = restoreIdentity(phrase); // the account's 24 words
const client = new Client(newDeviceId(), identitySeed, "Europe/Berlin");

// One sync round: send what the client asks for, hand back the answer.
async function syncRound(origin) {
  let step = client.syncStart(origin);
  while (step.type === "Send") {
    const r = step.request;
    try {
      const res = await fetch(r.url, {
        method: r.method,
        headers: r.headers.map((h) => [h.name, h.value]),
        body: r.method === "GET" ? undefined : r.body,
      });
      step = client.syncResponse(res.status, new Uint8Array(await res.arrayBuffer()));
    } catch {
      step = client.syncNetworkError();
    }
  }
  return step.report; // { pushed, received, problem, ... }
}
```

Sync until two rounds in a row move nothing (`pushed` and `received` both
0): a round can end by writing something for the next. After making a new
identity with `newIdentity()`, call `client.setRecoverySecret(...)` before
the first sync, as the apps do.

## Status

0.1.0, not published yet: the API follows semver, and 1.0 comes when it
is published and has settled.

## Licence

MIT OR Apache-2.0, at your option.

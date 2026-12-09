#!/usr/bin/env bash
# End to end: this reader against the reference relay and fixture, run as
# black boxes (target/release/todomu-server and todomu-fixture).
#
#   scripts/e2e.sh [scratch dir]
#
# 1. Starts a relay on 127.0.0.1:8796 with a fresh data dir (stopped on exit).
# 2. `todomu-fixture make` signs up an identity and writes lists into it,
#    with what the reference shows (expected.json) and the phrase.
# 3. The reader signs in with the phrase, reads everything, and
#    scripts/compare.ts compares what it shows with expected.json.
# 4. The reader adds a task, completes one, and completes a repeating one.
#    `todomu-fixture view` must show those changes, and show everything as
#    the reader does.
# 5. A second reader device pairs (§5.3): it shows a link on
#    https://todomu.app (which names no relay) and polls the local relay
#    (--relay), the first accepts it, and the new device syncs with the
#    relay the payload names and reads the same.
# 6. No output holds a secret, and state files are mode 0600.
set -euo pipefail

READER="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$READER/.." && pwd)"
SERVER="$REPO/target/release/todomu-server"
FIXTURE="$REPO/target/release/todomu-fixture"
ORIGIN=http://127.0.0.1:8796
BASE="${1:-$(mktemp -d "${TMPDIR:-/tmp}/todomu-e2e.XXXXXX")}"
RUN="$BASE/run-$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$RUN"
OUT="$RUN/out"   # everything the reader printed, checked for secrets at the end
: > "$OUT"

step() { printf '\n== %s\n' "$*"; }
todomu() { node "$READER/cli/todomu.ts" --tz Europe/Berlin "$@"; }
field() { node -e "const j=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));console.log(eval(process.argv[2]))" "$@"; }

for b in "$SERVER" "$FIXTURE"; do
  [ -x "$b" ] || { echo "missing $b (cargo build --release)"; exit 1; }
done

step "relay on $ORIGIN, data in $RUN/relay"
TODOMU_ORIGIN=$ORIGIN TODOMU_LISTEN=127.0.0.1:8796 TODOMU_DATA_DIR="$RUN/relay" \
  TODOMU_REGISTER_POW_BITS=4 TODOMU_LINK_POW_BITS=4 TODOMU_MIN_FREE_DISK_GB=0 \
  "$SERVER" > "$RUN/relay.log" 2>&1 &
RELAY=$!
PAIR=""
cleanup() {
  [ -n "$PAIR" ] && kill "$PAIR" 2>/dev/null || true
  kill "$RELAY" 2>/dev/null || true
  wait "$RELAY" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 100); do
  curl -s -o /dev/null "$ORIGIN/v1/lists" && break
  kill -0 "$RELAY" 2>/dev/null || { cat "$RUN/relay.log"; echo "the relay stopped"; exit 1; }
  sleep 0.1
done

step "fixture: make"
"$FIXTURE" make "$ORIGIN" "$RUN/fx"
A="$RUN/device-a"
B="$RUN/device-b"

step "reader: sign in with the phrase, read everything"
todomu --state "$A" signin --relay "$ORIGIN" --phrase-file "$RUN/fx/phrase.txt" | tee -a "$OUT"
todomu --state "$A" lists | tee -a "$OUT"
todomu --state "$A" tasks Work | tee -a "$OUT"
todomu --state "$A" dump > "$RUN/reader-1.json"
cat "$RUN/reader-1.json" >> "$OUT"
node "$READER/scripts/compare.ts" view "$RUN/fx/expected.json" "$RUN/reader-1.json"

step "reader: add a task, complete one, complete a repeating one"
BREAD=$(field "$RUN/reader-1.json" "j.lists.find(l=>l.list.name==='Groceries').tasks.find(t=>t.title==='Bread').id")
STANDUP=$(field "$RUN/reader-1.json" "j.lists.find(l=>l.list.name==='Work').tasks.find(t=>t.title==='Team stand-up notes').id")
todomu --state "$A" add Groceries "Butter" | tee -a "$OUT"
todomu --state "$A" complete "$BREAD" | tee -a "$OUT"
todomu --state "$A" --json complete "$STANDUP" > "$RUN/complete.json"
cat "$RUN/complete.json" >> "$OUT"
NEXT=$(field "$RUN/complete.json" "j.next")
echo "the repeating task moves to $NEXT"

step "fixture: view shows the writes"
"$FIXTURE" view "$ORIGIN" "$RUN/fx/phrase.txt" > "$RUN/view.json"
node "$READER/scripts/compare.ts" writes "$RUN/view.json" --added "Groceries=Butter" --done "$BREAD" --next "$STANDUP=$NEXT"
todomu --state "$A" dump > "$RUN/reader-2.json"
cat "$RUN/reader-2.json" >> "$OUT"
node "$READER/scripts/compare.ts" view "$RUN/view.json" "$RUN/reader-2.json"

step "reader: pair a second device"
todomu --state "$B" pair --relay "$ORIGIN" --wait 60 > "$RUN/pair.out" 2>&1 &
PAIR=$!
LINK=""
for _ in $(seq 1 100); do
  LINK=$(grep -o 'https://todomu\.app/pair#[A-Za-z0-9_-]*' "$RUN/pair.out" || true)
  [ -n "$LINK" ] && break
  sleep 0.1
done
[ -n "$LINK" ] || { cat "$RUN/pair.out"; echo "no pairing link"; exit 1; }
todomu --state "$A" accept "$LINK" | tee -a "$OUT"
wait "$PAIR"
PAIR=""
cat "$RUN/pair.out" | tee -a "$OUT"
todomu --state "$B" dump > "$RUN/reader-3.json"
cat "$RUN/reader-3.json" >> "$OUT"
node "$READER/scripts/compare.ts" view "$RUN/view.json" "$RUN/reader-3.json"
[ "$(field "$B/state.json" "j.origin")" = "$ORIGIN" ] || { echo "the paired device doesn't sync with the payload's origin"; exit 1; }
DEV_A=$(field "$A/state.json" "j.device")
DEV_B=$(field "$B/state.json" "j.device")
[ "$DEV_A" != "$DEV_B" ] || { echo "the paired device has the same device id"; exit 1; }

step "no secrets printed; state files mode 0600"
SEED=$(field "$A/state.json" "j.seed")
RS=$(field "$A/state.json" "j.recoverySecret")
WORDS=$(tr -s '[:space:]' ' ' < "$RUN/fx/phrase.txt" | cut -d' ' -f1-4)
for s in "$SEED" "$RS" "$WORDS"; do
  if [ -n "$s" ] && [ "$s" != "null" ] && grep -qF "$s" "$OUT"; then
    echo "a secret was printed"
    exit 1
  fi
done
for f in "$A/state.json" "$B/state.json"; do
  m=$(stat -f '%Lp' "$f" 2>/dev/null || stat -c '%a' "$f")
  [ "$m" = "600" ] || { echo "$f is mode $m"; exit 1; }
done
echo "ok"

step "e2e: green ($RUN)"

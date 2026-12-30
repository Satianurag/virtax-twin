#!/usr/bin/env bash
# Item B — complete System-RAM coverage manifest, N=20 full-zero acquisitions on fresh EFI forks.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/common.sh"
BASE="$HOME/v127/coverage"
KEEP="$HOME/v127/keep"
mkdir -p "$BASE" "$KEEP"
log() { echo "[$(date -u +%FT%TZ)] $*" >> "$BASE/run.log"; }
"$VX" machine list --json > "$BASE/vx-machines-before.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-before.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-before.json" 2>&1 || true
"$VX" disk list --json > "$BASE/vx-disks-before.json" 2>&1 || true

START="${START:-1}"
END="${END:-20}"
for n in $(seq "$START" "$END"); do
  d="$BASE/trial-$(printf %02d "$n")"
  rm -rf "$d"
  mkdir -p "$d"
  cd "$d" || exit 1
  log "trial $n start"
  "$TWIN" keygen --out case >/dev/null 2>&1
  "$TWIN" ledger init --ledger ledger.jsonl --case "v127-cov-$n" --key case.key --actor twin-cli \
    --payload "{\"scenario\":\"v127-coverage\",\"trial\":$n}" >/dev/null 2>&1
  t0=$(date +%s%3N)
  "$TWIN" capture --machine p1-victim --name "v127-cov-$n" \
    --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
    > capture.json 2> capture.err
  echo $? > capture.rc
  POINT=$(jq -r '.point_id // empty' capture.json 2>/dev/null)
  "$TWIN" fork --point "$POINT" --name "v127-cov-fork-$n" \
    --network "v127-cov-$n-$(date +%s)" --egress eth0=none \
    --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
    > fork.json 2> fork.err
  echo $? > fork.rc
  FID=$(jq -r '.twin_id // empty' fork.json 2>/dev/null)
  arc=99
  if [ -f fork.rc ] && [ "$(cat fork.rc)" = "0" ] && [ -n "$FID" ]; then
    "$TWIN" acquire --fork "$FID" --tool memcap --memcap "$HOME/bin/twin-memcap" --full-zero \
      --out "$d/out" --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" \
      --transport auto --json > acq.json 2> acq.err
    arc=$?
  fi
  echo "$arc" > acq.rc
  t1=$(date +%s%3N)
  echo "$((t1 - t0))" > duration_ms.txt
  if [ -f "$d/out/coverage.json" ]; then cp "$d/out/coverage.json" "$d/coverage.json"; fi
  if [ -f "$d/out/inspect.json" ]; then cp "$d/out/inspect.json" "$d/inspect.json"; fi
  # Independent check on the dump (LiME headers, System RAM bounds, sizes, hashes, ledger).
  DUMP=$(ls "$d"/out/*.lime 2>/dev/null | head -1)
  if [ -n "$DUMP" ] && [ -f "$d/coverage.json" ]; then
    python3 "$DIR/coverage_check.py" --dump "$DUMP" --coverage "$d/coverage.json" \
      --inspect "$d/inspect.json" --acq "$d/acq.json" --ledger "$d/ledger.jsonl" \
      --out "$d/independent-check.json" > "$d/independent-check.txt" 2>&1
    echo $? > "$d/independent-check.rc"
  fi
  if [ "$n" = "20" ] && [ -n "$DUMP" ] && [ -f "$DUMP" ]; then
    cp "$DUMP" "$KEEP/coverage-trial20.lime"
    cp "$d/acq.json" "$KEEP/coverage-trial20.acq.json"
    cp "$d/state.json" "$KEEP/coverage-trial20.state.json"
    cp "$d/coverage.json" "$KEEP/coverage-trial20.coverage.json"
  fi
  rm -rf "$d/out"
  teardown_fork fork.json
  if [ -n "$POINT" ]; then "$VX" point remove "$POINT" >/dev/null 2>&1 || true; fi
  log "trial $n done crc=$(cat capture.rc) frc=$(cat fork.rc) arc=$arc dur=$((t1 - t0))ms"
done

"$VX" machine list --json > "$BASE/vx-machines-after.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-after.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-after.json" 2>&1 || true
"$VX" disk list --json > "$BASE/vx-disks-after.json" 2>&1 || true
log "all done"
echo "itemB done"

#!/usr/bin/env bash
set -uo pipefail
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API=10.45.223.14
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
source "$HOME/hard/state.env"
TWIN="$HOME/virtax-twin/target/release/twin"
VX="$HOME/.local/bin/vx"
BASE="$HOME/hard/cov"
mkdir -p "$BASE"
POINT=$(jq -r .point_id "$HOME/hard/case1/capture.json")
log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" >> "$BASE/run.log"; }
teardown_fork() {
  local jf="$1"
  [ -s "$jf" ] || return 0
  local fid net
  fid=$(jq -r ".twin_id // empty" "$jf" 2>/dev/null)
  net=$(jq -r ".network_id // empty" "$jf" 2>/dev/null)
  if [ -n "$fid" ]; then
    "$VX" machine stop "$fid" --force --wait >/dev/null 2>&1 || true
    "$VX" machine remove "$fid" >/dev/null 2>&1 || true
  fi
  for d in $(jq -r ".disk_copy_ids[]?" "$jf" 2>/dev/null); do "$VX" disk remove "$d" >/dev/null 2>&1 || true; done
  if [ "$(jq -r ".network_created // false" "$jf" 2>/dev/null)" = "true" ] && [ -n "$net" ]; then
    "$VX" network remove "$net" >/dev/null 2>&1 || true
  fi
}
run_trial() {
  local n="$1"
  local dir="$BASE/trial-$(printf '%02d' "$n")"
  mkdir -p "$dir"
  cd "$dir" || return 1
  log "cov $n start"
  "$TWIN" keygen --out case >/dev/null 2>&1
  "$TWIN" ledger init --ledger ledger.jsonl --case "cov-$n" --key case.key --actor twin-cli --payload "{\"scenario\":\"coverage\",\"trial\":$n}" >/dev/null 2>&1
  cp "$HOME/hard/state.json" "$dir/state.json"
  local jf="$dir/fork.json"
  local t0=$(date +%s%3N)
  "$TWIN" fork --point "$POINT" --name "cov-hard-$n" --network "cov-hard-net-$n-$(date +%s)" \
    --egress eth0=none \
    --ledger "$dir/ledger.jsonl" --key "$dir/case.key" --state "$dir/state.json" \
    --vx "$VX" --json > "$jf" 2> "$dir/fork.err"
  local frc=$?
  local fid
  fid=$(jq -r ".twin_id // empty" "$jf" 2>/dev/null)
  local arc=99
  if [ "$frc" = "0" ] && [ -n "$fid" ]; then
    "$TWIN" acquire --fork "$fid" --tool memcap --memcap "$HOME/bin/twin-memcap" \
      --out "$dir/out" --ledger "$dir/ledger.jsonl" --key "$dir/case.key" \
      --state "$dir/state.json" --vx "$VX" --json > "$dir/acq.json" 2> "$dir/acq.err"
    arc=$?
  fi
  local t1=$(date +%s%3N)
  echo "$frc" > "$dir/fork.rc"
  echo "$arc" > "$dir/acq.rc"
  echo "$((t1-t0))" > "$dir/duration_ms.txt"
  if [ -f "$dir/out/coverage.json" ]; then cp "$dir/out/coverage.json" "$dir/coverage.json"; fi
  # keep coverage.json and JSON outputs; keep trial-20 dump for the YARA/YARA-X regression, remove others
  if [ "$n" = "20" ] && [ -f "$dir/out/mem.lime" ]; then
    mv "$dir/out/mem.lime" "$dir/mem-oci-20.lime"
  fi
  rm -rf "$dir/out"
  teardown_fork "$jf"
  log "cov $n done frc=$frc arc=$arc dur=$((t1-t0))ms"
}
export -f run_trial teardown_fork log
export PATH VIRTAX_API VIRTAX_API_KEY V TWIN VX BASE POINT HOME C2 VIP
rm -rf "$BASE"/trial-* "$BASE/run.log" "$BASE"/coverage_matrix.csv
for n in $(seq 1 20); do
  run_trial "$n" &
  while [ "$(jobs -rp | wc -l)" -ge 2 ]; do sleep 2; done
done
wait
log "all done"

#!/usr/bin/env bash
# LAB-D2 witness markers N=20: capture -> point-proof -> fork -> acquire -> scan (final binary, EFI lab).
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/env.sh"
BASE="$FINAL/rel"
mkdir -p "$BASE"
CASE="$HOME/cases/v127f-lab-d2"
rm -rf "$CASE"; mkdir -p "$CASE"
cd "$CASE" || exit 1
"$TWIN" keygen --out case >/dev/null 2>&1
"$TWIN" ledger init --ledger ledger.jsonl --case v127f-lab-d2 --key case.key --actor twin-lab \
  --payload '{"scenario":"dvwa-beacon","lab":"LAB-D2","version":"v0.1.27-final"}' >/dev/null 2>&1
LOG="$BASE/d2-run.log"
: > "$LOG"
for i in $(seq 1 20); do
  T="$CASE/trial-$(printf %02d "$i")"; mkdir -p "$T/out"
  echo "[$(date -u +%FT%TZ)] trial $i start" >> "$LOG"
  "$TWIN" capture --machine p1-victim --name "v127f-d2-$i" --ledger ledger.jsonl --key case.key \
    --state state.json --vx "$VX" --json > "$T/capture.json" 2> "$T/capture.err"; echo $? > "$T/capture.rc"
  P=$(jq -r '.point_id // empty' "$T/capture.json")
  "$TWIN" point-proof --point "$P" --network "v127f-d2-proof-$i" --case "$T" \
    --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --json \
    > "$T/proof.stdout.json" 2> "$T/proof.err"; echo $? > "$T/proof.rc"
  "$TWIN" fork --point "$P" --name "v127f-d2-acq-$i" --network "v127f-d2-iso-$i" --egress eth0=none \
    --state state.json --ledger ledger.jsonl --key case.key --vx "$VX" --json \
    > "$T/fork.json" 2> "$T/fork.err"; echo $? > "$T/fork.rc"
  F=$(jq -r '.twin_id // empty' "$T/fork.json" 2>/dev/null)
  if [ -n "$F" ]; then
    if "$TWIN" acquire --fork "$F" --tool auto --out "$T/out" --state state.json \
         --ledger ledger.jsonl --key case.key --vx "$VX" --json > "$T/acquire.json" 2> "$T/acquire.err"; then ARC=0; else ARC=$?; fi
  else
    ARC=99; echo "fork failed" > "$T/acquire.err"; echo "{}" > "$T/acquire.json"
  fi
  echo "$ARC" > "$T/acquire.rc"
  echo "[$(date -u +%FT%TZ)] trial $i capture_rc=$(cat "$T/capture.rc") proof_rc=$(cat "$T/proof.rc") fork_rc=$(cat "$T/fork.rc") acquire_rc=$ARC $(jq -c '{pre_marker_ok,post_marker_absent,point_in_time_ok,pre_marker_occurrences,post_marker_occurrences}' "$T/acquire.json" 2>/dev/null) branch_unique=$(jq -r '.branch_token_unique // "null"' "$T/fork.json" 2>/dev/null)" >> "$LOG"
  if [ -n "$F" ]; then
    "$VX" machine stop "$F" --force --wait >/dev/null 2>&1 || true
    "$VX" machine remove "$F" >/dev/null 2>&1 || true
  fi
  for d in $(jq -r '.disk_copy_ids[]?' "$T/fork.json" 2>/dev/null); do "$VX" disk remove "$d" >/dev/null 2>&1 || true; done
  n=$(jq -r '.network_id // empty' "$T/fork.json" 2>/dev/null); [ -n "$n" ] && "$VX" network remove "$n" >/dev/null 2>&1 || true
  [ -n "$P" ] && "$VX" point remove "$P" >/dev/null 2>&1 || true
  rm -rf "$T/out"
done
"$TWIN" ledger checkpoint --ledger ledger.jsonl --key case.key --out checkpoint.json --json > "$BASE/d2-checkpoint.json" 2> "$BASE/d2-checkpoint.err"; echo $? > "$BASE/d2-checkpoint.rc"
"$TWIN" ledger anchor --checkpoint checkpoint.json --out checkpoint.tsr --manifest checkpoint.anchor.json --json > "$BASE/d2-anchor.json" 2> "$BASE/d2-anchor.err"; echo $? > "$BASE/d2-anchor.rc"
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor --json > "$BASE/d2-verify-anchored.json" 2> "$BASE/d2-verify-anchored.err"; echo $? > "$BASE/d2-verify-anchored.rc"
"$VX" machine list --json > "$BASE/d2-vx-machines-after.json" 2>&1 || true
"$VX" point list --json > "$BASE/d2-vx-points-after.json" 2>&1 || true
"$VX" network list --json > "$BASE/d2-vx-networks-after.json" 2>&1 || true
"$VX" disk list --json > "$BASE/d2-vx-disks-after.json" 2>&1 || true
echo "run-d2 done"

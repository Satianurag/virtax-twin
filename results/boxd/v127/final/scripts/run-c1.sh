#!/usr/bin/env bash
# LAB-C1: point-proof N=10 via scripts/lab-rel.sh --mode c1, ledger anchored verify, live negatives.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/env.sh"
BASE="$FINAL/rel"
mkdir -p "$BASE"
CASE="$HOME/cases/v127f-lab-c1"
rm -rf "$CASE"; mkdir -p "$CASE"
cd "$FINAL/twin-src" || exit 1
TS="$(date -u +%Y%m%dT%H%M%SZ)"
export CASE TWIN_BIN="$TWIN" VX RESULTS_DIR="$BASE" CSV_C1="$BASE/point_proof.csv" CSV_MATCHED="$BASE/fork_vs_cold.csv" \
  TWIN_TRANSPORT=auto TWIN_SSH_KEY="$HOME/.ssh/twin_efi"
export PATH="$HOME/.local/bin:$PATH"
./scripts/lab-rel.sh --mode c1 --n 10 > "$BASE/c1-run.log" 2>&1
echo $? > "$BASE/c1-run.rc"
RUN_DIR=$(ls -dt "$BASE"/run-* | head -1)
echo "$RUN_DIR" > "$BASE/c1-run-dir.txt"
POINT=$(cat "$CASE/rel.point" 2>/dev/null)
echo "$POINT" > "$BASE/c1-point.txt"
cd "$CASE" || exit 1
"$TWIN" ledger checkpoint --ledger ledger.jsonl --key case.key --out checkpoint.json --json > "$BASE/c1-checkpoint.json" 2> "$BASE/c1-checkpoint.err"; echo $? > "$BASE/c1-checkpoint.rc"
"$TWIN" ledger anchor --checkpoint checkpoint.json --out checkpoint.tsr --manifest checkpoint.anchor.json --json > "$BASE/c1-anchor.json" 2> "$BASE/c1-anchor.err"; echo $? > "$BASE/c1-anchor.rc"
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor --json > "$BASE/c1-verify-anchored.json" 2> "$BASE/c1-verify-anchored.err"; echo $? > "$BASE/c1-verify-anchored.rc"
python3 "$FINAL/twin-src/scripts/verify_reference.py" --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json --json > "$BASE/c1-verify-reference.json" 2> "$BASE/c1-verify-reference.err"; echo $? > "$BASE/c1-verify-reference.rc"

# Live negatives (C1):
NEG="$BASE/negatives"; mkdir -p "$NEG"
# (b) wrong marker in state vs ledger point.captured -> exit 6, no point.proof / no acquisition entry
python3 - "$CASE/state.json" "$NEG/state-bad-marker.json" <<'PY'
import json, sys
st = json.load(open(sys.argv[1]))
for pid, p in st.get("points", {}).items():
    if p.get("marker_token"):
        p["marker_token"] = "TWINPROV_0123456789abcdef0123456789abcdef"
        break
json.dump(st, open(sys.argv[2], "w"), indent=2)
PY
cp "$CASE/ledger.jsonl" "$NEG/ledger-neg.jsonl"
cp "$CASE/case.key" "$NEG/case.key"; cp "$CASE/case.pub" "$NEG/case.pub"
mkdir -p "$NEG/wrong-marker"
"$TWIN" point-proof --point "$POINT" --network "v127f-neg-proof-wrong-marker" --case "$NEG/wrong-marker" \
  --ledger "$NEG/ledger-neg.jsonl" --key "$NEG/case.key" --state "$NEG/state-bad-marker.json" --vx "$VX" --json \
  > "$NEG/wrong-marker.json" 2> "$NEG/wrong-marker.err"; echo $? > "$NEG/wrong-marker.rc"
cp "$NEG/ledger-neg.jsonl" "$NEG/ledger-neg-after-wrong-marker.jsonl"
# (c) existing network refused exit 2
"$TWIN" point-proof --point "$POINT" --network "p1-open" --case "$NEG/existing-net" \
  --ledger "$NEG/ledger-neg.jsonl" --key "$NEG/case.key" --state "$CASE/state.json" --vx "$VX" --json \
  > "$NEG/existing-net.json" 2> "$NEG/existing-net.err"; echo $? > "$NEG/existing-net.rc"
# (d) acquire without point.proof in a fresh ledger -> exit 6 and no acquisition entry
NEGCASE="$NEG/no-proof-case"; rm -rf "$NEGCASE"; mkdir -p "$NEGCASE"
"$TWIN" keygen --out "$NEGCASE/case" >/dev/null 2>&1
"$TWIN" ledger init --ledger "$NEGCASE/ledger.jsonl" --case v127f-neg-noproof --key "$NEGCASE/case.key" --actor twin-cli --payload '{"scenario":"v127f-neg"}' >/dev/null 2>&1
"$TWIN" capture --machine p1-victim --name v127f-neg-point --ledger "$NEGCASE/ledger.jsonl" --key "$NEGCASE/case.key" \
  --state "$NEGCASE/state.json" --vx "$VX" --json > "$NEGCASE/capture.json" 2> "$NEGCASE/capture.err"; echo $? > "$NEGCASE/capture.rc"
NP=$(jq -r '.point_id // empty' "$NEGCASE/capture.json")
"$TWIN" fork --point "$NP" --name v127f-neg-fork --network v127f-neg-fork-net --egress eth0=none \
  --state "$NEGCASE/state.json" --ledger "$NEGCASE/ledger.jsonl" --key "$NEGCASE/case.key" --vx "$VX" --json \
  > "$NEGCASE/fork-no-proof.json" 2> "$NEGCASE/fork-no-proof.err"; echo $? > "$NEGCASE/fork-no-proof.rc"
# create a fork WITH --allow-cold-fallback (explicit authorization) then try to acquire into a ledger lacking the proof entry
"$TWIN" fork --point "$NP" --name v127f-neg-fork2 --network v127f-neg-fork-net2 --egress eth0=none --allow-cold-fallback \
  --state "$NEGCASE/state.json" --ledger "$NEGCASE/ledger.jsonl" --key "$NEGCASE/case.key" --vx "$VX" --json \
  > "$NEGCASE/fork-authorized.json" 2> "$NEGCASE/fork-authorized.err"; echo $? > "$NEGCASE/fork-authorized.rc"
F2=$(jq -r '.twin_id // empty' "$NEGCASE/fork-authorized.json")
if [ -n "$F2" ]; then
  # fresh ledger without any point.proof entry, same key
  cp "$NEGCASE/case.key" "$NEGCASE/case2.key" 2>/dev/null || true
  "$TWIN" ledger init --ledger "$NEGCASE/ledger-noproof.jsonl" --case v127f-neg-noproof2 --key "$NEGCASE/case.key" --actor twin-cli --payload '{"scenario":"v127f-neg2"}' >/dev/null 2>&1
  "$TWIN" acquire --fork "$F2" --tool auto --out "$NEGCASE/out" --state "$NEGCASE/state.json" \
    --ledger "$NEGCASE/ledger-noproof.jsonl" --key "$NEGCASE/case.key" --vx "$VX" --json \
    > "$NEGCASE/acquire-no-proof.json" 2> "$NEGCASE/acquire-no-proof.err"; echo $? > "$NEGCASE/acquire-no-proof.rc"
  echo "acquire_entries=$(grep -c '"kind":"acquisition"' "$NEGCASE/ledger-noproof.jsonl" 2>/dev/null || true)" > "$NEGCASE/acquire-no-proof.entries"
  "$VX" machine stop "$F2" --force --wait >/dev/null 2>&1 || true; "$VX" machine remove "$F2" >/dev/null 2>&1 || true
  for d in $(jq -r '.disk_copy_ids[]?' "$NEGCASE/fork-authorized.json" 2>/dev/null); do "$VX" disk remove "$d" >/dev/null 2>&1 || true; done
  n2=$(jq -r '.network_id // empty' "$NEGCASE/fork-authorized.json" 2>/dev/null); [ -n "$n2" ] && "$VX" network remove "$n2" >/dev/null 2>&1 || true
fi
"$VX" point remove "$NP" >/dev/null 2>&1 || true
# remove negative-case point from state? keep state/ledger; point removed.
echo "run-c1 done"

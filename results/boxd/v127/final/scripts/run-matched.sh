#!/usr/bin/env bash
# LAB-D2 matched fork-vs-cold baseline N=20 via scripts/lab-rel.sh --mode matched (final binary, EFI lab).
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/env.sh"
BASE="$FINAL/rel"
mkdir -p "$BASE"
CASE="$HOME/cases/v127f-lab-matched"
rm -rf "$CASE"; mkdir -p "$CASE"
cd "$FINAL/twin-src" || exit 1
TS="$(date -u +%Y%m%dT%H%M%SZ)"
export CASE TWIN_BIN="$TWIN" VX RESULTS_DIR="$BASE" CSV_MATCHED="$BASE/fork_vs_cold.csv" CSV_C1="$BASE/point_proof.csv" \
  TWIN_TRANSPORT=auto TWIN_SSH_KEY="$HOME/.ssh/twin_efi" COLD_READY_TIMEOUT_S="${COLD_READY_TIMEOUT_S:-120}"
export PATH="$HOME/.local/bin:$PATH"
./scripts/lab-rel.sh --mode matched --n 20 > "$BASE/matched-run.log" 2>&1
echo $? > "$BASE/matched-run.rc"
RUN_DIR=$(ls -dt "$BASE"/run-* | head -1)
echo "$RUN_DIR" > "$BASE/matched-run-dir.txt"
"$VX" machine list --json > "$BASE/matched-vx-machines-after.json" 2>&1 || true
"$VX" point list --json > "$BASE/matched-vx-points-after.json" 2>&1 || true
"$VX" network list --json > "$BASE/matched-vx-networks-after.json" 2>&1 || true
"$VX" disk list --json > "$BASE/matched-vx-disks-after.json" 2>&1 || true
echo "run-matched done"

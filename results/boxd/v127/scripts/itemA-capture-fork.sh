#!/usr/bin/env bash
# Item A — capture/fork N=20 on the fresh v0.1.27 lab (EFI dvwa-beacon scenario).
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/common.sh"
BASE="$HOME/v127/capture_fork"
mkdir -p "$BASE"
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
  "$TWIN" ledger init --ledger ledger.jsonl --case "v127-cap-$n" --key case.key --actor twin-cli \
    --payload "{\"scenario\":\"v127-capture-fork\",\"trial\":$n}" >/dev/null 2>&1
  t0=$(date +%s%3N)
  "$TWIN" capture --machine p1-victim --name "v127-cap-$n" \
    --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
    > capture.json 2> capture.err
  echo $? > capture.rc
  POINT=$(jq -r '.point_id // empty' capture.json 2>/dev/null)
  NETNAME="v127-iso-$n-$(date +%s)"
  "$TWIN" fork --point "$POINT" --name "v127-fork-$n" \
    --network "$NETNAME" --egress eth0=none \
    --probe-port 8080 --probe-path /login.php \
    --check-peer "$C2IP:4444" --check-peer "$VIP:8080" \
    --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
    > fork.json 2> fork.err
  echo $? > fork.rc
  t1=$(date +%s%3N)
  echo "$((t1 - t0))" > duration_ms.txt
  FIP=$(jq -r '.address // empty' fork.json 2>/dev/null)
  FID=$(jq -r '.twin_id // empty' fork.json 2>/dev/null)
  NET=$(jq -r '.network_id // empty' fork.json 2>/dev/null)
  if [ -n "$FIP" ] && [ "$FIP" != "null" ]; then
    rev_probe "$VIP" "$FIP" reverse-victim-to-fork.txt
    rev_probe "$C2IP" "$FIP" reverse-c2-to-fork.txt
  fi
  "$VX" machine list --json > vx-machines-after-fork.json 2>&1 || true
  "$VX" port list --json > vx-ports-after-fork.json 2>&1 || true
  if [ -n "$NET" ]; then
    "$VX" machine list --network "$NET" --json > net-members.json 2> net-members.err || true
  fi
  teardown_fork fork.json
  if [ -n "$POINT" ]; then "$VX" point remove "$POINT" >/dev/null 2>&1 || true; fi
  log "trial $n done crc=$(cat capture.rc) frc=$(cat fork.rc) point=$POINT fip=$FIP dur=$((t1 - t0))ms"
done

"$VX" machine list --json > "$BASE/vx-machines-after.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-after.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-after.json" 2>&1 || true
"$VX" disk list --json > "$BASE/vx-disks-after.json" 2>&1 || true
log "all done"
echo "itemA done"

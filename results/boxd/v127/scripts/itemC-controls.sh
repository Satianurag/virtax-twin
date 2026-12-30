#!/usr/bin/env bash
# Item C.2 — 3x3 negative/positive controls: R1b (same net egress none), R2 (same net egress all),
# fresh-all (fresh net egress all). One variable at a time, 3 runs each.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/common.sh"
BASE="$HOME/v127/isolation"
mkdir -p "$BASE"
log() { echo "[$(date -u +%FT%TZ)] $*" >> "$BASE/run.log"; }
"$VX" machine list --json > "$BASE/vx-machines-before.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-before.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-before.json" 2>&1 || true

for kind in r1b r2 freshall; do
  for n in 1 2 3; do
    d="$BASE/ctrl-$kind-$n"
    rm -rf "$d"
    mkdir -p "$d"
    cd "$d" || exit 1
    log "ctrl $kind $n start"
    "$TWIN" keygen --out case >/dev/null 2>&1
    "$TWIN" ledger init --ledger ledger.jsonl --case "v127-ctrl-$kind-$n" --key case.key --actor twin-cli \
      --payload "{\"scenario\":\"v127-controls\",\"kind\":\"$kind\",\"trial\":$n}" >/dev/null 2>&1
    "$TWIN" capture --machine p1-victim --name "v127-ctrl-$kind-$n" \
      --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
      > capture.json 2> capture.err
    echo $? > capture.rc
    POINT=$(jq -r '.point_id // empty' capture.json 2>/dev/null)
    case "$kind" in
      r1b)
        NETARG="$NET_OPEN"; EGRESS="eth0=none"; EXTRA=(--reuse-network)
        ;;
      r2)
        NETARG="$NET_OPEN"; EGRESS="eth0=all"; EXTRA=(--reuse-network --allow-non-none)
        ;;
      freshall)
        NETARG="v127-ctrl-fresh-$n-$(date +%s)"; EGRESS="eth0=all"; EXTRA=(--allow-non-none)
        ;;
    esac
    "$TWIN" fork --point "$POINT" --name "v127-ctrl-fork-$kind-$n" \
      --network "$NETARG" --egress "$EGRESS" "${EXTRA[@]}" \
      --probe-port 8080 --probe-path /login.php \
      --check-peer "$C2IP:4444" --check-peer "$VIP:8080" \
      --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
      > fork.json 2> fork.err
    echo $? > fork.rc
    FIP=$(jq -r '.address // empty' fork.json 2>/dev/null)
    if [ -n "$FIP" ] && [ "$FIP" != "null" ]; then
      rev_probe "$VIP" "$FIP" reverse-victim-to-fork.txt
      rev_probe "$C2IP" "$FIP" reverse-c2-to-fork.txt
    fi
    "$VX" machine list --json > vx-machines-after-fork.json 2>&1 || true
    teardown_fork fork.json
    if [ -n "$POINT" ]; then "$VX" point remove "$POINT" >/dev/null 2>&1 || true; fi
    log "ctrl $kind $n done crc=$(cat capture.rc) frc=$(cat fork.rc) fip=$FIP"
  done
done

"$VX" machine list --json > "$BASE/vx-machines-after.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-after.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-after.json" 2>&1 || true
log "all controls done"
echo "itemC-controls done"

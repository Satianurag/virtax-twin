#!/usr/bin/env bash
# Item C.3 — original containment N=20 on the EFI scenario victim: egress-only negative control,
# --isolate unplug (both directions fail, machine running), --restore fresh network, move back.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/common.sh"
START="${START:-1}"
END="${END:-20}"
BASE="$HOME/v127/containment"
CASE="$BASE/case"
mkdir -p "$BASE" "$CASE"
log() { echo "[$(date -u +%FT%TZ)] $*" >> "$BASE/run.log"; }
cd "$CASE" || exit 1
if [ ! -f ledger.jsonl ]; then
  "$TWIN" keygen --out case >/dev/null 2>&1
  "$TWIN" ledger init --ledger ledger.jsonl --case v127-contain --key case.key --actor twin-cli \
    --payload '{"scenario":"v127-containment"}' >/dev/null 2>&1
fi
"$VX" machine list --json > "$BASE/vx-machines-before.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-before.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-before.json" 2>&1 || true
"$VX" machine egress "$V" eth0 --all >/dev/null 2>&1 || true
if ! wait_http "$VIP"; then
  log "initial victim HTTP failed; moving back"
  move_victim_back || { log "move_victim_back failed"; exit 1; }
fi

for n in $(seq "$START" "$END"); do
  d="$BASE/trial-$(printf %02d "$n")"
  mkdir -p "$d"
  cd "$d" || exit 1
  old_vip="$VIP"
  pre_state=$(victim_state "$VIP")
  pre_hash="${pre_state%%:*}"
  pre_pid="${pre_state#*:}"
  log "contain $n start vip=$VIP"
  t0=$(date +%s%3N)
  "$TWIN" contain --machine "$V" --net eth0 \
    --external-url http://1.1.1.1/ --dns-name example.com \
    --local-health-url http://127.0.0.1:8080/login.php \
    --beacon-process beacon \
    --c2-machine "$C2" --c2-port 4444 --c2-log /var/log/mock_c2.jsonl \
    --peer-health-url "http://$VIP:8080/login.php" \
    --restore --isolate \
    --ledger "$CASE/ledger.jsonl" --key "$CASE/case.key" --state "$CASE/state.json" \
    --vx "$VX" --transport auto --json > "contain-$n.json" 2> "contain-$n.err"
  rc=$?
  t1=$(date +%s%3N)
  dur=$((t1 - t0))
  new_vip=$(jq -r '.restore_network.restore_address // empty' "contain-$n.json" 2>/dev/null)
  wait_http "$new_vip" || true
  post_state=$(victim_state "$new_vip")
  post_hash="${post_state%%:*}"
  post_pid="${post_state#*:}"
  mb_ok=false
  mb_ip=""
  if move_victim_back; then mb_ok=true; mb_ip="$VIP"; fi
  rid=$(jq -r '.restore_network.restore_network_id // empty' "contain-$n.json" 2>/dev/null)
  if [ -n "$rid" ] && [ "$mb_ok" = "true" ]; then
    "$VX" network remove "$rid" >/dev/null 2>&1 || true
  fi
  printf 'rc=%s\nduration_ms=%s\nold_vip=%s\nnew_vip=%s\nmb_ok=%s\nmb_ip=%s\npre_hash=%s\npre_pid=%s\npost_hash=%s\npost_pid=%s\n' \
    "$rc" "$dur" "$old_vip" "$new_vip" "$mb_ok" "$mb_ip" "$pre_hash" "$pre_pid" "$post_hash" "$post_pid" > meta.txt
  log "contain $n done rc=$rc dur=${dur}ms old=$old_vip new=$new_vip mb_ok=$mb_ok mb_ip=$mb_ip"
done

"$VX" machine list --json > "$BASE/vx-machines-after.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-after.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-after.json" 2>&1 || true
log "all containment done"
echo "itemC-containment done"

#!/usr/bin/env bash
# Item C.3 top-up with the final binary: original containment N=20 on the EFI scenario victim.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/env.sh"
START="${START:-1}"
END="${END:-20}"
BASE="$FINAL/containment"
CASE="$BASE/case"
mkdir -p "$BASE" "$CASE"
log() { echo "[$(date -u +%FT%TZ)] $*" >> "$BASE/run.log"; }
cd "$CASE" || exit 1
if [ ! -f ledger.jsonl ]; then
  "$TWIN" keygen --out case >/dev/null 2>&1
  "$TWIN" ledger init --ledger ledger.jsonl --case v127f-contain --key case.key --actor twin-cli \
    --payload '{"scenario":"v127f-containment"}' >/dev/null 2>&1
fi
"$VX" machine list --json > "$BASE/vx-machines-before.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-before.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-before.json" 2>&1 || true
"$VX" disk list --json > "$BASE/vx-disks-before.json" 2>&1 || true

get_vip() {
  "$VX" machine get "$V" --json | jq -r '.shape.devices[]? | select(.kind=="net" and .name=="eth0") | .address' | head -1
}
wait_http() {
  local ip="$1" i code=""
  for i in $(seq 1 160); do
    if [ -n "$ip" ] && [ "$ip" != "null" ]; then
      code=$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://$ip:8080/login.php" 2>/dev/null || true)
      [ "$code" = "200" ] && return 0
    fi
    sleep 0.5
  done
  return 1
}
move_victim_back() {
  "$VX" machine unplug "$V" eth0 >/dev/null 2>&1 || true
  sleep 1
  "$VX" machine plug "$V" net eth0 "$NET_OPEN" >/dev/null 2>&1 || true
  sleep 2
  "$VX" machine egress "$V" eth0 --all >/dev/null 2>&1 || true
  local i ip code=""
  for i in $(seq 1 160); do
    ip=$(get_vip)
    if [ -n "$ip" ] && [ "$ip" != "null" ]; then
      code=$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://$ip:8080/login.php" 2>/dev/null || true)
      if [ "$code" = "200" ]; then
        VIP="$ip"
        sed -i "s/^VIP=.*/VIP=$VIP/" "$HOME/p1/state.env"
        return 0
      fi
    fi
    sleep 0.5
  done
  return 1
}
victim_state() {
  local ip="$1"
  "${SSH[@]}" twin@"$ip" 'bash -s' 2>/dev/null <<'EOS' | tr -d '\r\n'
h=$(sha256sum /opt/beacon/beacon /etc/cron.d/twin-beacon 2>/dev/null | awk '{print $1}' | paste -sd, -)
p=$(pgrep -x beacon 2>/dev/null | sort -n | paste -sd, -)
echo "$h:$p"
EOS
}

"$VX" machine egress "$V" eth0 --all >/dev/null 2>&1 || true
if ! wait_http "$VIP"; then
  log "initial victim HTTP failed; moving back"
  move_victim_back || { log "move_victim_back failed"; exit 1; }
fi
sha256sum "$TWIN" "$VX" > "$BASE/toolchain.sha256" 2>&1 || true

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
"$VX" disk list --json > "$BASE/vx-disks-after.json" 2>&1 || true
log "all containment done"
echo "run-containment done"

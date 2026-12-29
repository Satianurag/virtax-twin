#!/usr/bin/env bash
# P1 containment on twin-b: flip the original victim's egress to none through
# the virtax API (vx machine egress <M> eth0 --none) and verify:
#   - outbound internet is cut (curl timeout; external DNS fails)
#   - the original keeps serving locally (DVWA 200 on 127.0.0.1:8080)
#   - a same-network peer (mock C2) is STILL reachable in both directions:
#     egress none is outbound-internet only, not lateral isolation.
# Restores egress=all between trials; leaves the original contained at the end.
# Writes ~/p1/out/containment.csv + raw logs.
set -uo pipefail
P1="${P1:-$HOME/p1}"
source "$P1/state.env"
export PATH="$HOME/.local/bin:$PATH"
export VIRTAX_API=10.44.85.84
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
N="${1:-20}"
START="${2:-1}"
OUT="$P1/out"; LOGS="$OUT/logs"; mkdir -p "$LOGS"
CSV="$OUT/containment.csv"
if [ ! -f "$CSV" ]; then
  echo "run,machine_id,net,egress_before,egress_after,curl_internet,dns_result,original_http_health,same_network_peer_reachable,original_still_running,notes" > "$CSV"
fi
SSH=(ssh -i "$HOME/.ssh/twin_efi" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
gssh() { local ip=$1; shift; "${SSH[@]}" "twin@$ip" "$@"; }
now_ms() { date +%s%3N; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
c2_hits() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
path, ip, start = sys.argv[1], sys.argv[2], sys.argv[3]
n = 0
for line in open(path):
    try:
        r = json.loads(line)
    except Exception:
        continue
    if r.get("peer", "").split(":")[0] == ip and r.get("time_utc", "") >= start:
        n += 1
print(n)
PY
}
peer_ok() {
  gssh "$VIP" "python3 -c 'import socket; s=socket.create_connection((\"$C2IP\",4444),3); s.close(); print(\"ok\")' 2>/dev/null || echo fail"
}

for r in $(seq "$START" $(( START + N - 1 ))); do
  RUNLOG="$LOGS/contain-run-$(printf '%02d' "$r").log"
  : > "$RUNLOG"
  log() { echo "[$(utc)] $*" >> "$RUNLOG"; }
  T_START=$(utc)
  vx machine egress "$V" eth0 --all >/dev/null 2>&1
  E0=$(vx machine get "$V" --json | jq -r '.shape.devices[]|select(.name=="eth0")|.egress')
  vx machine get "$V" --json > "$OUT/contain-get-before-$r.json" 2>/dev/null
  PRE_HTTP=$(gssh "$VIP" "curl -s -m 5 -o /dev/null -w '%{http_code}' http://example.com 2>/dev/null || echo 000")
  PRE_DNS=$(gssh "$VIP" "sudo resolvectl flush-caches 2>/dev/null; getent hosts example.com >/dev/null 2>&1 && echo ok || echo fail")
  PRE_PEER=$(peer_ok)
  ORIG_BEACON_PID=$(gssh "$VIP" "pgrep -f '/opt/beacon/beacon' | head -1" 2>/dev/null)
  T0=$(now_ms)
  vx machine egress "$V" eth0 --none > "$RUNLOG" 2>&1
  T1=$(now_ms)
  FLIP_MS=$(( T1 - T0 ))
  E1=$(vx machine get "$V" --json | jq -r '.shape.devices[]|select(.name=="eth0")|.egress')
  vx machine get "$V" --json > "$OUT/contain-get-after-$r.json" 2>/dev/null
  CURL_OUT=$(gssh "$VIP" "curl -s -m 3 -o /dev/null -w 'http=%{http_code}' http://1.1.1.1/ 2>&1; echo \" rc=\$?\"")
  DNS_OUT=$(gssh "$VIP" "sudo resolvectl flush-caches 2>/dev/null; getent hosts example.com 2>&1; echo \" rc=\$?\"")
  HTTP_HEALTH=$(gssh "$VIP" "curl -s -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/login.php" 2>/dev/null)
  PEER_OUT=$(peer_ok)
  PEER_IN=$(gssh "$C2IP" "curl -s -m 3 -o /dev/null -w '%{http_code}' http://$VIP:8080/login.php" 2>/dev/null || echo 000)
  PHASE=$(vx machine get "$V" --json | jq -r .phase)
  BEACON=$(gssh "$VIP" "ps -p ${ORIG_BEACON_PID:-0} -o comm= 2>/dev/null | tr -d ' '" 2>/dev/null)
  gssh "$C2IP" "sudo cat /var/log/mock_c2.jsonl" > "$OUT/c2-contain-$r.jsonl" 2>/dev/null
  C2_DURING=$(c2_hits "$OUT/c2-contain-$r.jsonl" "$VIP" "$T_START")
  log "run=$r e0=$E0 e1=$E1 flip_ms=$FLIP_MS pre_http=$PRE_HTTP pre_dns=$PRE_DNS pre_peer=$PRE_PEER"
  log "contained curl='$CURL_OUT' dns='$DNS_OUT' http_health=$HTTP_HEALTH peer_out=$PEER_OUT peer_in=$PEER_IN phase=$PHASE beacon_pid=${ORIG_BEACON_PID:-none} beacon=$BEACON c2_hits_during=$C2_DURING"
  T2=$(now_ms)
  vx machine egress "$V" eth0 --all > "$RUNLOG" 2>&1
  T3=$(now_ms)
  RESTORE_MS=$(( T3 - T2 ))
  E2=$(vx machine get "$V" --json | jq -r '.shape.devices[]|select(.name=="eth0")|.egress')
  RESTORE_HTTP=$(gssh "$VIP" "curl -s -m 5 -o /dev/null -w '%{http_code}' http://example.com 2>/dev/null || echo 000")
  RESTORE_DNS=$(gssh "$VIP" "sudo resolvectl flush-caches 2>/dev/null; getent hosts example.com >/dev/null 2>&1 && echo ok || echo fail")
  log "restored e2=$E2 restore_ms=$RESTORE_MS restore_http=$RESTORE_HTTP restore_dns=$RESTORE_DNS"

  if [ "$E0" = "true" ]; then EB=all; else EB=none; fi
  if [ "$E1" = "false" ]; then EA=none; else EA=all; fi
  CURL_RES="blocked"
  case "$CURL_OUT" in *rc=28*) CURL_RES="blocked_timeout";; *rc=7*) CURL_RES="blocked_refused";; *http=000*) CURL_RES="blocked";; esac
  case "$DNS_OUT" in *rc=2*|*"not known"*|*"not found"*|*NXDOMAIN*) DNS_RES="nxdomain";; *rc=0*) DNS_RES="resolved";; *) DNS_RES="fail";; esac
  PEER_REACH=false
  if [ "$PEER_OUT" = "ok" ] && [ "$PEER_IN" = "200" ]; then PEER_REACH=true; fi
  STILL=false
  if [ "$PHASE" = "running" ] && [ -n "$BEACON" ]; then STILL=true; fi
  NOTES="dns_probe=flush-caches+example.com;flip_ms=$FLIP_MS;restore_ms=$RESTORE_MS;pre_http=$PRE_HTTP;pre_dns=$PRE_DNS;pre_peer=$PRE_PEER;peer_in_http=$PEER_IN;beacon_pid=${ORIG_BEACON_PID:-none};c2_hits_during=$C2_DURING;restore_http=$RESTORE_HTTP;restore_dns=$RESTORE_DNS;e2=$E2"
  echo "$r,$V,eth0,$EB,$EA,$CURL_RES,$DNS_RES,$HTTP_HEALTH,$PEER_REACH,$STILL,$NOTES" >> "$CSV"
  echo "run $r: egress $EB->$EA curl=$CURL_RES dns=$DNS_RES health=$HTTP_HEALTH peer=$PEER_REACH running=$STILL"
  rm -f "$OUT/c2-contain-$r.jsonl"
done

# leave the original contained after the trials
vx machine egress "$V" eth0 --none > "$LOGS/contain-final.log" 2>&1
E_FINAL=$(vx machine get "$V" --json | jq -r '.shape.devices[]|select(.name=="eth0")|.egress')
FINAL_CURL=$(gssh "$VIP" "curl -s -m 3 -o /dev/null -w 'http=%{http_code}' http://1.1.1.1/ 2>&1; echo \" rc=\$?\"")
FINAL_HEALTH=$(gssh "$VIP" "curl -s -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/login.php" 2>/dev/null)
echo "final egress=$E_FINAL curl='$FINAL_CURL' health=$FINAL_HEALTH" >> "$LOGS/contain-final.log"
echo "contain done rows=$(($(wc -l < "$CSV") - 1)) final_egress=$E_FINAL"

#!/usr/bin/env bash
# P1 branching replay on twin-b (EFI Debian victim, benign scenario).
# Runs on the twin-b boxd host. Each run captures a fresh point of the
# compromised victim and forks three twins from it:
#   R1  fresh isolated network, egress eth0=none  (blocked: C2 on another net)
#   R2  p1-open network (mock C2 same net), egress eth0=all  (answered, control)
#   R1b p1-open network (mock C2 same net), egress eth0=none (same-net answered)
# Attempts are counted inside each fork from /proc/net/snmp Tcp ActiveOpens
# delta; answered connections from the mock C2 JSONL log (peer IP + UTC time).
# Writes ~/p1/out/replay.csv (docs/evidence-program.md columns) + raw logs.
set -uo pipefail
P1="${P1:-$HOME/p1}"
source "$P1/state.env"
export PATH="$HOME/.local/bin:$PATH"
export VIRTAX_API=10.44.85.84
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
N="${1:-20}"
START="${2:-1}"
WINDOW="${WINDOW:-10}"
OUT="$P1/out"; LOGS="$OUT/logs"; mkdir -p "$LOGS"
CSV="$OUT/replay.csv"
if [ ! -f "$CSV" ]; then
  echo "run,point_id,r1_twin_id,r1_network,r1_egress,r1_attempts,r1_answered,r2_twin_id,r2_network,r2_egress,r2_attempts,r2_answered,r1b_twin_id,r1b_egress,r1b_attempts,r1b_answered,conntrack_method,differential_ok,notes" > "$CSV"
fi
SSH=(ssh -i "$HOME/.ssh/twin_efi" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=4 -o LogLevel=ERROR)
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
sample() {
  gssh "$1" 'echo "$(grep -c "^sent:" /var/log/twin-beacon.log || true) $(awk "/^Tcp:/{print \$6}" /proc/net/snmp | tail -1)"' 2>/dev/null
}
wait_ssh() {
  local ip=$1 i
  for i in $(seq 1 40); do
    if gssh "$ip" true 2>/dev/null; then return 0; fi
    sleep 0.5
  done
  return 1
}

for r in $(seq "$START" $(( START + N - 1 ))); do
  RUNLOG="$LOGS/replay-run-$(printf '%02d' "$r").log"
  : > "$RUNLOG"
  log() { echo "[$(utc)] $*" >> "$RUNLOG"; }
  RUN_START=$(utc)
  ORIG_HTTP=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$VIP:8080/login.php" 2>/dev/null || echo 000)
  T0=$(now_ms)
  P=$(vx machine capture "$V" --name "p1-rp-$r" --json | jq -r .id)
  T1=$(now_ms)
  vx point wait "$P" >/dev/null 2>&1
  T2=$(now_ms)
  vx point pin "$P" >/dev/null 2>&1 || true
  CAP_MS=$((T1 - T0)); READY_MS=$((T2 - T1))
  BD=$(vx point get "$P" --json | jq -r '.disks[]|select(.name=="boot").disk')
  SD=$(vx point get "$P" --json | jq -r '.disks[]|select(.name=="seed").disk')
  NET_ISO=$(vx network create --name "p1-iso-$r" --json | jq -r .id)
  log "run=$r point=$P cap_ms=$CAP_MS ready_ms=$READY_MS net_iso=$NET_ISO orig_http=$ORIG_HTTP start=$RUN_START"

  NAMES=(r1 r2 r1b)
  NETS=("$NET_ISO" "$NET_OPEN" "$NET_OPEN")
  EGS=(none all none)
  declare -a B_M B_IP B_BC B_SC B_FORKMS B_S0 B_A0 B_T0 B_S1 B_A1 B_T1 B_WIN B_ATT B_ANS B_SD
  for i in 0 1 2; do
    name=${NAMES[$i]}; net=${NETS[$i]}; eg=${EGS[$i]}
    BC=$(vx disk copy "$BD" --name "p1-$name-$r-boot" --json | jq -r .id)
    SC=$(vx disk copy "$SD" --name "p1-$name-$r-seed" --json | jq -r .id)
    vx disk wait "$BC" >/dev/null 2>&1; vx disk wait "$SC" >/dev/null 2>&1
    F0=$(now_ms)
    M=$(vx machine create "$BC" --point "$P" --name "p1-$name-$r" --block "seed=$SC" --net "eth0=$net" --egress "eth0=$eg" --wait --json | jq -r .id)
    F1=$(now_ms)
    IP=$(vx machine get "$M" --json | jq -r '.shape.devices[]|select(.kind=="net")|.address')
    B_M[$i]=$M; B_IP[$i]=$IP; B_BC[$i]=$BC; B_SC[$i]=$SC; B_FORKMS[$i]=$((F1 - F0))
    log "fork $name id=$M ip=$IP net=$net egress=$eg fork_ms=$((F1 - F0))"
  done

  sudo conntrack -F >> "$RUNLOG" 2>&1
  log "conntrack flush method=flush cmd='sudo conntrack -F'"

  for i in 0 1 2; do
    IP=${B_IP[$i]}
    if ! wait_ssh "$IP"; then log "SSH_FAIL ${NAMES[$i]} $IP"; fi
    B_T0[$i]=$(now_ms)
    read -r s a < <(sample "$IP")
    B_S0[$i]=${s:-0}; B_A0[$i]=${a:-0}
    log "t0 ${NAMES[$i]} ip=$IP sent=${B_S0[$i]} active=${B_A0[$i]}"
  done
  sleep "$WINDOW"
  C2SNAP="$OUT/c2-snapshot-$r.jsonl"
  gssh "$C2IP" "sudo cat /var/log/mock_c2.jsonl" > "$C2SNAP" 2>/dev/null
  for i in 0 1 2; do
    IP=${B_IP[$i]}
    B_T1[$i]=$(now_ms)
    read -r s a < <(sample "$IP")
    B_S1[$i]=${s:-0}; B_A1[$i]=${a:-0}
    SS=$(gssh "$IP" "ss -tan 2>/dev/null | grep 4444 | head -3 | tr '\n' ';'" 2>/dev/null)
    PS=$(gssh "$IP" "ps -eo pid,comm,args | grep '[b]eacon' | head -2 | tr '\n' ';'" 2>/dev/null)
    B_WIN[$i]=$(( B_T1[$i] - B_T0[$i] ))
    B_ATT[$i]=$(( B_A1[$i] - B_A0[$i] ))
    B_SD[$i]=$(( B_S1[$i] - B_S0[$i] ))
    B_ANS[$i]=$(c2_hits "$C2SNAP" "$IP" "$RUN_START")
    log "t1 ${NAMES[$i]} ip=$IP sent=${B_S1[$i]} active=${B_A1[$i]} window_ms=${B_WIN[$i]} attempts=${B_ATT[$i]} sent_delta=${B_SD[$i]} c2_hits=${B_ANS[$i]} ss='$SS' ps='$PS'"
  done

  R1_ANS=${B_ANS[0]}; R2_ANS=${B_ANS[1]}; R1B_ANS=${B_ANS[2]}
  R1_ATT=${B_ATT[0]}; R2_ATT=${B_ATT[1]}; R1B_ATT=${B_ATT[2]}
  DIFF=false
  if [ "$R1_ANS" -eq 0 ] && [ "$R2_ANS" -ge 1 ] && [ "$R1B_ANS" -ge 1 ] && [ "$R1_ATT" -ge 1 ] && [ "$R2_ATT" -ge 1 ] && [ "$R1B_ATT" -ge 1 ]; then DIFF=true; fi
  NOTES="cap_ms=$CAP_MS;ready_ms=$READY_MS;fork_ms=r1:${B_FORKMS[0]};r2:${B_FORKMS[1]};r1b:${B_FORKMS[2]};window_ms=r1:${B_WIN[0]};r2:${B_WIN[1]};r1b:${B_WIN[2]};sent_delta=r1:${B_SD[0]};r2:${B_SD[1]};r1b:${B_SD[2]};orig_http=$ORIG_HTTP;c2_ips=r1:${B_IP[0]};r2:${B_IP[1]};r1b:${B_IP[2]}"
  echo "$r,$P,${B_M[0]},$NET_ISO,none,$R1_ATT,$R1_ANS,${B_M[1]},$NET_OPEN,all,$R2_ATT,$R2_ANS,${B_M[2]},none,$R1B_ATT,$R1B_ANS,flush,$DIFF,$NOTES" >> "$CSV"
  log "RESULT run=$r differential_ok=$DIFF r1=${R1_ATT}/${R1_ANS} r2=${R2_ATT}/${R2_ANS} r1b=${R1B_ATT}/${R1B_ANS}"
  echo "run $r: differential_ok=$DIFF r1_att=$R1_ATT r1_ans=$R1_ANS r2_att=$R2_ATT r2_ans=$R2_ANS r1b_att=$R1B_ATT r1b_ans=$R1B_ANS"

  for i in 0 1 2; do vx machine stop "${B_M[$i]}" >/dev/null 2>&1; done
  for i in 0 1 2; do
    vx machine wait "${B_M[$i]}" stopped >/dev/null 2>&1
    vx machine remove "${B_M[$i]}" >/dev/null 2>&1
    vx disk remove "${B_BC[$i]}" >/dev/null 2>&1
    vx disk remove "${B_SC[$i]}" >/dev/null 2>&1
  done
  vx point remove "$P" >/dev/null 2>&1
  vx network remove "$NET_ISO" >/dev/null 2>&1
  LEFT=$(vx machine list --json | jq '.machines | length' 2>/dev/null)
  log "teardown machines_left=$LEFT"
  rm -f "$C2SNAP"
done
echo "replay done N=$N rows=$(($(wc -l < "$CSV") - 1))"

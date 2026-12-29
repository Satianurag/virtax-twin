#!/usr/bin/env bash
# P1 remediation proof on twin-b (EFI Debian victim, benign scenario).
# For each run, from the retained pre-fix incident point P_FIX:
#   1. fork F on a fresh isolated network (egress none)
#   2. patch F: stop the benign beacon, remove /opt/beacon/beacon + cron +
#      /tmp staging files, drop caches (never touches the original)
#   3. capture remediated point R from F
#   4. fork proof twin P from R on a fresh isolated network; probe: beacon
#      absent, files absent, DVWA healthy
#   5. fork unpatched twin U from P_FIX (same pre-fix point = rollback);
#      probe: beacon present, files present, DVWA healthy
#   6. verify the original victim is untouched (API shape, beacon pid,
#      binary/cron sha256, HTTP 200, C2 hits still arriving)
# Writes ~/p1/out/remediation.csv + raw logs.
set -uo pipefail
P1="${P1:-$HOME/p1}"
source "$P1/state.env"
export PATH="$HOME/.local/bin:$PATH"
export VIRTAX_API=10.44.85.84
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
N="${1:-20}"
START="${2:-1}"
OUT="$P1/out"; LOGS="$OUT/logs"; mkdir -p "$LOGS"
CSV="$OUT/remediation.csv"
if [ ! -f "$CSV" ]; then
  echo "run,fix_fork_id,remediated_point_id,proof_fork_id,probe_patched_result,probe_unpatched_result,probe_differential_ok,original_untouched,rollback_ok,notes" > "$CSV"
fi
SSH=(ssh -i "$HOME/.ssh/twin_efi" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=4 -o LogLevel=ERROR)
gssh() { local ip=$1; shift; "${SSH[@]}" "twin@$ip" "$@"; }
now_ms() { date +%s%3N; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
wait_ssh() {
  local ip=$1 i
  for i in $(seq 1 40); do
    if gssh "$ip" true 2>/dev/null; then return 0; fi
    sleep 0.5
  done
  return 1
}
probe() { # ip -> one-line probe result
  gssh "$1" 'b=$(pgrep -x beacon | head -1); f=no; [ -f /opt/beacon/beacon ] && f=yes; c=no; [ -f /etc/cron.d/twin-beacon ] && c=yes; app=$(curl -s -m 3 -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/login.php 2>/dev/null || echo 000); echo "pid=${b:-none} bin=$f cron=$c app=$app"' 2>/dev/null
}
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
fork_from() { # boot_disk seed_disk point name net egress -> "m ip bc sc fork_ms"
  local bd=$1 sd=$2 pt=$3 name=$4 net=$5 eg=$6 bc sc t0 t1 m ip
  bc=$(vx disk copy "$bd" --name "$name-boot" --json | jq -r .id)
  sc=$(vx disk copy "$sd" --name "$name-seed" --json | jq -r .id)
  vx disk wait "$bc" >/dev/null 2>&1; vx disk wait "$sc" >/dev/null 2>&1
  t0=$(now_ms)
  m=$(vx machine create "$bc" --point "$pt" --name "$name" --block "seed=$sc" --net "eth0=$net" --egress "eth0=$eg" --wait --json | jq -r .id)
  t1=$(now_ms)
  ip=$(vx machine get "$m" --json | jq -r '.shape.devices[]|select(.kind=="net")|.address')
  echo "$m $ip $bc $sc $((t1 - t0))"
}

# Retained pre-fix incident point for remediation (captured once).
if [ -f "$P1/remediate.point" ] && [ -s "$P1/remediate.point" ]; then
  P_FIX=$(cat "$P1/remediate.point")
else
  P_FIX=$(vx machine capture "$V" --name p1-incident --json | jq -r .id)
  vx point wait "$P_FIX" >/dev/null 2>&1
  vx point pin "$P_FIX" >/dev/null 2>&1 || true
  echo "$P_FIX" > "$P1/remediate.point"
fi
PBD=$(vx point get "$P_FIX" --json | jq -r '.disks[]|select(.name=="boot").disk')
PSD=$(vx point get "$P_FIX" --json | jq -r '.disks[]|select(.name=="seed").disk')
echo "P_FIX=$P_FIX boot=$PBD seed=$PSD"

for r in $(seq "$START" $(( START + N - 1 ))); do
  RUNLOG="$LOGS/remed-run-$(printf '%02d' "$r").log"
  : > "$RUNLOG"
  log() { echo "[$(utc)] $*" >> "$RUNLOG"; }
  RUN_START=$(utc)
  ORIG_BEFORE=$(vx machine get "$V" --json | jq -c '{id,phase,shape}')
  ORIG_PID_BEFORE=$(gssh "$VIP" "pgrep -x beacon | head -1" 2>/dev/null)
  ORIG_HTTP_BEFORE=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$VIP:8080/login.php" 2>/dev/null || echo 000)
  ORIG_BIN_BEFORE=$(gssh "$VIP" "sha256sum /opt/beacon/beacon 2>/dev/null | cut -d' ' -f1" 2>/dev/null)
  ORIG_CRON_BEFORE=$(gssh "$VIP" "sha256sum /etc/cron.d/twin-beacon 2>/dev/null | cut -d' ' -f1" 2>/dev/null)

  NET_FIX=$(vx network create --name "p1-fix-iso-$r" --json | jq -r .id)
  read -r F FIP FBC FSC FMS < <(fork_from "$PBD" "$PSD" "$P_FIX" "p1-fix-$r" "$NET_FIX" none)
  wait_ssh "$FIP"
  log "run=$r fix=$F ip=$FIP fork_ms=$FMS"

  # patch inside the fix fork (never the original)
  PATCH_OUT=$(gssh "$FIP" 'bash -s' <<'EOS' 2>&1
timeout 5 sudo systemctl stop twin-beacon-loop.service 2>/dev/null || true
sudo pkill -9 -x beacon 2>/dev/null || true
sleep 1
sudo rm -f /opt/beacon/beacon /etc/cron.d/twin-beacon /tmp/beacon /tmp/persistence.sh
sudo rmdir /opt/beacon 2>/dev/null || true
sync
echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null 2>&1 || true
echo "after_patch_beacon=$(pgrep -x beacon | tr '\n' ',' || true)"
echo "after_patch_bin=$([ -f /opt/beacon/beacon ] && echo yes || echo no)"
echo "after_patch_cron=$([ -f /etc/cron.d/twin-beacon ] && echo yes || echo no)"
curl -s -m 3 -o /dev/null -w 'after_patch_app=%{http_code}\n' http://127.0.0.1:8080/login.php || true
EOS
)
  log "patch_output: $PATCH_OUT"
  PATCH_DESC="remove /opt/beacon/beacon; remove /etc/cron.d/twin-beacon; stop beacon; drop_caches; point=$P_FIX"
  PATCH_SHA=$(printf '%s' "$PATCH_DESC" | sha256sum | cut -d' ' -f1)

  # capture remediated point from the patched fork
  C0=$(now_ms)
  R=$(vx machine capture "$F" --name "p1-remed-$r" --json | jq -r .id)
  C1=$(now_ms)
  vx point wait "$R" >/dev/null 2>&1
  C2=$(now_ms)
  RBD=$(vx point get "$R" --json | jq -r '.disks[]|select(.name=="boot").disk')
  RSD=$(vx point get "$R" --json | jq -r '.disks[]|select(.name=="seed").disk')
  log "remediated_point=$R cap_ms=$((C1 - C0)) ready_ms=$((C2 - C1))"

  # proof fork from the remediated point
  NET_PROOF=$(vx network create --name "p1-proof-iso-$r" --json | jq -r .id)
  read -r PF PFIP PFBC PFSC PFMS < <(fork_from "$RBD" "$RSD" "$R" "p1-proof-$r" "$NET_PROOF" none)
  wait_ssh "$PFIP"
  PROBE_P=$(probe "$PFIP")
  log "proof=$PF ip=$PFIP fork_ms=$PFMS probe='$PROBE_P'"

  # unpatched twin from the pre-fix point (= rollback to pre-fix point)
  NET_UNP=$(vx network create --name "p1-unp-iso-$r" --json | jq -r .id)
  read -r U UIP UBC USC UMS < <(fork_from "$PBD" "$PSD" "$P_FIX" "p1-unpatched-$r" "$NET_UNP" none)
  wait_ssh "$UIP"
  PROBE_U=$(probe "$UIP")
  log "unpatched=$U ip=$UIP fork_ms=$UMS probe='$PROBE_U'"

  # original untouched checks
  ORIG_AFTER=$(vx machine get "$V" --json | jq -c '{id,phase,shape}')
  ORIG_PID_AFTER=$(gssh "$VIP" "pgrep -x beacon | head -1" 2>/dev/null)
  ORIG_HTTP_AFTER=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$VIP:8080/login.php" 2>/dev/null || echo 000)
  ORIG_BIN_AFTER=$(gssh "$VIP" "sha256sum /opt/beacon/beacon 2>/dev/null | cut -d' ' -f1" 2>/dev/null)
  ORIG_CRON_AFTER=$(gssh "$VIP" "sha256sum /etc/cron.d/twin-beacon 2>/dev/null | cut -d' ' -f1" 2>/dev/null)
  gssh "$C2IP" "sudo cat /var/log/mock_c2.jsonl" > "$OUT/c2-remed-$r.jsonl" 2>/dev/null
  ORIG_C2=$(c2_hits "$OUT/c2-remed-$r.jsonl" "$VIP" "$RUN_START")
  ORIG_UNTOUCHED=false
  if [ "$ORIG_BEFORE" = "$ORIG_AFTER" ] && [ -n "$ORIG_PID_AFTER" ] && [ "$ORIG_PID_AFTER" = "$ORIG_PID_BEFORE" ] && [ "$ORIG_HTTP_AFTER" = "200" ] && [ "$ORIG_BIN_AFTER" = "$ORIG_BIN_BEFORE" ] && [ "$ORIG_CRON_AFTER" = "$ORIG_CRON_BEFORE" ] && [ "$ORIG_C2" -ge 1 ]; then
    ORIG_UNTOUCHED=true
  fi

  # parse probes
  case "$PROBE_P" in *"pid=none bin=no cron=no app=200"*) PATCHED_RES="beacon_absent_app_200"; PATCHED_OK=true;; *) PATCHED_RES="unexpected($PROBE_P)"; PATCHED_OK=false;; esac
  case "$PROBE_U" in *"bin=yes cron=yes app=200"*) UNPATCHED_RES="beacon_present_app_200"; UNPATCHED_OK=true;; *) UNPATCHED_RES="unexpected($PROBE_U)"; UNPATCHED_OK=false;; esac
  DIFF_OK=false
  if [ "$PATCHED_OK" = "true" ] && [ "$UNPATCHED_OK" = "true" ]; then DIFF_OK=true; fi
  ROLLBACK_OK=false
  if [ "$UNPATCHED_OK" = "true" ] && [ "$ORIG_UNTOUCHED" = "true" ]; then ROLLBACK_OK=true; fi
  NOTES="patch_sha=$PATCH_SHA;fix_fork_ms=$FMS;remed_cap_ms=$((C1 - C0));remed_ready_ms=$((C2 - C1));proof_fork_ms=$PFMS;unp_fork_ms=$UMS;proof_ip=$PFIP;unp_ip=$UIP;orig_pid=$ORIG_PID_AFTER;orig_c2_hits=$ORIG_C2;orig_http=$ORIG_HTTP_AFTER;orig_bin_sha=$ORIG_BIN_AFTER;orig_cron_sha=$ORIG_CRON_AFTER"
  echo "$r,$F,$R,$PF,$PATCHED_RES,$UNPATCHED_RES,$DIFF_OK,$ORIG_UNTOUCHED,$ROLLBACK_OK,$NOTES" >> "$CSV"
  log "RESULT run=$r patched='$PATCHED_RES' unpatched='$UNPATCHED_RES' diff=$DIFF_OK orig_untouched=$ORIG_UNTOUCHED rollback=$ROLLBACK_OK"
  echo "run $r: diff=$DIFF_OK patched=$PATCHED_RES unpatched=$UNPATCHED_RES orig_untouched=$ORIG_UNTOUCHED rollback=$ROLLBACK_OK"

  # teardown
  for M in "$F" "$PF" "$U"; do vx machine stop "$M" >/dev/null 2>&1; done
  for M in "$F" "$PF" "$U"; do vx machine wait "$M" stopped >/dev/null 2>&1; vx machine remove "$M" >/dev/null 2>&1; done
  for D in "$FBC" "$FSC" "$PFBC" "$PFSC" "$UBC" "$USC"; do vx disk remove "$D" >/dev/null 2>&1; done
  vx point remove "$R" >/dev/null 2>&1
  vx network remove "$NET_FIX" >/dev/null 2>&1
  vx network remove "$NET_PROOF" >/dev/null 2>&1
  vx network remove "$NET_UNP" >/dev/null 2>&1
  LEFT=$(vx machine list --json | jq '.machines | length' 2>/dev/null)
  log "teardown machines_left=$LEFT"
  rm -f "$OUT/c2-remed-$r.jsonl"
done
echo "remediate done rows=$(($(wc -l < "$CSV") - 1)) P_FIX=$P_FIX"

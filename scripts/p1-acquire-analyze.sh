#!/usr/bin/env bash
# P1 acquisition + analysis on twin-b (EFI Debian victim, benign scenario).
# 1. plant unique per-machine memory markers on victim and mock C2 (#2966 guard)
# 2. capture point, fork an isolated acquisition twin (fresh net, egress none)
# 3. run AVML inside the fork (/proc/kcore), hash in-fork, copy out, hash out
# 4. Volatility 3 (stock 2.28.2 + Debian dbgsym ISF) + YARA on the dump
# 5. check ground truth (banner, beacon process, bash history, sockstat,
#    malfind empty, envars marker, YARA hits, provenance marker)
# Writes ~/p1/out/analysis-summary.txt + raw logs.
set -uo pipefail
P1="${P1:-$HOME/p1}"
source "$P1/state.env"
export PATH="$HOME/.local/bin:$PATH"
export VIRTAX_API=10.44.85.84
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
OUT="$P1/out"; LOGS="$OUT/logs"; mkdir -p "$LOGS" "$P1/dumps" "$P1/rules"
LOG="$LOGS/acquire-analyze.log"; : > "$LOG"
log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" | tee -a "$LOG"; }
now_ms() { date +%s%3N; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
SSH=(ssh -i "$HOME/.ssh/twin_efi" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
gssh() { local ip=$1; shift; "${SSH[@]}" "twin@$ip" "$@"; }
wait_ssh() {
  local ip=$1 i
  for i in $(seq 1 40); do
    if gssh "$ip" true 2>/dev/null; then return 0; fi
    sleep 0.5
  done
  return 1
}
cp "$P1/scenario/rules/twin_beacon.yar" "$P1/rules/twin_beacon.yar"

# 1. provenance markers (unique tokens in live process environments)
VICTIM_MARKER="p1-victim-9c3f1a"
C2_MARKER="p1-c2-4b7e2d"
log "planting provenance markers victim=$VICTIM_MARKER c2=$C2_MARKER"
gssh "$VIP" "sudo systemctl stop p1-provmarker.service 2>/dev/null || true; sudo systemd-run --unit=p1-provmarker --collect --setenv=TWIN_P1_PROV_MARKER=$VICTIM_MARKER /bin/sleep 100000" >> "$LOG" 2>&1
gssh "$C2IP" "sudo systemctl stop p1-provmarker.service 2>/dev/null || true; sudo systemd-run --unit=p1-provmarker --collect --setenv=TWIN_P1_PROV_MARKER=$C2_MARKER /bin/sleep 100000" >> "$LOG" 2>&1
sleep 1
VM_PID=$(gssh "$VIP" "pgrep -f 'sleep 100000' | head -1")
CM_PID=$(gssh "$C2IP" "pgrep -f 'sleep 100000' | head -1")
log "marker pids victim=$VM_PID c2=$CM_PID"
log "victim environ: $(gssh "$VIP" "sudo tr '\0' '\n' < /proc/$VM_PID/environ | grep TWIN_P1_PROV_MARKER")"
log "c2 environ: $(gssh "$C2IP" "sudo tr '\0' '\n' < /proc/$CM_PID/environ | grep TWIN_P1_PROV_MARKER")"

# 2. capture + fork acquisition twin
T0=$(now_ms)
P_ACQ=$(vx machine capture "$V" --name p1-acq-point --json | jq -r .id)
T1=$(now_ms)
vx point wait "$P_ACQ" >/dev/null 2>&1
T2=$(now_ms)
vx point pin "$P_ACQ" >/dev/null 2>&1 || true
CAP_MS=$((T1 - T0)); READY_MS=$((T2 - T1))
echo "$P_ACQ" > "$P1/acq.point"
BD=$(vx point get "$P_ACQ" --json | jq -r '.disks[]|select(.name=="boot").disk')
SD=$(vx point get "$P_ACQ" --json | jq -r '.disks[]|select(.name=="seed").disk')
NET_ACQ=$(vx network create --name p1-acq-iso --json | jq -r .id)
BC=$(vx disk copy "$BD" --name p1-acq-boot --json | jq -r .id)
SC=$(vx disk copy "$SD" --name p1-acq-seed --json | jq -r .id)
vx disk wait "$BC" >/dev/null 2>&1; vx disk wait "$SC" >/dev/null 2>&1
F0=$(now_ms)
A=$(vx machine create "$BC" --point "$P_ACQ" --name p1-acq --block "seed=$SC" --net "eth0=$NET_ACQ" --egress eth0=none --wait --json | jq -r .id)
F1=$(now_ms)
AIP=$(vx machine get "$A" --json | jq -r '.shape.devices[]|select(.kind=="net")|.address')
wait_ssh "$AIP" || log "SSH_FAIL acq $AIP"
log "P_ACQ=$P_ACQ cap_ms=$CAP_MS ready_ms=$READY_MS A=$A ip=$AIP fork_ms=$((F1 - F0)) net=$NET_ACQ"
echo "P_ACQ=$P_ACQ A=$A AIP=$AIP NET_ACQ=$NET_ACQ BC=$BC SC=$SC" > "$P1/acq.state"

# 3. acquire inside the fork
STARTED=$(utc)
S0=$(now_ms)
ACQ_OUT=$(gssh "$AIP" 'bash -s' <<'EOS' 2>&1
set -u
echo "hostname=$(hostname)"
echo "proc_version=$(cat /proc/version)"
echo "cmdline=$(cat /proc/cmdline)"
echo "la57_lines=$(grep -c '\bla57\b' /proc/cpuinfo || true)"
echo "avml_version=$(/usr/local/bin/avml --version 2>&1 | head -1)"
echo "avml_sha256=$(sha256sum /usr/local/bin/avml | cut -d' ' -f1)"
echo "beacon_proc=$(ps -eo pid,comm,args | grep '[b]eacon' | head -1)"
echo "ss_4444=$(ss -tan 2>/dev/null | grep 4444 | head -3 | tr '\n' ';')"
T0=$(date +%s.%N)
sudo /usr/local/bin/avml acquire --source /proc/kcore /var/tmp/p1-mem.lime
RC=$?
T1=$(date +%s.%N)
echo "avml_rc=$RC"
if [ -f /var/tmp/p1-mem.lime ]; then
  echo "dump_size_bytes=$(stat -c %s /var/tmp/p1-mem.lime)"
  echo "dump_sha256=$(sudo sha256sum /var/tmp/p1-mem.lime | cut -d' ' -f1)"
  echo "avml_wall_ms=$(python3 -c "print(int(round(($T1-$T0)*1000)))")"
fi
EOS
)
S1=$(now_ms)
ENDED=$(utc)
echo "$ACQ_OUT" | tee -a "$LOG"
ACQ_WALL_MS=$((S1 - S0))
SIZE=$(echo "$ACQ_OUT" | grep '^dump_size_bytes=' | cut -d= -f2)
SHA_IN=$(echo "$ACQ_OUT" | grep '^dump_sha256=' | cut -d= -f2)
AVML_WALL=$(echo "$ACQ_OUT" | grep '^avml_wall_ms=' | cut -d= -f2)
PROC_VERSION=$(echo "$ACQ_OUT" | grep '^proc_version=' | cut -d= -f2-)
AVML_SHA=$(echo "$ACQ_OUT" | grep '^avml_sha256=' | cut -d= -f2)
LA57=$(echo "$ACQ_OUT" | grep '^la57_lines=' | cut -d= -f2)
log "acquisition size=$SIZE sha_in=$SHA_IN avml_wall_ms=$AVML_WALL host_wall_ms=$ACQ_WALL_MS"

# 4. copy dump out to twin-b host
DUMP="$P1/dumps/p1-mem-acq.lime"
C0=$(now_ms)
"${SSH[@]}" "twin@$AIP" "sudo cat /var/tmp/p1-mem.lime" > "$DUMP"
C1=$(now_ms)
COPY_MS=$((C1 - C0))
SHA_OUT=$(sha256sum "$DUMP" | cut -d' ' -f1)
SIZE_OUT=$(stat -c %s "$DUMP")
HASH_MATCH=false; [ "$SHA_IN" = "$SHA_OUT" ] && HASH_MATCH=true
MBPS=$(python3 -c "print(round($SIZE_OUT/1048576/(max($COPY_MS,1)/1000),1))")
log "copy_out ms=$COPY_MS size_out=$SIZE_OUT sha_out=$SHA_OUT hash_match=$HASH_MATCH throughput_mib_s=$MBPS"

# 5. analysis on twin-b host (stock Volatility 3 2.28.2 + ISF + YARA)
VOL="$HOME/tf5/venv/bin/vol"
SYM="$HOME/tf5/isf"
RULES="$P1/rules/twin_beacon.yar"
AOUT="$OUT/analysis-acq"; mkdir -p "$AOUT"
ISF_SHA=$(sha256sum "$SYM/6.12.122+deb13-cloud-amd64.json" | cut -d' ' -f1)
RULES_SHA=$(sha256sum "$RULES" | cut -d' ' -f1)
VOL_VER=$("$VOL" --help 2>&1 | head -1 | sed 's/.*Framework //')
log "analysis vol=$VOL_VER isf_sha=$ISF_SHA rules_sha=$RULES_SHA"
TOT_MS=0; MAX_RSS=0
for plug in banners linux.pslist linux.psaux linux.bash linux.sockstat linux.malfind linux.envars; do
  name=${plug#linux.}
  /usr/bin/time -v -o "$AOUT/$name.time" "$VOL" -s "$SYM" -f "$DUMP" "$plug" > "$AOUT/$name.txt" 2> "$AOUT/$name.err"
  rc=$?
  wall=$(grep 'Elapsed (wall clock)' "$AOUT/$name.time" | awk '{print $NF}')
  rss=$(grep 'Maximum resident' "$AOUT/$name.time" | awk '{print $NF}')
  echo "$plug rc=$rc wall=$wall rss_kb=$rss" >> "$LOG"
done
/usr/bin/time -v -o "$AOUT/yara.time" yara -s -w "$RULES" "$DUMP" > "$AOUT/yara.txt" 2> "$AOUT/yara.err"
echo "yara rc=$? wall=$(grep 'Elapsed (wall clock)' "$AOUT/yara.time" | awk '{print $NF}') rss_kb=$(grep 'Maximum resident' "$AOUT/yara.time" | awk '{print $NF}')" >> "$LOG"

# ground truth checks
BANNER_OK=false; grep -q "Linux version 6.12.122+deb13-cloud-amd64" "$AOUT/banners.txt" && BANNER_OK=true
PS_BEACON=$(grep -c 'beacon' "$AOUT/pslist.txt" || true)
PS_AUTH=$(grep -c 'apache2' "$AOUT/pslist.txt" || true)
PS_DB=$(grep -c 'mariadbd\|mysqld' "$AOUT/pslist.txt" || true)
PAUX_BEACON=$(grep -c '/opt/beacon/beacon --host 10.64.0.2 --port 4444' "$AOUT/psaux.txt" || true)
BASH_LINES=$(grep -c -E 'wget -qO /tmp/beacon|persistence\.sh|/opt/beacon/beacon --host 10\.64\.0\.2|cat /etc/cron\.d/twin-beacon' "$AOUT/bash.txt" || true)
SOCK_4444=$(grep -c '10.64.0.2:4444\|4444.*10.64.0.2' "$AOUT/sockstat.txt" || true)
SOCK_LINES=$(grep '4444' "$AOUT/sockstat.txt" | head -5 | tr '\n' '|')
MALFIND_ROWS=$(grep -c '^0x' "$AOUT/malfind.txt" || true)
ENV_MARKER=$(grep -c "$VICTIM_MARKER" "$AOUT/envars.txt" || true)
YARA_HITS=$(grep -c 'Twin_Benign_Beacon_Strings' "$AOUT/yara.txt" || true)
YARA_STRINGS=$(grep -o 'TWIN_BENIGN_BEACON_MARKER_7f3a9c\|TWIN-BENIGN-BEACON v1' "$AOUT/yara.txt" | sort | uniq -c | tr '\n' ';')
PROV_VICTIM=$(LC_ALL=C grep -a -o "$VICTIM_MARKER" "$DUMP" | wc -l | tr -d ' ')
PROV_C2=$(LC_ALL=C grep -a -o "$C2_MARKER" "$DUMP" | wc -l | tr -d ' ')
PROV_OK=false; [ "$PROV_VICTIM" -ge 1 ] && [ "$PROV_C2" -eq 0 ] && PROV_OK=true
GT_OK=false
if [ "$BANNER_OK" = "true" ] && [ "$PS_BEACON" -ge 1 ] && [ "$PAUX_BEACON" -ge 1 ] && [ "$BASH_LINES" -ge 1 ] && [ "$YARA_HITS" -ge 1 ] && [ "$MALFIND_ROWS" -eq 0 ] && [ "$ENV_MARKER" -ge 1 ] && [ "$PROV_OK" = "true" ]; then GT_OK=true; fi

SUMMARY="$OUT/analysis-summary.txt"
{
  echo "scenario=twin-controlled-v1-efi"
  echo "victim_machine=$V victim_ip=$VIP"
  echo "c2_machine=$C2 c2_ip=$C2IP"
  echo "point=$P_ACQ cap_ms=$CAP_MS ready_ms=$READY_MS"
  echo "acq_fork=$A ip=$AIP fork_ms=$((F1 - F0)) net=$NET_ACQ egress=none"
  echo "avml_sha256=$AVML_SHA"
  echo "avml_wall_ms=$AVML_WALL host_acq_wall_ms=$ACQ_WALL_MS"
  echo "dump_size_bytes=$SIZE_OUT sha256_in_fork=$SHA_IN sha256_out_of_fork=$SHA_OUT hash_match=$HASH_MATCH"
  echo "copy_out_ms=$COPY_MS throughput_mib_s=$MBPS"
  echo "proc_version=$PROC_VERSION"
  echo "la57_flag_lines=$LA57"
  echo "volatility_version=$VOL_VER"
  echo "isf_sha256=$ISF_SHA"
  echo "rules_sha256=$RULES_SHA"
  echo "banner_match=$BANNER_OK"
  echo "pslist_beacon_rows=$PS_BEACON pslist_apache_rows=$PS_AUTH pslist_mariadb_rows=$PS_DB"
  echo "psaux_beacon_cmdline_rows=$PAUX_BEACON"
  echo "bash_history_ground_truth_lines=$BASH_LINES"
  echo "sockstat_4444_rows=$SOCK_4444 sock_lines=$SOCK_LINES"
  echo "malfind_rows=$MALFIND_ROWS"
  echo "envars_marker_rows=$ENV_MARKER"
  echo "yara_hits=$YARA_HITS yara_strings=$YARA_STRINGS"
  echo "provenance_victim_marker_occurrences=$PROV_VICTIM provenance_c2_marker_occurrences=$PROV_C2 provenance_marker_ok=$PROV_OK"
  echo "ground_truth_match=$GT_OK"
  for f in "$AOUT"/*.time; do echo "time_$(basename "$f" .time)=$(grep -E 'Elapsed \(wall clock\)|Maximum resident' "$f" | tr '\n' ' ')"; done
} | tee -a "$LOG" > "$SUMMARY"
log "summary written $SUMMARY"

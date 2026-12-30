#!/usr/bin/env bash
# P1 second acquisition dump: align AVML start with an in-fork SYN-SENT
# attempt toward the mock C2 so Volatility 3 linux.sockstat can show the
# blocked connection attempt in the memory image. Also runs YARA + sockstat.
set -uo pipefail
P1="${P1:-$HOME/p1}"
source "$P1/state.env"
export PATH="$HOME/.local/bin:$PATH"
export VIRTAX_API=10.44.85.84
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
OUT="$P1/out"; LOGS="$OUT/logs"; mkdir -p "$LOGS" "$P1/dumps"
LOG="$LOGS/acq2.log"; : > "$LOG"
log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" | tee -a "$LOG"; }
SSH=(ssh -i "$HOME/.ssh/twin_efi" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
gssh() { local ip=$1; shift; "${SSH[@]}" "twin@$ip" "$@"; }
wait_ssh() { local ip=$1 i; for i in $(seq 1 40); do gssh "$ip" true 2>/dev/null && return 0; sleep 0.5; done; return 1; }

P_ACQ=$(cat "$P1/acq.point")
BD=$(vx point get "$P_ACQ" --json | jq -r '.disks[]|select(.name=="boot").disk')
SD=$(vx point get "$P_ACQ" --json | jq -r '.disks[]|select(.name=="seed").disk')
NET=$(vx network create --name p1-acq2-iso --json | jq -r .id)
BC=$(vx disk copy "$BD" --name p1-acq2-boot --json | jq -r .id)
SC=$(vx disk copy "$SD" --name p1-acq2-seed --json | jq -r .id)
vx disk wait "$BC" >/dev/null 2>&1; vx disk wait "$SC" >/dev/null 2>&1
F0=$(date +%s%3N)
A=$(vx machine create "$BC" --point "$P_ACQ" --name p1-acq2 --block "seed=$SC" --net "eth0=$NET" --egress eth0=none --wait --json | jq -r .id)
F1=$(date +%s%3N)
AIP=$(vx machine get "$A" --json | jq -r '.shape.devices[]|select(.kind=="net")|.address')
wait_ssh "$AIP"
log "A2=$A ip=$AIP fork_ms=$((F1 - F0)) net=$NET point=$P_ACQ"

SYN_SEEN=false
for i in $(seq 1 60); do
  if gssh "$AIP" "ss -tan 2>/dev/null | grep '10.64.0.2:4444' | grep -q SYN-SENT" 2>/dev/null; then SYN_SEEN=true; break; fi
  sleep 0.2
done
SS_NOW=$(gssh "$AIP" "ss -tan 2>/dev/null | grep 4444 | head -4 | tr '\n' ';'")
log "syn_sent_seen=$SYN_SEEN ss='$SS_NOW'"

STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
S0=$(date +%s%3N)
ACQ=$(gssh "$AIP" 'bash -s' <<'EOS' 2>&1
T0=$(date +%s.%N)
sudo /usr/local/bin/avml acquire --source /proc/kcore /var/tmp/p1-mem2.lime
RC=$?
T1=$(date +%s.%N)
echo "avml_rc=$RC"
if [ -f /var/tmp/p1-mem2.lime ]; then
  echo "dump_size_bytes=$(stat -c %s /var/tmp/p1-mem2.lime)"
  echo "dump_sha256=$(sudo sha256sum /var/tmp/p1-mem2.lime | cut -d' ' -f1)"
  echo "avml_wall_ms=$(python3 -c "print(int(round(($T1-$T0)*1000)))")"
fi
EOS
)
S1=$(date +%s%3N)
echo "$ACQ" | tee -a "$LOG"
SIZE=$(echo "$ACQ" | grep '^dump_size_bytes=' | cut -d= -f2)
SHA_IN=$(echo "$ACQ" | grep '^dump_sha256=' | cut -d= -f2)
AVML_WALL=$(echo "$ACQ" | grep '^avml_wall_ms=' | cut -d= -f2)
DUMP="$P1/dumps/p1-mem-acq2.lime"
C0=$(date +%s%3N)
"${SSH[@]}" "twin@$AIP" "sudo cat /var/tmp/p1-mem2.lime" > "$DUMP"
C1=$(date +%s%3N)
COPY_MS=$((C1 - C0))
SHA_OUT=$(sha256sum "$DUMP" | cut -d' ' -f1)
HASH_MATCH=false; [ "$SHA_IN" = "$SHA_OUT" ] && HASH_MATCH=true
log "dump size=$SIZE avml_wall_ms=$AVML_WALL copy_ms=$COPY_MS sha_in=$SHA_IN sha_out=$SHA_OUT hash_match=$HASH_MATCH"

VOL="$HOME/tf5/venv/bin/vol"; SYM="$HOME/tf5/isf"; RULES="$P1/rules/twin_beacon.yar"
AOUT="$OUT/analysis-acq2"; mkdir -p "$AOUT"
for plug in linux.sockstat linux.pslist; do
  name=${plug#linux.}
  /usr/bin/time -v -o "$AOUT/$name.time" "$VOL" -s "$SYM" -f "$DUMP" "$plug" > "$AOUT/$name.txt" 2> "$AOUT/$name.err"
  echo "$plug rc=$? wall=$(grep 'Elapsed (wall clock)' "$AOUT/$name.time" | awk '{print $NF}') rss_kb=$(grep 'Maximum resident' "$AOUT/$name.time" | awk '{print $NF}')" | tee -a "$LOG"
done
/usr/bin/time -v -o "$AOUT/yara.time" yara -s -w "$RULES" "$DUMP" > "$AOUT/yara.txt" 2> "$AOUT/yara.err"
SOCK_ROWS=$(grep -E '10\.64\.0\.2' "$AOUT/sockstat.txt" | grep -v AF_UNIX | wc -l | tr -d ' ')
SOCK_LINES=$(grep -E '10\.64\.0\.2' "$AOUT/sockstat.txt" | grep -v AF_UNIX | head -5 | tr '\n' '|')
YARA_HITS=$(grep -c 'Twin_Benign_Beacon_Strings' "$AOUT/yara.txt" || true)
{
  echo "scenario=twin-controlled-v1-efi-acq2"
  echo "acq2_fork=$A ip=$AIP fork_ms=$((F1 - F0)) net=$NET egress=none"
  echo "syn_sent_seen_before_avml=$SYN_SEEN ss_at_start=$SS_NOW"
  echo "started_at=$STARTED"
  echo "dump_size_bytes=$SIZE sha256_in_fork=$SHA_IN sha256_out_of_fork=$SHA_OUT hash_match=$HASH_MATCH"
  echo "avml_wall_ms=$AVML_WALL copy_out_ms=$COPY_MS"
  echo "sockstat_c2_rows=$SOCK_ROWS sock_lines=$SOCK_LINES"
  echo "yara_hits=$YARA_HITS"
  echo "sockstat_time=$(grep -E 'Elapsed \(wall clock\)|Maximum resident' "$AOUT/sockstat.time" | tr '\n' ' ')"
} | tee -a "$LOG" > "$OUT/analysis-acq2-summary.txt"

# cleanup A2
vx machine stop "$A" >/dev/null 2>&1
vx machine wait "$A" stopped >/dev/null 2>&1
vx machine remove "$A" >/dev/null 2>&1
vx disk remove "$BC" >/dev/null 2>&1
vx disk remove "$SC" >/dev/null 2>&1
vx network remove "$NET" >/dev/null 2>&1
log "cleanup done"

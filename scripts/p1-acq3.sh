#!/usr/bin/env bash
# P1 third acquisition dump: freeze the beacon with SIGSTOP while its TCP
# connect() is in SYN-SENT (blocked by network isolation), so the transient
# connection attempt is present in the memory image and Volatility 3
# linux.sockstat recovers it for PID 13859 toward 10.64.0.2:4444.
set -uo pipefail
P1="${P1:-$HOME/p1}"
source "$P1/state.env"
export PATH="$HOME/.local/bin:$PATH"
export VIRTAX_API=10.44.85.84
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
OUT="$P1/out"; LOGS="$OUT/logs"; mkdir -p "$LOGS" "$P1/dumps"
LOG="$LOGS/acq3.log"; : > "$LOG"
log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" | tee -a "$LOG"; }
SSH=(ssh -i "$HOME/.ssh/twin_efi" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
gssh() { local ip=$1; shift; "${SSH[@]}" "twin@$ip" "$@"; }
wait_ssh() { local ip=$1 i; for i in $(seq 1 40); do gssh "$ip" true 2>/dev/null && return 0; sleep 0.5; done; return 1; }

P_ACQ=$(cat "$P1/acq.point")
BD=$(vx point get "$P_ACQ" --json | jq -r '.disks[]|select(.name=="boot").disk')
SD=$(vx point get "$P_ACQ" --json | jq -r '.disks[]|select(.name=="seed").disk')
NET=$(vx network create --name p1-acq3-iso --json | jq -r .id)
BC=$(vx disk copy "$BD" --name p1-acq3-boot --json | jq -r .id)
SC=$(vx disk copy "$SD" --name p1-acq3-seed --json | jq -r .id)
vx disk wait "$BC" >/dev/null 2>&1; vx disk wait "$SC" >/dev/null 2>&1
F0=$(date +%s%3N)
A=$(vx machine create "$BC" --point "$P_ACQ" --name p1-acq3 --block "seed=$SC" --net "eth0=$NET" --egress eth0=none --wait --json | jq -r .id)
F1=$(date +%s%3N)
AIP=$(vx machine get "$A" --json | jq -r '.shape.devices[]|select(.kind=="net")|.address')
wait_ssh "$AIP"
log "A3=$A ip=$AIP fork_ms=$((F1 - F0)) net=$NET point=$P_ACQ"

FROZEN=false
for i in $(seq 1 80); do
  if gssh "$AIP" "sudo ss -tanp 2>/dev/null | grep '10.64.0.2:4444' | grep -q 'pid=13859' && sudo ss -tanp 2>/dev/null | grep '10.64.0.2:4444' | grep -q SYN-SENT" 2>/dev/null; then
    gssh "$AIP" "sudo kill -STOP 13859"
    FROZEN=true
    break
  fi
  sleep 0.15
done
STATE=$(gssh "$AIP" "sudo ss -tanp 2>/dev/null | grep 4444 | grep -v TIME-WAIT | head -3 | tr '\n' ';'; ps -o pid,stat,comm -p 13859 | tail -1")
log "frozen_mid_syn_sent=$FROZEN state='$STATE'"

ACQ=$(gssh "$AIP" 'bash -s' <<'EOS' 2>&1
T0=$(date +%s.%N)
sudo /usr/local/bin/avml acquire --source /proc/kcore /var/tmp/p1-mem3.lime
RC=$?
T1=$(date +%s.%N)
echo "avml_rc=$RC"
if [ -f /var/tmp/p1-mem3.lime ]; then
  echo "dump_size_bytes=$(stat -c %s /var/tmp/p1-mem3.lime)"
  echo "dump_sha256=$(sudo sha256sum /var/tmp/p1-mem3.lime | cut -d' ' -f1)"
  echo "avml_wall_ms=$(python3 -c "print(int(round(($T1-$T0)*1000)))")"
fi
sudo kill -CONT 13859 2>/dev/null || true
EOS
)
echo "$ACQ" | tee -a "$LOG"
SIZE=$(echo "$ACQ" | grep '^dump_size_bytes=' | cut -d= -f2)
SHA_IN=$(echo "$ACQ" | grep '^dump_sha256=' | cut -d= -f2)
AVML_WALL=$(echo "$ACQ" | grep '^avml_wall_ms=' | cut -d= -f2)
DUMP="$P1/dumps/p1-mem-acq3.lime"
C0=$(date +%s%3N)
"${SSH[@]}" "twin@$AIP" "sudo cat /var/tmp/p1-mem3.lime" > "$DUMP"
C1=$(date +%s%3N)
COPY_MS=$((C1 - C0))
SHA_OUT=$(sha256sum "$DUMP" | cut -d' ' -f1)
HASH_MATCH=false; [ "$SHA_IN" = "$SHA_OUT" ] && HASH_MATCH=true
log "dump size=$SIZE avml_wall_ms=$AVML_WALL copy_ms=$COPY_MS sha_in=$SHA_IN sha_out=$SHA_OUT hash_match=$HASH_MATCH"

VOL="$HOME/tf5/venv/bin/vol"; SYM="$HOME/tf5/isf"; RULES="$P1/rules/twin_beacon.yar"
AOUT="$OUT/analysis-acq3"; mkdir -p "$AOUT"
for plug in linux.sockstat linux.pslist; do
  name=${plug#linux.}
  /usr/bin/time -v -o "$AOUT/$name.time" "$VOL" -s "$SYM" -f "$DUMP" "$plug" > "$AOUT/$name.txt" 2> "$AOUT/$name.err"
  echo "$plug rc=$? wall=$(grep 'Elapsed (wall clock)' "$AOUT/$name.time" | awk '{print $NF}') rss_kb=$(grep 'Maximum resident' "$AOUT/$name.time" | awk '{print $NF}')" | tee -a "$LOG"
done
yara -s -w "$RULES" "$DUMP" > "$AOUT/yara.txt" 2> "$AOUT/yara.err"
SOCK_ROWS=$(grep -E '10\.64\.0\.2' "$AOUT/sockstat.txt" | grep -v AF_UNIX | wc -l | tr -d ' ')
SOCK_LINES=$(grep -E '10\.64\.0\.2' "$AOUT/sockstat.txt" | grep -v AF_UNIX | head -3 | tr '\n' '|')
BEACON_SOCK=$(grep -E 'beacon.*10\.64\.0\.2' "$AOUT/sockstat.txt" | head -3 | tr '\n' '|')
YARA_HITS=$(grep -c 'Twin_Benign_Beacon_Strings' "$AOUT/yara.txt" || true)
PS_BEACON=$(grep -c 'beacon' "$AOUT/pslist.txt" || true)
{
  echo "scenario=twin-controlled-v1-efi-acq3"
  echo "acq3_fork=$A ip=$AIP fork_ms=$((F1 - F0)) net=$NET egress=none"
  echo "frozen_mid_syn_sent=$FROZEN state_at_freeze=$STATE"
  echo "dump_size_bytes=$SIZE sha256_in_fork=$SHA_IN sha256_out_of_fork=$SHA_OUT hash_match=$HASH_MATCH"
  echo "avml_wall_ms=$AVML_WALL copy_out_ms=$COPY_MS"
  echo "pslist_beacon_rows=$PS_BEACON"
  echo "sockstat_c2_rows=$SOCK_ROWS sock_lines=$SOCK_LINES beacon_c2_sock=$BEACON_SOCK"
  echo "yara_hits=$YARA_HITS"
} | tee -a "$LOG" > "$OUT/analysis-acq3-summary.txt"

vx machine stop "$A" >/dev/null 2>&1
vx machine wait "$A" stopped >/dev/null 2>&1
vx machine remove "$A" >/dev/null 2>&1
vx disk remove "$BC" >/dev/null 2>&1
vx disk remove "$SC" >/dev/null 2>&1
vx network remove "$NET" >/dev/null 2>&1
log "cleanup done"

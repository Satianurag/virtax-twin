#!/usr/bin/env bash
# P1 remediation YARA-clean proof: patch a fork from the pre-fix point,
# capture the remediated point, fork a proof twin, REBOOT it from the
# remediated disk, probe (beacon gone, files gone, DVWA healthy), dump
# memory and run YARA: expect 0 hits (clean memory, clean filesystem).
set -uo pipefail
P1="${P1:-$HOME/p1}"
source "$P1/state.env"
export PATH="$HOME/.local/bin:$PATH"
export VIRTAX_API=10.44.85.84
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
OUT="$P1/out"; LOGS="$OUT/logs"; mkdir -p "$LOGS" "$P1/dumps"
LOG="$LOGS/proof-reboot.log"; : > "$LOG"
log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" | tee -a "$LOG"; }
SSH=(ssh -i "$HOME/.ssh/twin_efi" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=4 -o LogLevel=ERROR)
gssh() { local ip=$1; shift; "${SSH[@]}" "twin@$ip" "$@"; }
wait_ssh() { local ip=$1 i; for i in $(seq 1 "${2:-40}"); do gssh "$ip" true 2>/dev/null && return 0; sleep 0.5; done; return 1; }

P_FIX=$(cat "$P1/remediate.point")
PBD=$(vx point get "$P_FIX" --json | jq -r '.disks[]|select(.name=="boot").disk')
PSD=$(vx point get "$P_FIX" --json | jq -r '.disks[]|select(.name=="seed").disk')
NET_FIX=$(vx network create --name p1-rb-fix-iso --json | jq -r .id)
BC=$(vx disk copy "$PBD" --name p1-rb-fix-boot --json | jq -r .id)
SC=$(vx disk copy "$PSD" --name p1-rb-fix-seed --json | jq -r .id)
vx disk wait "$BC" >/dev/null 2>&1; vx disk wait "$SC" >/dev/null 2>&1
F=$(vx machine create "$BC" --point "$P_FIX" --name p1-rb-fix --block "seed=$SC" --net "eth0=$NET_FIX" --egress eth0=none --wait --json | jq -r .id)
FIP=$(vx machine get "$F" --json | jq -r '.shape.devices[]|select(.kind=="net")|.address')
wait_ssh "$FIP"
log "P_FIX=$P_FIX fix=$F ip=$FIP"
PATCH=$(gssh "$FIP" 'bash -s' <<'EOS' 2>&1
timeout 5 sudo systemctl stop twin-beacon-loop.service 2>/dev/null || true
sudo pkill -9 -x beacon 2>/dev/null || true
sleep 1
sudo rm -f /opt/beacon/beacon /etc/cron.d/twin-beacon /tmp/beacon /tmp/persistence.sh /var/log/twin-beacon.log
sudo rmdir /opt/beacon 2>/dev/null || true
sync
echo "beacon_after=$(pgrep -x beacon | tr '\n' ',' || true)"
echo "bin_after=$([ -f /opt/beacon/beacon ] && echo yes || echo no)"
echo "cron_after=$([ -f /etc/cron.d/twin-beacon ] && echo yes || echo no)"
curl -s -m 3 -o /dev/null -w 'app_after=%{http_code}\n' http://127.0.0.1:8080/login.php || true
EOS
)
log "patch: $(echo "$PATCH" | tr '\n' ' ')"
R=$(vx machine capture "$F" --name p1-rb-remed --json | jq -r .id)
vx point wait "$R" >/dev/null 2>&1
RBD=$(vx point get "$R" --json | jq -r '.disks[]|select(.name=="boot").disk')
RSD=$(vx point get "$R" --json | jq -r '.disks[]|select(.name=="seed").disk')
NET_P=$(vx network create --name p1-rb-proof-iso --json | jq -r .id)
PBC=$(vx disk copy "$RBD" --name p1-rb-proof-boot --json | jq -r .id)
PSC=$(vx disk copy "$RSD" --name p1-rb-proof-seed --json | jq -r .id)
vx disk wait "$PBC" >/dev/null 2>&1; vx disk wait "$PSC" >/dev/null 2>&1
PF=$(vx machine create "$PBC" --point "$R" --name p1-rb-proof --block "seed=$PSC" --net "eth0=$NET_P" --egress eth0=none --wait --json | jq -r .id)
PFIP=$(vx machine get "$PF" --json | jq -r '.shape.devices[]|select(.kind=="net")|.address')
wait_ssh "$PFIP"
log "remed_point=$R proof=$PF ip=$PFIP (before reboot)"

T0=$(date +%s%3N)
gssh "$PFIP" "sudo systemctl reboot" >/dev/null 2>&1 || true
sleep 3
wait_ssh "$PFIP" 120
T1=$(date +%s%3N)
REBOOT_MS=$((T1 - T0))
for i in $(seq 1 60); do
  APP=$(gssh "$PFIP" "curl -s -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/login.php 2>/dev/null || echo 000" 2>/dev/null)
  [ "$APP" = "200" ] && break
  sleep 1
done
PROBE=$(gssh "$PFIP" 'b=$(pgrep -x beacon | head -1); f=no; [ -f /opt/beacon/beacon ] && f=yes; c=no; [ -f /etc/cron.d/twin-beacon ] && c=yes; app=$(curl -s -m 5 -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/login.php 2>/dev/null || echo 000); up=$(cut -d" " -f1 /proc/uptime); echo "pid=${b:-none} bin=$f cron=$c app=$app uptime_s=$up"' 2>/dev/null)
log "reboot_ms=$REBOOT_MS probe_after_reboot='$PROBE'"

ACQ=$(gssh "$PFIP" 'bash -s' <<'EOS' 2>&1
T0=$(date +%s.%N)
sudo /usr/local/bin/avml acquire --source /proc/kcore /var/tmp/p1-rbproof.lime
RC=$?
T1=$(date +%s.%N)
echo "avml_rc=$RC"
echo "dump_size_bytes=$(stat -c %s /var/tmp/p1-rbproof.lime 2>/dev/null || echo 0)"
echo "dump_sha256=$(sudo sha256sum /var/tmp/p1-rbproof.lime 2>/dev/null | cut -d' ' -f1)"
echo "avml_wall_ms=$(python3 -c "print(int(round(($T1-$T0)*1000)))")"
EOS
)
echo "$ACQ" | tee -a "$LOG"
DUMP="$P1/dumps/p1-mem-rbproof.lime"
"${SSH[@]}" "twin@$PFIP" "sudo cat /var/tmp/p1-rbproof.lime" > "$DUMP"
SHA_OUT=$(sha256sum "$DUMP" | cut -d' ' -f1)
SHA_IN=$(echo "$ACQ" | grep '^dump_sha256=' | cut -d= -f2)
SIZE=$(stat -c %s "$DUMP")
HASH_MATCH=false; [ "$SHA_IN" = "$SHA_OUT" ] && HASH_MATCH=true
RULES="$P1/rules/twin_beacon.yar"
POUT="$OUT/analysis-rbproof"; mkdir -p "$POUT"
yara -s -w "$RULES" "$DUMP" > "$POUT/yara.txt" 2> "$POUT/yara.err"
YARA_HITS=$(grep -c 'Twin_Benign_Beacon_Strings' "$POUT/yara.txt" || true)
YARA_LINES=$(wc -l < "$POUT/yara.txt" | tr -d ' ')
"$HOME/tf5/venv/bin/vol" -s "$HOME/tf5/isf" -f "$DUMP" linux.pslist > "$POUT/pslist.txt" 2> "$POUT/pslist.err"
PS_BEACON=$(grep -c 'beacon' "$POUT/pslist.txt" || true)
PS_APACHE=$(grep -c 'apache2' "$POUT/pslist.txt" || true)
PS_MARIA=$(grep -c 'mariadbd' "$POUT/pslist.txt" || true)
log "reboot proof dump size=$SIZE hash_match=$HASH_MATCH yara_hits=$YARA_HITS yara_lines=$YARA_LINES pslist_beacon=$PS_BEACON apache=$PS_APACHE mariadb=$PS_MARIA"
{
  echo "pre_fix_point=$P_FIX"
  echo "fix_fork=$F ip=$FIP remediated_point=$R proof_fork=$PF ip=$PFIP"
  echo "reboot_ms=$REBOOT_MS"
  echo "probe_after_reboot=$PROBE"
  echo "proof_dump_size_bytes=$SIZE sha256_in_fork=$SHA_IN sha256_out_of_fork=$SHA_OUT hash_match=$HASH_MATCH"
  echo "proof_yara_hits=$YARA_HITS proof_yara_lines=$YARA_LINES"
  echo "proof_pslist_beacon_rows=$PS_BEACON proof_pslist_apache_rows=$PS_APACHE proof_pslist_mariadb_rows=$PS_MARIA"
} | tee -a "$LOG" > "$OUT/analysis-rbproof-summary.txt"

for M in "$F" "$PF"; do vx machine stop "$M" >/dev/null 2>&1; done
for M in "$F" "$PF"; do vx machine wait "$M" stopped >/dev/null 2>&1; vx machine remove "$M" >/dev/null 2>&1; done
for D in "$BC" "$SC" "$PBC" "$PSC"; do vx disk remove "$D" >/dev/null 2>&1; done
vx point remove "$R" >/dev/null 2>&1
vx network remove "$NET_FIX" >/dev/null 2>&1
vx network remove "$NET_P" >/dev/null 2>&1
log "cleanup done"

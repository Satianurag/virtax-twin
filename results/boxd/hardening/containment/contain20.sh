#!/usr/bin/env bash
set -uo pipefail
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API=10.45.223.14
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
source "$HOME/hard/state.env"
TWIN="$HOME/hard/twin-contain"
VX="$HOME/.local/bin/vx"
BASE="$HOME/hard/contain"
mkdir -p "$BASE"
cd "$BASE"
log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" >> "$BASE/run.log"; }
get_ip() {
  "$VX" machine get "$V" --json | jq -r '.shape.devices[]? | select(.kind=="net" and .name=="eth0") | .address' | head -1
}
wait_http() {
  local ip="$1" i
  for i in $(seq 1 80); do
    if [ -n "$ip" ] && [ "$ip" != "null" ] && [ "$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://$ip:8080/" 2>/dev/null)" = "200" ]; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}
move_back() {
  # After contain --restore, victim is on a fresh restore network. Move it back
  # to the original C2 network for the next trial: unplug, plug old net, egress all.
  "$VX" machine unplug "$V" eth0 >/dev/null 2>&1 || true
  sleep 1
  "$VX" machine plug "$V" net eth0 "$NET" >/dev/null 2>&1 || true
  sleep 2
  "$VX" machine egress "$V" eth0 --all >/dev/null 2>&1 || true
  local ip=""
  for i in $(seq 1 80); do
    ip=$(get_ip)
    if [ -n "$ip" ] && [ "$ip" != "null" ] && [ "$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://$ip:8080/" 2>/dev/null)" = "200" ]; then
      VIP="$ip"
      return 0
    fi
    sleep 0.5
  done
  return 1
}
write_row() {
  local n="$1" rc="$2" jf="$3" dur="$4" old_vip="$5" new_vip="$6" mb_ip="$7" mb_ok="$8" pre_hash="$9" post_hash="${10}" pre_pid="${11}" post_pid="${12}"
  local j="{}"
  [ -s "$jf" ] && j=$(cat "$jf")
  python3 - "$BASE/containment_matrix.csv" "$n" "$rc" "$dur" "$old_vip" "$new_vip" "$mb_ip" "$mb_ok" "$pre_hash" "$post_hash" "$pre_pid" "$post_pid" "$j" <<'PY'
import json, sys, os
csv, n, rc, dur, old_vip, new_vip, mb_ip, mb_ok, pre_hash, post_hash, pre_pid, post_pid, jtext = sys.argv[1:14]
try: j = json.loads(jtext)
except Exception: j = {}
c = j.get("checks", {}) or {}
pre = c.get("pre", {}) or {}
con = c.get("contained", {}) or {}
iso = j.get("isolate_checks", {}) or {}
rest = j.get("restore_network", {}) or {}
row = {
 "run": n, "rc": rc, "duration_ms": dur, "pass": j.get("pass", False),
 "machine_id": j.get("machine_id",""), "old_vip": old_vip, "new_vip": new_vip,
 "flip_ms": j.get("flip_ms",""), "egress_initial": j.get("egress_initial",""), "egress_after": j.get("egress_after",""),
 "pre_curl": pre.get("curl_result",""), "pre_dns": pre.get("dns_result",""), "pre_health": pre.get("local_health",""),
 "pre_peer_victim_to_c2": pre.get("peer_victim_to_c2",""), "pre_peer_c2_to_victim_http": pre.get("peer_c2_to_victim_http",""),
 "contained_curl": con.get("curl_result",""), "contained_dns": con.get("dns_result",""),
 "contained_health": con.get("local_health",""), "contained_running": con.get("original_still_running",""),
 "contained_peer_victim_to_c2": con.get("peer_victim_to_c2",""), "contained_peer_c2_to_victim_http": con.get("peer_c2_to_victim_http",""),
 "contained_same_network_peer_reachable": con.get("same_network_peer_reachable",""),
 "c2_hits_during": con.get("c2_hits_during",""),
 "outbound_only": j.get("outbound_only",""), "lateral_isolation": j.get("lateral_isolation",""),
 "isolate_requested": j.get("isolate_requested",""), "isolate_ok": j.get("isolate_ok",""),
 "unplug_ms": iso.get("unplug_ms",""), "phase_after_unplug": iso.get("phase_after_unplug",""),
 "net_devices_after_unplug": iso.get("net_devices_after_unplug",""),
 "iso_local_health": iso.get("local_health",""), "iso_external_curl": iso.get("external_curl_result",""),
 "iso_dns": iso.get("dns_result",""), "iso_peer_victim_to_c2": iso.get("peer_victim_to_c2",""),
 "iso_peer_c2_to_victim_http": iso.get("peer_c2_to_victim_http",""),
 "iso_peer_out_failed": iso.get("peer_out_failed",""), "iso_peer_in_failed": iso.get("peer_in_failed",""),
 "oci_exec_works_after_unplug": bool(iso.get("local_health") == "200"),
 "restore_ok": rest.get("restore_ok",""), "restore_address": rest.get("restore_address",""),
 "restore_network_id": rest.get("restore_network_id",""), "restore_egress": rest.get("egress_restored",""),
 "restore_curl": rest.get("restore_curl_result",""), "restore_dns": rest.get("restore_dns_result",""),
 "restore_health": rest.get("restore_local_health",""),
 "move_back_ip": mb_ip, "move_back_ok": mb_ok,
 "file_hash_before": pre_hash, "file_hash_after": post_hash, "file_hash_unchanged": pre_hash == post_hash and pre_hash != "",
 "pid_before": pre_pid, "pid_after": post_pid, "pid_unchanged": pre_pid == post_pid and pre_pid != "",
 "scope_statement": j.get("scope_statement",""),
 "check_output_sha256": j.get("check_output_sha256",""),
}
cols = list(row.keys())
new = not os.path.exists(csv) or os.path.getsize(csv) == 0
with open(csv, "a") as f:
    if new: f.write(",".join(cols) + "\n")
    f.write(",".join('"'+str(row[c]).replace('"','""')+'"' for c in cols) + "\n")
PY
}
rm -f "$BASE/containment_matrix.csv" "$BASE/run.log"
# ensure victim on original network with egress all before trial 1
cur_ip=$(get_ip)
if [ -n "$cur_ip" ] && [ "$cur_ip" != "null" ]; then VIP="$cur_ip"; fi
"$VX" machine egress "$V" eth0 --all >/dev/null 2>&1 || true
wait_http "$VIP" || { log "initial victim http failed"; exit 1; }
for n in $(seq 1 20); do
  old_vip="$VIP"
  pre_state=$("$VX" machine exec "$V" -- python3 -c 'import glob,os,hashlib; h=hashlib.sha256(open("/etc/hostname","rb").read()+open("/tmp/beacon_loop.py","rb").read()).hexdigest(); pids=[os.path.basename(p) for p in glob.glob("/proc/[0-9]*") if open(p+"/cmdline","rb").read().split(b"\0")[:2]==[b"python3",b"/tmp/beacon_loop.py"]]; print(h+":"+",".join(sorted(pids,key=int)))' 2>/dev/null | tr -d '\r\n')
  pre_hash=$(echo "$pre_state" | cut -d: -f1)
  pre_pid=$(echo "$pre_state" | cut -d: -f2)
  jf="$BASE/contain-$n.json"
  t0=$(date +%s%3N)
  "$TWIN" contain --machine "$V" --net eth0 \
    --external-url http://1.1.1.1/ --dns-name example.com \
    --local-health-url http://127.0.0.1:8080/ \
    --c2-machine "$C2" --c2-port 4444 --c2-log /tmp/mock_c2.jsonl \
    --peer-health-url "http://$VIP:8080/" \
    --restore --isolate \
    --ledger "$HOME/hard/case1/ledger.jsonl" --key "$HOME/hard/case1/case.key" \
    --state "$HOME/hard/case1/state.json" --vx "$VX" --json > "$jf" 2> "$jf.err"
  rc=$?
  t1=$(date +%s%3N)
  new_vip=$(jq -r '.restore_network.restore_address // empty' "$jf" 2>/dev/null)
  # wait for restore network HTTP 200 then move back to original C2 network
  wait_http "$new_vip" || true
  post_state=$("$VX" machine exec "$V" -- python3 -c 'import glob,os,hashlib; h=hashlib.sha256(open("/etc/hostname","rb").read()+open("/tmp/beacon_loop.py","rb").read()).hexdigest(); pids=[os.path.basename(p) for p in glob.glob("/proc/[0-9]*") if open(p+"/cmdline","rb").read().split(b"\0")[:2]==[b"python3",b"/tmp/beacon_loop.py"]]; print(h+":"+",".join(sorted(pids,key=int)))' 2>/dev/null | tr -d '\r\n')
  post_hash=$(echo "$post_state" | cut -d: -f1)
  post_pid=$(echo "$post_state" | cut -d: -f2)
  mb_ok="false"
  mb_ip=""
  if move_back; then mb_ok="true"; mb_ip="$VIP"; fi
  rid=$(jq -r '.restore_network.restore_network_id // empty' "$jf" 2>/dev/null)
  if [ -n "$rid" ] && [ "$mb_ok" = "true" ]; then "$VX" network remove "$rid" >/dev/null 2>&1 || true; fi
  write_row "$n" "$rc" "$jf" "$((t1-t0))" "$old_vip" "$new_vip" "$mb_ip" "$mb_ok" "$pre_hash" "$post_hash" "$pre_pid" "$post_pid"
  log "contain $n rc=$rc dur=$((t1-t0))ms old=$old_vip new=$new_vip mb=$mb_ip mb_ok=$mb_ok"
done
# persist final VIP for other scripts
sed -i "s/^VIP=.*/VIP=$VIP/" "$HOME/hard/state.env"
log "all done final_vip=$VIP"

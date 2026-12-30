#!/usr/bin/env bash
# Shared environment for the v0.1.27 fresh-lab harnesses (run on twin-a).
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API="${VIRTAX_API:-10.45.223.14}"
if [ -z "${VIRTAX_API_KEY:-}" ] && [ -f "$HOME/.virtax-api-key" ]; then
  export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
fi
TWIN="$HOME/virtax-twin/target/release/twin"
VX="$HOME/.local/bin/vx"
SSH_KEY="$HOME/.ssh/twin_efi"
SSH=(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
# shellcheck disable=SC1091
source "$HOME/p1/state.env"

save_vip() { sed -i "s/^VIP=.*/VIP=$VIP/" "$HOME/p1/state.env"; }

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
        save_vip
        return 0
      fi
    fi
    sleep 0.5
  done
  return 1
}

teardown_fork() {
  local jf="$1" fid net ds
  [ -s "$jf" ] || return 0
  fid=$(jq -r '.twin_id // empty' "$jf" 2>/dev/null)
  net=$(jq -r '.network_id // empty' "$jf" 2>/dev/null)
  if [ -n "$fid" ]; then
    "$VX" machine stop "$fid" --force --wait >/dev/null 2>&1 || true
    "$VX" machine remove "$fid" >/dev/null 2>&1 || true
  fi
  for ds in $(jq -r '.disk_copy_ids[]?' "$jf" 2>/dev/null); do
    "$VX" disk remove "$ds" >/dev/null 2>&1 || true
  done
  if [ "$(jq -r '.network_created // false' "$jf" 2>/dev/null)" = "true" ] && [ -n "$net" ]; then
    "$VX" network remove "$net" >/dev/null 2>&1 || true
  fi
}

victim_state() {
  local ip="$1"
  "${SSH[@]}" twin@"$ip" 'bash -s' 2>/dev/null <<'EOS' | tr -d '\r\n'
h=$(sha256sum /opt/beacon/beacon /etc/cron.d/twin-beacon 2>/dev/null | awk '{print $1}' | paste -sd, -)
p=$(pgrep -x beacon 2>/dev/null | sort -n | paste -sd, -)
echo "$h:$p"
EOS
}

rev_probe() {
  local hip="$1" tip="$2" out="$3"
  "${SSH[@]}" twin@"$hip" "timeout 3 bash -c 'exec 3<>/dev/tcp/$tip/8080' 2>/dev/null && echo reverse_fork_8080=OK || echo reverse_fork_8080=FAIL" > "$out" 2>&1 || true
}

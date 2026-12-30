#!/usr/bin/env bash
# Final cleanup on twin-a: remove any vx objects created by the v127 harnesses (leaving the
# scenario p1-victim/p1-c2 and p1-open network running), remove large dumps, record counts.
set -uo pipefail
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API="${VIRTAX_API:-10.45.223.14}"
if [ -z "${VIRTAX_API_KEY:-}" ] && [ -f "$HOME/.virtax-api-key" ]; then
  export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
fi
VX="$HOME/.local/bin/vx"
source "$HOME/p1/state.env"
OUT="$HOME/v127/cleanup"
mkdir -p "$OUT"

snapshot() {
  local tag="$1"
  "$VX" machine list --json > "$OUT/vx-machines-$tag.json" 2>&1 || true
  "$VX" point list --json > "$OUT/vx-points-$tag.json" 2>&1 || true
  "$VX" network list --json > "$OUT/vx-networks-$tag.json" 2>&1 || true
  "$VX" disk list --json > "$OUT/vx-disks-$tag.json" 2>&1 || true
  "$VX" port list --json > "$OUT/vx-ports-$tag.json" 2>&1 || true
}
snapshot before

REMOVED_MACHINES=0; REMOVED_POINTS=0; REMOVED_NETWORKS=0; REMOVED_DISKS=0
# points (all should be gone; none belongs to the running scenario)
for p in $("$VX" point list --json 2>/dev/null | jq -r '.points[]?.id // empty'); do
  "$VX" point remove "$p" >/dev/null 2>&1 && REMOVED_POINTS=$((REMOVED_POINTS + 1))
done
# machines other than the two scenario machines
for m in $("$VX" machine list --json 2>/dev/null | jq -r '.machines[]?.id // empty'); do
  if [ "$m" != "$V" ] && [ "$m" != "$C2" ]; then
    "$VX" machine stop "$m" --force --wait >/dev/null 2>&1 || true
    "$VX" machine remove "$m" >/dev/null 2>&1 && REMOVED_MACHINES=$((REMOVED_MACHINES + 1))
  fi
done
# networks other than p1-open
for n in $("$VX" network list --json 2>/dev/null | jq -r '.networks[]?.id // empty'); do
  if [ "$n" != "$NET_OPEN" ]; then
    "$VX" network remove "$n" >/dev/null 2>&1 && REMOVED_NETWORKS=$((REMOVED_NETWORKS + 1))
  fi
done
# disks other than the scenario p1-* disks
for d in $("$VX" disk list --json 2>/dev/null | jq -r '.disks[]? | select((.name // "") | startswith("p1-") | not) | .id'); do
  "$VX" disk remove "$d" >/dev/null 2>&1 && REMOVED_DISKS=$((REMOVED_DISKS + 1))
done
snapshot after

# large dumps / scratch
DUMPS_BYTES=$(du -cb "$HOME"/v127/keep/*.lime "$HOME"/v127/*/trial-*/dumps/*.lime "$HOME"/cases/*/evidence/*.lime 2>/dev/null | tail -1 | awk '{print $1}')
find "$HOME/v127" "$HOME/cases" -type f \( -name '*.lime' -o -name '*.lime.gz' \) -delete 2>/dev/null || true
find "$HOME/v127" -type d -name dumps -empty -delete 2>/dev/null || true
rm -rf /tmp/v127-neg-* /tmp/v127-missing.json /tmp/v127-malformed.json /tmp/v127-novictim.json /tmp/v127-noc2.json /tmp/v127-bad-profile*.json 2>/dev/null || true
rm -rf "$HOME/v127-scripts/__pycache__" 2>/dev/null || true

# final state
{
  echo "cleaned_at=$(date -u +%FT%TZ)"
  echo "removed_machines=$REMOVED_MACHINES"
  echo "removed_points=$REMOVED_POINTS"
  echo "removed_networks=$REMOVED_NETWORKS"
  echo "removed_disks=$REMOVED_DISKS"
  echo "removed_dump_bytes=$DUMPS_BYTES"
  echo "scenario_victim=$V scenario_c2=$C2 scenario_network=$NET_OPEN"
  echo "machines_left=$("$VX" machine list --json 2>/dev/null | jq -r '.machines | length')"
  echo "points_left=$("$VX" point list --json 2>/dev/null | jq -r '.points | length')"
  echo "networks_left=$("$VX" network list --json 2>/dev/null | jq -r '.networks | length')"
  echo "disks_left=$("$VX" disk list --json 2>/dev/null | jq -r '.disks | length')"
  echo "ports_left=$("$VX" port list --json 2>/dev/null | jq -r '.ports | length')"
  echo "victim_phase=$("$VX" machine get "$V" --json 2>/dev/null | jq -r '.phase')"
  echo "c2_phase=$("$VX" machine get "$C2" --json 2>/dev/null | jq -r '.phase')"
  echo "victim_http=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$VIP:8080/login.php" || true)"
  echo "--- vx machines after ---"
  "$VX" machine list 2>&1
  echo "--- vx networks after ---"
  "$VX" network list 2>&1
  echo "--- vx disks after ---"
  "$VX" disk list 2>&1
  echo "--- vx points after ---"
  "$VX" point list 2>&1
  echo "--- vx ports after ---"
  "$VX" port list 2>&1
} > "$OUT/cleanup.txt" 2>&1
cat "$OUT/cleanup.txt" | head -20

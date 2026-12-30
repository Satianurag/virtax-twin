#!/usr/bin/env bash
set -uo pipefail
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API=10.44.85.84
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
source "$HOME/p1/state.env"
TWIN="$HOME/twin/target/release/twin"
POINT="pnt_2f2982a1e048efab9473"
BASE="$HOME/hard/cold20"
mkdir -p "$BASE"
log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" >> "$BASE/run.log"; }
run_trial() {
  local n="$1"
  local dir="$BASE/trial-$(printf %02d "$n")"
  mkdir -p "$dir/dumps"
  cd "$dir" || return 1
  log "trial $n start"
  "$TWIN" keygen --out case >/dev/null 2>&1
  "$TWIN" ledger init --ledger ledger.jsonl --case "cold-$n" --key case.key --actor twin-cli --payload "{\"scenario\":\"cold-boot-proof\",\"trial\":$n}" >/dev/null 2>&1
  local t0=$(date +%s)
  timeout 600 "$TWIN" remediate \
    --point "$POINT" --machine "$V" \
    --original-health-url "http://$VIP:8080/login.php" \
    --c2-machine "$C2" --c2-port 4444 --c2-log /var/log/mock_c2.jsonl \
    --yara-proof --rules "$HOME/p1/rules/twin_beacon.yar" \
    --yara-bin "$HOME/bin/yara" --yara-x "$HOME/bin/yr" \
    --vol-bin "$HOME/tf5/venv/bin/vol" --isf "$HOME/tf5/isf" \
    --avml "$HOME/bin/avml" --dumps-dir "$dir/dumps" \
    --ledger ledger.jsonl --key case.key --state "$dir/state.json" \
    --vx "$HOME/.local/bin/vx" --json > rem.json 2> rem.err
  local rc=$?
  local t1=$(date +%s)
  echo "$rc" > rc.txt
  echo "$((t1-t0))" > duration_s.txt
  log "trial $n done rc=$rc dur=$((t1-t0))s"
}
export -f run_trial
export PATH VIRTAX_API VIRTAX_API_KEY V TWIN POINT BASE HOME C2 VIP
# run 2 at a time
for n in $(seq 1 20); do
  run_trial "$n" &
  while [ "$(jobs -rp | wc -l)" -ge 2 ]; do sleep 2; done
done
wait
log "all done"

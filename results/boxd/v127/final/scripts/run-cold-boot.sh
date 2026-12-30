#!/usr/bin/env bash
# Item E top-up with the final binary: cold-boot clean-memory remediation proof, N=20 (EFI dvwa-beacon).
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/env.sh"
START="${START:-1}"
END="${END:-20}"
CONC="${CONC:-2}"
BASE="$FINAL/cold_boot"
KEEP="$FINAL/keep"
mkdir -p "$BASE" "$KEEP"
log() { echo "[$(date -u +%FT%TZ)] $*" >> "$BASE/run.log"; }

BASE_CASE="$BASE/base"
if [ ! -f "$BASE_CASE/capture.json" ] || [ ! -s "$BASE_CASE/capture.json" ]; then
  rm -rf "$BASE_CASE"; mkdir -p "$BASE_CASE"; cd "$BASE_CASE" || exit 1
  "$TWIN" keygen --out case >/dev/null 2>&1
  "$TWIN" ledger init --ledger ledger.jsonl --case v127f-cold-base --key case.key --actor twin-cli \
    --payload '{"scenario":"v127f-cold-boot-base"}' >/dev/null 2>&1
  "$TWIN" capture --machine p1-victim --name v127f-cold-base \
    --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
    > capture.json 2> capture.err
  echo $? > capture.rc
fi
POINT=$(jq -r '.point_id // empty' "$BASE_CASE/capture.json" 2>/dev/null)
log "pre-fix point=$POINT capture_rc=$(cat "$BASE_CASE/capture.rc")"
"$VX" machine list --json > "$BASE/vx-machines-before.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-before.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-before.json" 2>&1 || true
"$VX" disk list --json > "$BASE/vx-disks-before.json" 2>&1 || true
sha256sum "$TWIN" "$HOME/bin/avml" "$HOME/bin/yara" "$HOME/bin/yr" "$HOME/bin/twin-memcap" > "$BASE/toolchain.sha256" 2>&1 || true

run_trial() {
  local n="$1"
  local dir="$BASE/trial-$(printf %02d "$n")"
  mkdir -p "$dir/dumps"
  cd "$dir" || return 1
  log "trial $n start"
  "$TWIN" keygen --out case >/dev/null 2>&1
  "$TWIN" ledger init --ledger ledger.jsonl --case "v127f-cold-$n" --key case.key --actor twin-cli \
    --payload "{\"scenario\":\"v127f-cold-boot-proof\",\"trial\":$n}" >/dev/null 2>&1
  local t0 t1 rc
  t0=$(date +%s)
  if [ "$n" = "1" ]; then
    timeout 600 "$TWIN" remediate --point "$POINT" --machine "$V" \
      --original-health-url "http://$VIP:8080/login.php" \
      --c2-machine "$C2" --c2-port 4444 --c2-log /var/log/mock_c2.jsonl \
      --yara-proof --rules "$FINAL/twin-src/scenario/rules/twin_beacon.yar" \
      --yara-bin "$HOME/bin/yara" --yara-x "$HOME/bin/yr" \
      --vol-bin "$HOME/tf5/venv/bin/vol" --isf "$HOME/tf5/isf" \
      --avml "$HOME/bin/avml" --dumps-dir "$dir/dumps" --keep-dumps \
      --ledger ledger.jsonl --key case.key --state "$dir/state.json" --vx "$VX" \
      --transport auto --json > rem.json 2> rem.err
  else
    timeout 600 "$TWIN" remediate --point "$POINT" --machine "$V" \
      --original-health-url "http://$VIP:8080/login.php" \
      --c2-machine "$C2" --c2-port 4444 --c2-log /var/log/mock_c2.jsonl \
      --yara-proof --rules "$FINAL/twin-src/scenario/rules/twin_beacon.yar" \
      --yara-bin "$HOME/bin/yara" --yara-x "$HOME/bin/yr" \
      --vol-bin "$HOME/tf5/venv/bin/vol" --isf "$HOME/tf5/isf" \
      --avml "$HOME/bin/avml" --dumps-dir "$dir/dumps" \
      --ledger ledger.jsonl --key case.key --state "$dir/state.json" --vx "$VX" \
      --transport auto --json > rem.json 2> rem.err
  fi
  rc=$?
  t1=$(date +%s)
  echo "$rc" > rc.txt
  echo "$((t1 - t0))" > duration_s.txt
  if [ "$n" = "1" ]; then
    want=$(jq -r '.yara_proof.cold_boot.dump_sha256 // empty' rem.json 2>/dev/null)
    for f in "$dir"/dumps/*.lime; do
      [ -f "$f" ] || continue
      got=$(sha256sum "$f" | awk '{print $1}')
      if [ -n "$want" ] && [ "$got" = "$want" ]; then
        cp "$f" "$KEEP/cold-01.lime"
        cp "$dir/rem.json" "$KEEP/cold-01.rem.json"
        cp "$dir/state.json" "$KEEP/cold-01.state.json"
        break
      fi
    done
  fi
  rm -rf "$dir/dumps"
  log "trial $n done rc=$rc dur=$((t1 - t0))s"
}
export -f run_trial log
export PATH VIRTAX_API VIRTAX_API_KEY TWIN VX FINAL POINT BASE KEEP V VIP C2 C2IP NET_OPEN HOME

for n in $(seq "$START" "$END"); do
  run_trial "$n" &
  while [ "$(jobs -rp | wc -l)" -ge "$CONC" ]; do sleep 2; done
done
wait

if [ -n "$POINT" ] && [ "$END" = "20" ]; then
  "$VX" point remove "$POINT" >/dev/null 2>&1 || true
fi
"$VX" machine list --json > "$BASE/vx-machines-after.json" 2>&1 || true
"$VX" point list --json > "$BASE/vx-points-after.json" 2>&1 || true
"$VX" network list --json > "$BASE/vx-networks-after.json" 2>&1 || true
"$VX" disk list --json > "$BASE/vx-disks-after.json" 2>&1 || true
log "all cold-boot trials done"
echo "run-cold-boot done"

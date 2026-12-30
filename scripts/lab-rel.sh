#!/usr/bin/env bash
# LAB-C1 / LAB-D2 lab runner for Virtax Twin (write-only until the lab thread
# runs it on twin-a OCI or twin-b EFI; never run this on a busy machine).
#
#   ./scripts/lab-rel.sh --dry-run
#   ./scripts/lab-rel.sh --mode matched --n 20   # LAB-D2 matched baseline -> results/boxd/fork_vs_cold.csv
#   ./scripts/lab-rel.sh --mode c1 --n 10        # LAB-C1 point-proof x N  -> results/boxd/rel/point_proof.csv
#   ./scripts/lab-rel.sh --mode all
#
# Environment (all optional; sensible lab defaults):
#   VICTIM_MACHINE (p1-victim), POINT (capture once if unset), CASE, TWIN_BIN,
#   VX, RESULTS_DIR (results/boxd/rel), CSV_MATCHED (results/boxd/fork_vs_cold.csv),
#   CSV_C1 (results/boxd/rel/point_proof.csv), PROBE_PORT (8080), PROBE_PATH (/login.php),
#   TWIN_TRANSPORT (auto|vx|ssh), TWIN_SSH_KEY, TWIN_SSH_USER, COLD_READY_TIMEOUT_S (120),
#   COLD_APP_TIMEOUT_S (120).
#
# Idempotent: a re-run with the same CASE reuses its key/ledger/point, writes a
# fresh run directory under results/boxd/rel/run-<UTC timestamp>/ and atomically
# replaces the CSV only after all trials complete. Failures are kept in the CSV
# and raw per-trial JSON/err files are kept under the run directory.
#
# Matched baseline CSV columns: trial,mode,ready_ms,app_http_ms,ok
#   - mode=fork: fork from POINT on a fresh network, egress eth0=none, app probe.
#   - mode=cold: fresh vx machine create from a copy of the same boot disk with
#     NO --point (cold boot, fresh anonymous memory), fresh network, egress
#     eth0=none, guest ready wait, then the same app probe. On an EFI cold boot
#     ssh can answer before the guest app is servable (apache2/mariadb still
#     starting), so the app probe is retried every 0.5 s until HTTP 200 or
#     COLD_APP_TIMEOUT_S elapses (the wait and attempt count are logged per trial).
#   ready_ms = disk copy + machine create + guest ready (measured); app_http_ms
#   is the measured in-guest HTTP probe time (the successful probe when ok); ok =
#   probe returned HTTP 200.
set -euo pipefail

MODE="matched"
N=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: scripts/lab-rel.sh [--mode matched|c1|all] [--n N] [--dry-run]
  --mode matched  LAB-D2: N fork-from-point vs N cold-create trials -> results/boxd/fork_vs_cold.csv
  --mode c1       LAB-C1: N point-proof runs -> results/boxd/rel/point_proof.csv
  --mode all      run c1 then matched
  --n N           override trial count (default 20 matched, 10 c1)
  --dry-run       print the plan and exit 0 without running anything or writing files
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="${2:-}"; shift 2 ;;
    --mode=*) MODE="${1#*=}"; shift ;;
    --n) N="${2:-}"; shift 2 ;;
    --n=*) N="${1#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
case "$MODE" in
  matched|c1|all) ;;
  *) echo "bad --mode '$MODE' (use matched|c1|all)" >&2; exit 2 ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

N_MATCHED="${N:-${N_MATCHED:-20}}"
N_C1="${N:-${N_C1:-10}}"
TS="${TS:-$(date -u +%Y%m%dT%H%M%SZ)}"
TWIN="${TWIN_BIN:-$ROOT/target/release/twin}"
VX="${VX:-$HOME/bin/vx}"
CASE="${CASE:-$HOME/cases/lab-rel-$TS}"
RESULTS_DIR="${RESULTS_DIR:-$ROOT/results/boxd/rel}"
RUN_DIR="$RESULTS_DIR/run-$TS"
CSV_MATCHED="${CSV_MATCHED:-$ROOT/results/boxd/fork_vs_cold.csv}"
CSV_C1="${CSV_C1:-$RESULTS_DIR/point_proof.csv}"
STATE="${STATE:-$CASE/state.json}"
LEDGER="${LEDGER:-$CASE/ledger.jsonl}"
KEY="${KEY:-$CASE/case.key}"
VICTIM_MACHINE="${VICTIM_MACHINE:-p1-victim}"
POINT="${POINT:-}"
PROBE_PORT="${PROBE_PORT:-8080}"
PROBE_PATH="${PROBE_PATH:-/login.php}"
SCENARIO="${SCENARIO:-dvwa-beacon}"
TRANSPORT="${TWIN_TRANSPORT:-auto}"
SSH_KEY="${TWIN_SSH_KEY:-$HOME/.ssh/twin_efi}"
SSH_USER="${TWIN_SSH_USER:-twin}"
COLD_READY_TIMEOUT_S="${COLD_READY_TIMEOUT_S:-120}"
COLD_APP_TIMEOUT_S="${COLD_APP_TIMEOUT_S:-120}"

if [ "$DRY_RUN" = "1" ]; then
  echo "lab-rel dry-run: mode=$MODE n_matched=$N_MATCHED n_c1=$N_C1"
  echo "  case dir:      $CASE"
  echo "  results dir:   $RUN_DIR"
  echo "  matched CSV:   $CSV_MATCHED (header trial,mode,ready_ms,app_http_ms,ok; $((2 * N_MATCHED)) rows)"
  echo "  c1 CSV:        $CSV_C1 ($N_C1 rows)"
  echo "  twin:          $TWIN"
  echo "  vx:            $VX"
  echo "  victim:        $VICTIM_MACHINE ; point: ${POINT:-<capture once with twin capture>}"
  echo "  transport:     $TRANSPORT (ssh key $SSH_KEY, user $SSH_USER)"
  echo "  matched plan:  ensure_case + ensure_point + ensure_proof (twin point-proof once if no valid point.proof in ledger), then for i in 1..$N_MATCHED:"
  echo "    fork arm: twin fork --point <point> --name rel-fork-$TS-\$i --network rel-iso-fork-$TS-\$i --egress eth0=none --probe-port $PROBE_PORT --probe-path $PROBE_PATH --ledger $LEDGER --key $KEY --state $STATE --vx $VX --json"
  echo "    cold arm: vx network create + vx disk copy <boot> + vx disk wait + vx machine create <copy> --name rel-cold-$TS-\$i [--kind efi] --cpus N --memory MM --block seed=<copy> --net eth0=<net> --egress eth0=none --wait --json (no --point)"
  echo "    probe:    in-guest HTTP GET 127.0.0.1:$PROBE_PORT$PROBE_PATH (HTTP 200 = ok; cold arm retries up to ${COLD_APP_TIMEOUT_S}s after guest ready); cleanup machine/disks/network each trial"
  echo "  c1 plan:       for i in 1..$N_C1:"
  echo "    twin point-proof --point <point> --network rel-proof-iso-$TS-\$i --case $CASE --ledger $LEDGER --key $KEY --state $STATE --vx $VX --json"
  echo "dry-run: no commands executed, no files written"
  exit 0
fi

if [ -z "${VIRTAX_API_KEY:-}" ] && [ -f "$HOME/.virtax-api-key" ]; then
  VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
  export VIRTAX_API_KEY
fi
if [ -z "${VIRTAX_API:-}" ] && [ -f "$HOME/p1/state.env" ]; then
  VIRTAX_API="$(awk -F= '$1=="VIRTAX_API"{print $2}' "$HOME/p1/state.env" | tail -1 || true)"
  [ -n "$VIRTAX_API" ] && export VIRTAX_API
fi
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"

if [ ! -x "$TWIN" ]; then
  echo "twin binary missing at $TWIN (run: cargo build --release)" >&2
  exit 2
fi
if ! command -v "$VX" >/dev/null 2>&1 && [ ! -x "$VX" ]; then
  echo "vx not found at $VX (set VX=/path/to/vx)" >&2
  exit 2
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 2
fi

mkdir -p "$CASE" "$RUN_DIR" "$(dirname "$CSV_MATCHED")" "$RESULTS_DIR"
LOG_FILE="$RUN_DIR/run.log"
log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG_FILE"; }
die() { log "FAIL: $*"; exit 1; }
now_ms() { date +%s%3N 2>/dev/null || python3 -c 'import time; print(int(time.time()*1000))'; }

log "lab-rel start mode=$MODE host=$(hostname) twin=$TWIN vx=$VX point=${POINT:-<capture>}"
"$VX" cluster version 2>/dev/null | tee -a "$LOG_FILE" || true

guest_exec() { # machine_id ip script
  local mid="$1" ip="$2" script="$3"
  if [ "$TRANSPORT" = "vx" ]; then
    "$VX" machine exec "$mid" -- bash -c "$script"
    return $?
  fi
  if [ "$TRANSPORT" = "ssh" ]; then
    ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o ConnectTimeout=6 -o LogLevel=ERROR -o BatchMode=yes \
      "$SSH_USER@$ip" "sudo bash -s" <<<"$script"
    return $?
  fi
  if "$VX" machine exec "$mid" -- true >/dev/null 2>&1; then
    "$VX" machine exec "$mid" -- bash -c "$script"
  else
    ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o ConnectTimeout=6 -o LogLevel=ERROR -o BatchMode=yes \
      "$SSH_USER@$ip" "sudo bash -s" <<<"$script"
  fi
}

probe_app() { # machine_id ip port path -> PROBE_MS PROBE_OK
  local mid="$1" ip="$2" port="$3" path="$4"
  local script t0 t1 resp
  script=$(cat <<EOF
resp=\$(timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/${port}; printf "GET ${path} HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n" >&3; head -1 <&3' 2>/dev/null | tr -d '\\r')
echo "\$resp"
EOF
)
  t0=$(now_ms)
  resp=$(guest_exec "$mid" "$ip" "$script" 2>/dev/null || true)
  t1=$(now_ms)
  PROBE_MS=$((t1 - t0))
  if printf '%s' "$resp" | grep -q ' 200'; then PROBE_OK=true; else PROBE_OK=false; fi
}

cleanup_vx() { # twin_id boot_copy seed_copy net_id
  local twin="$1" boot_copy="$2" seed_copy="$3" net="$4"
  if [ -n "$twin" ]; then
    "$VX" machine stop "$twin" >/dev/null 2>&1 || true
    "$VX" machine wait "$twin" stopped >/dev/null 2>&1 || true
    "$VX" machine remove "$twin" >/dev/null 2>&1 || true
  fi
  [ -n "$boot_copy" ] && { "$VX" disk remove "$boot_copy" >/dev/null 2>&1 || true; }
  [ -n "$seed_copy" ] && { "$VX" disk remove "$seed_copy" >/dev/null 2>&1 || true; }
  [ -n "$net" ] && { "$VX" network remove "$net" >/dev/null 2>&1 || true; }
}

summarize_csv() { # csv out_json
  local csv="$1" out="$2"
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$csv" "$out" <<'PY'
import csv, json, statistics, sys
csv_path, out_path = sys.argv[1], sys.argv[2]
with open(csv_path, newline="") as fh:
    rows = list(csv.DictReader(fh))
summary = {"csv": csv_path, "rows": len(rows), "arms": {}}
for mode in sorted({r["mode"] for r in rows}):
    arm = [r for r in rows if r["mode"] == mode]
    ok = [r for r in arm if r.get("ok") == "true"]
    def stats(key):
        vals = sorted(float(r[key]) for r in arm if r.get(key) not in ("", None))
        if not vals:
            return None
        def pct(p):
            if len(vals) == 1:
                return vals[0]
            k = (len(vals) - 1) * p
            f = int(k)
            c = min(f + 1, len(vals) - 1)
            return vals[f] + (vals[c] - vals[f]) * (k - f)
        return {"n": len(vals), "min": vals[0], "median": statistics.median(vals), "p95": pct(0.95), "worst": vals[-1]}
    summary["arms"][mode] = {"n": len(arm), "ok": len(ok), "fail": len(arm) - len(ok), "ready_ms": stats("ready_ms"), "app_http_ms": stats("app_http_ms")}
with open(out_path, "w") as fh:
    json.dump(summary, fh, indent=2)
print(json.dumps(summary, indent=2))
PY
}

ensure_case() {
  if [ ! -f "$LEDGER" ]; then
    log "init case $CASE"
    "$TWIN" keygen --out "$CASE/case" >/dev/null
    "$TWIN" ledger init --ledger "$LEDGER" --case "rel-$TS" --key "$KEY" --actor twin-lab \
      --payload "{\"scenario\":\"$SCENARIO\",\"lab\":\"rel\",\"host\":\"$(hostname)\",\"run\":\"$TS\"}" >/dev/null
  fi
  [ -f "$KEY" ] || die "missing key $KEY"
}

ensure_point() {
  if [ -z "$POINT" ] && [ -f "$CASE/rel.point" ]; then
    POINT="$(cat "$CASE/rel.point")"
  fi
  if [ -z "$POINT" ]; then
    log "capture point from $VICTIM_MACHINE (provenance + pre/post witness markers + boot identity)"
    "$TWIN" capture --machine "$VICTIM_MACHINE" --name "rel-point-$TS" \
      --ledger "$LEDGER" --key "$KEY" --actor twin-lab --state "$STATE" --vx "$VX" --json \
      > "$RUN_DIR/capture.json"
    POINT="$(jq -r '.point_id // empty' "$RUN_DIR/capture.json")"
    [ -n "$POINT" ] || die "capture returned no point_id"
    echo "$POINT" > "$CASE/rel.point"
  fi
  log "point=$POINT"
}

ledger_has_valid_proof() {
  "$TWIN" ledger show --ledger "$LEDGER" --json 2>/dev/null | jq -e --arg p "$POINT" '
    [ .[] | select(.kind == "point.proof"
        and .payload.point_id == $p
        and ((.payload.memory_resumed == true) or (.payload.cold_fallback_authorized == true))
        and .payload.proof_fork_removed == true
        and .payload.disk_copies_removed == true
        and .payload.network_removed == true) ] | length > 0
  ' >/dev/null 2>&1
}

ensure_proof() {
  if ledger_has_valid_proof; then
    log "point=$POINT already has a valid point.proof in $LEDGER"
    return 0
  fi
  local net="rel-proof-base-${TS}" out="$RUN_DIR/point-proof.json" err="$RUN_DIR/point-proof.err" rc=0
  log "point-proof $POINT on fresh network $net (no valid point.proof in ledger yet)"
  if "$TWIN" point-proof --point "$POINT" --network "$net" --case "$CASE" \
       --ledger "$LEDGER" --key "$KEY" --state "$STATE" --vx "$VX" --actor twin-lab --json \
       > "$out" 2> "$err"; then
    rc=0
  else
    rc=$?
  fi
  if [ "$rc" != "0" ]; then
    die "point-proof failed rc=$rc for point $POINT (see $out / $err)"
  fi
  ledger_has_valid_proof || die "point-proof exited 0 but no valid point.proof for $POINT found in $LEDGER"
  log "point-proof ok: memory_resumed=$(jq -r '.memory_resumed // false' "$out") cold_fallback_authorized=$(jq -r '.cold_fallback_authorized // false' "$out")"
}

run_c1() {
  ensure_case
  ensure_point
  local tmp_csv="$CSV_C1.tmp.$$"
  printf 'trial,rc,memory_resumed,cold_fallback,cold_fallback_authorized,marker_sha256,boot_id,fork_ms,proof_fork_removed,disk_copies_removed,network_removed,ok\n' > "$tmp_csv"
  local i
  for i in $(seq 1 "$N_C1"); do
    local net="rel-proof-iso-${TS}-${i}" out="$RUN_DIR/proof-$i.json" err="$RUN_DIR/proof-$i.err" rc=0
    if "$TWIN" point-proof --point "$POINT" --network "$net" --case "$CASE" \
         --ledger "$LEDGER" --key "$KEY" --state "$STATE" --vx "$VX" --actor twin-lab --json \
         > "$out" 2> "$err"; then
      rc=0
    else
      rc=$?
    fi
    [ -f "$CASE/proof.json" ] && cp "$CASE/proof.json" "$RUN_DIR/proof-$i.proof.json" || true
    local mr cf cfa msha bid fms pfr dcr nr ok=false
    mr=$(jq -r '.memory_resumed // false' "$out" 2>/dev/null || echo false)
    cf=$(jq -r '.cold_fallback // false' "$out" 2>/dev/null || echo false)
    cfa=$(jq -r '.cold_fallback_authorized // false' "$out" 2>/dev/null || echo false)
    msha=$(jq -r '.marker_sha256 // ""' "$out" 2>/dev/null || echo "")
    bid=$(jq -r '.boot_id // ""' "$out" 2>/dev/null || echo "")
    fms=$(jq -r '.fork_ms // ""' "$out" 2>/dev/null || echo "")
    pfr=$(jq -r '.proof_fork_removed // false' "$out" 2>/dev/null || echo false)
    dcr=$(jq -r '.disk_copies_removed // false' "$out" 2>/dev/null || echo false)
    nr=$(jq -r '.network_removed // false' "$out" 2>/dev/null || echo false)
    if [ "$rc" = "0" ] && [ "$mr" = "true" ] && [ "$pfr" = "true" ] && [ "$dcr" = "true" ] && [ "$nr" = "true" ]; then
      ok=true
    fi
    log "c1 proof trial $i rc=$rc memory_resumed=$mr cold_fallback_authorized=$cfa fork_ms=$fms ok=$ok"
    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
      "$i" "$rc" "$mr" "$cf" "$cfa" "$msha" "$bid" "${fms:-}" "$pfr" "$dcr" "$nr" "$ok" >> "$tmp_csv"
  done
  mv "$tmp_csv" "$CSV_C1"
  log "wrote $CSV_C1 ($(($(wc -l < "$CSV_C1") - 1)) rows)"
}

run_matched() {
  ensure_case
  ensure_point
  ensure_proof
  "$VX" point get "$POINT" --json > "$RUN_DIR/point.json"
  local boot_src seed_src kind cpus mem_mb
  boot_src=$(jq -r '.disks[]|select(.name=="boot").disk // empty' "$RUN_DIR/point.json" | head -1 || true)
  if [ -z "$boot_src" ]; then
    boot_src=$(jq -r '.disks[0].disk // empty' "$RUN_DIR/point.json" | head -1 || true)
  fi
  seed_src=$(jq -r '.disks[]|select(.name=="seed").disk // empty' "$RUN_DIR/point.json" | head -1 || true)
  kind=$(jq -r '.shape.kind // "oci"' "$RUN_DIR/point.json" || echo oci)
  cpus=$(jq -r '.shape.cpus // 2' "$RUN_DIR/point.json" || echo 2)
  mem_mb=$(( $(jq -r '.shape.memory // 2147483648' "$RUN_DIR/point.json" || echo 2147483648) / 1048576 ))
  [ -n "$boot_src" ] || die "point $POINT has no boot disk"

  local tmp_csv="$CSV_MATCHED.tmp.$$"
  printf 'trial,mode,ready_ms,app_http_ms,ok\n' > "$tmp_csv"
  local i
  for i in $(seq 1 "$N_MATCHED"); do
    # --- fork-from-point arm ---
    local fnet="rel-iso-fork-${TS}-${i}" fname="rel-fork-${TS}-${i}"
    local fout="$RUN_DIR/fork-$i.json" ferr="$RUN_DIR/fork-$i.err"
    local frc=0 fready="" fhttp="" fok=false twin="" boot_copy="" seed_copy="" net_id=""
    if "$TWIN" fork --point "$POINT" --name "$fname" --network "$fnet" --egress eth0=none \
         --probe-port "$PROBE_PORT" --probe-path "$PROBE_PATH" \
         --state "$STATE" --ledger "$LEDGER" --key "$KEY" --actor twin-lab --vx "$VX" --json \
         > "$fout" 2> "$ferr"; then
      frc=0
    else
      frc=$?
    fi
    if [ "$frc" = "0" ]; then
      twin=$(jq -r '.twin_id // empty' "$fout" || true)
      net_id=$(jq -r '.network_id // empty' "$fout" || true)
      boot_copy=$(jq -r '.disk_copy_ids.boot // empty' "$fout" || true)
      seed_copy=$(jq -r '.disk_copy_ids.seed // empty' "$fout" || true)
      local dcopy start guest_ready addr local_svc
      dcopy=$(jq -r '.disk_copy_ms // 0' "$fout" || echo 0)
      start=$(jq -r '.start_latency_ms // 0' "$fout" || echo 0)
      guest_ready=$(jq -r '.guest_ready_ms // 0' "$fout" || echo 0)
      addr=$(jq -r '.address // empty' "$fout" || true)
      local_svc=$(jq -r '.isolation_checks.local_service // ""' "$fout" || true)
      fready=$(( dcopy + start + guest_ready ))
      if [ -n "$twin" ]; then
        probe_app "$twin" "$addr" "$PROBE_PORT" "$PROBE_PATH"
        fhttp="$PROBE_MS"
        if [ "$PROBE_OK" = "true" ] && [ "$local_svc" != "FAIL" ]; then fok=true; fi
      fi
    fi
    log "matched fork trial $i rc=$frc ready_ms=$fready app_http_ms=$fhttp ok=$fok"
    printf '%s,fork,%s,%s,%s\n' "$i" "${fready:-}" "${fhttp:-}" "$fok" >> "$tmp_csv"
    cleanup_vx "$twin" "$boot_copy" "$seed_copy" "$net_id"

    # --- cold-create arm (no --point) ---
    local cnet="rel-iso-cold-${TS}-${i}" cname="rel-cold-${TS}-${i}"
    local cout="$RUN_DIR/cold-$i.json" cerr="$RUN_DIR/cold-$i.err"
    local cnet_id="" cb_copy="" cs_copy="" cmach="" caddr=""
    local cready="" chttp="" cok=false copy_ms=0 create_ms=0 guest_ready_ms=0
    local c_copy0 c_copy1
    cnet_id=$("$VX" network create --name "$cnet" --json 2>>"$cerr" | jq -r '.id // empty' 2>/dev/null || true)
    c_copy0=$(now_ms)
    if [ -n "$boot_src" ]; then
      cb_copy=$("$VX" disk copy "$boot_src" --name "${cname}-boot" --json 2>>"$cerr" | jq -r '.id // empty' 2>/dev/null || true)
      [ -n "$cb_copy" ] && { "$VX" disk wait "$cb_copy" >/dev/null 2>&1 || true; }
    fi
    if [ -n "$seed_src" ]; then
      cs_copy=$("$VX" disk copy "$seed_src" --name "${cname}-seed" --json 2>>"$cerr" | jq -r '.id // empty' 2>/dev/null || true)
      [ -n "$cs_copy" ] && { "$VX" disk wait "$cs_copy" >/dev/null 2>&1 || true; }
    fi
    c_copy1=$(now_ms)
    copy_ms=$(( c_copy1 - c_copy0 ))
    if [ -n "$cnet_id" ] && [ -n "$cb_copy" ]; then
      local -a create_args
      create_args=(machine create "$cb_copy" --name "$cname")
      if [ "$kind" = "efi" ]; then create_args+=(--kind efi); fi
      create_args+=(--cpus "$cpus" --memory "${mem_mb}M")
      if [ -n "$cs_copy" ]; then create_args+=(--block "seed=${cs_copy}"); fi
      create_args+=(--net "eth0=${cnet_id}" --egress eth0=none --wait --json)
      local ct0 ct1
      ct0=$(now_ms)
      if "$VX" "${create_args[@]}" > "$cout" 2>>"$cerr"; then
        cmach=$(jq -r '.id // empty' "$cout" || true)
      fi
      ct1=$(now_ms)
      create_ms=$(( ct1 - ct0 ))
      if [ -n "$cmach" ]; then
        caddr=$("$VX" machine get "$cmach" --json 2>/dev/null | jq -r '.shape.devices[]?|select(.kind=="net" and .name=="eth0")|.address' 2>/dev/null | head -1 || true)
        local rt0 rt1 ready=false tries k
        rt0=$(now_ms)
        tries=$(( COLD_READY_TIMEOUT_S * 2 ))
        k=0
        while [ "$k" -lt "$tries" ]; do
          if guest_exec "$cmach" "$caddr" "true" >/dev/null 2>&1; then ready=true; break; fi
          sleep 0.5
          k=$(( k + 1 ))
        done
        rt1=$(now_ms)
        guest_ready_ms=$(( rt1 - rt0 ))
        if [ "$ready" = "true" ]; then
          local at0 at1 app_wait_ms=0 attempts=0
          at0=$(now_ms)
          while :; do
            probe_app "$cmach" "$caddr" "$PROBE_PORT" "$PROBE_PATH"
            chttp="$PROBE_MS"
            attempts=$(( attempts + 1 ))
            if [ "$PROBE_OK" = "true" ]; then cok=true; break; fi
            at1=$(now_ms)
            if [ $(( at1 - at0 )) -ge $(( COLD_APP_TIMEOUT_S * 1000 )) ]; then break; fi
            sleep 0.5
          done
          at1=$(now_ms)
          app_wait_ms=$(( at1 - at0 ))
          log "matched cold trial $i app_wait_ms=$app_wait_ms attempts=$attempts"
        fi
        cready=$(( copy_ms + create_ms + guest_ready_ms ))
      fi
    fi
    log "matched cold trial $i rc=$([ "$cok" = "true" ] && echo 0 || echo 1) ready_ms=$cready app_http_ms=$chttp ok=$cok"
    printf '%s,cold,%s,%s,%s\n' "$i" "${cready:-}" "${chttp:-}" "$cok" >> "$tmp_csv"
    cleanup_vx "$cmach" "$cb_copy" "$cs_copy" "$cnet_id"
  done
  mv "$tmp_csv" "$CSV_MATCHED"
  log "wrote $CSV_MATCHED ($(($(wc -l < "$CSV_MATCHED") - 1)) rows)"
  summarize_csv "$CSV_MATCHED" "$RUN_DIR/fork_vs_cold_summary.json"
}

case "$MODE" in
  matched) run_matched ;;
  c1) run_c1 ;;
  all) run_c1; run_matched ;;
esac
log "lab-rel done mode=$MODE"

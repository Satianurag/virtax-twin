#!/usr/bin/env bash
# Item G — local build/test gates, incident N=2 end-to-end on v0.1.27, offline verify, claims.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/common.sh"
BASE="$HOME/v127/local"
INC="$HOME/v127/incident"
mkdir -p "$BASE" "$INC"
log() { echo "[$(date -u +%FT%TZ)] $*" >> "$BASE/run.log"; }
cd "$HOME/virtax-twin" || exit 1

export PATH="$HOME/.cargo/bin:$PATH"
# shellcheck disable=SC1091
[ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"
command -v cargo >/dev/null 2>&1 || { echo "cargo not found on PATH" >&2; exit 1; }
# rustfmt/clippy are not in the minimal rustup profile.
rustup component add rustfmt clippy > "$BASE/rustup-components.txt" 2>&1 || true
cargo fmt --all -- --check > "$BASE/fmt.txt" 2>&1; echo $? > "$BASE/fmt.rc"
cargo clippy --all-targets --all-features -- -D warnings > "$BASE/clippy.txt" 2>&1; echo $? > "$BASE/clippy.rc"
cargo test --all-targets > "$BASE/cargo-test.txt" 2>&1; echo $? > "$BASE/cargo-test.rc"
cargo test --test tamper -- --nocapture > "$BASE/tamper-suite.txt" 2>&1; echo $? > "$BASE/tamper-suite.rc"
python3 scripts/check_claims.py > "$BASE/check_claims.txt" 2>&1; echo $? > "$BASE/check_claims.rc"
./scripts/demo.sh > "$BASE/demo-run.txt" 2>&1; echo $? > "$BASE/demo-run.rc"
log "local gates done fmt=$(cat "$BASE/fmt.rc") clippy=$(cat "$BASE/clippy.rc") test=$(cat "$BASE/cargo-test.rc") tamper=$(cat "$BASE/tamper-suite.rc") claims=$(cat "$BASE/check_claims.rc") demo=$(cat "$BASE/demo-run.rc")"

# Incident inc-2 (--replay-runs 2), cold-boot proof on (no --no-reboot-proof).
CASE2="$HOME/cases/v127-inc-2"
rm -rf "$CASE2"
t0=$(date +%s)
"$TWIN" incident --scenario dvwa-beacon --case "$CASE2" --replay-runs 2 > "$INC/inc-2.log" 2>&1
rc=$?
t1=$(date +%s)
echo "$rc" > "$INC/inc-2.rc"
echo "$((t1 - t0))" > "$INC/inc-2.duration_s"
log "inc-2 done rc=$rc dur=$((t1 - t0))s"

# Re-verify both incident cases offline and copy evidence (no case.key, no dumps).
for c in 1 2; do
  CASE="$HOME/cases/v127-inc-$c"
  OUT="$INC/v127-inc-$c"
  if [ ! -d "$CASE" ]; then
    log "incident case $c missing at $CASE"
    continue
  fi
  rm -rf "$OUT"
  mkdir -p "$OUT"
  tar -C "$CASE" --exclude='case.key' --exclude='*.lime' --exclude='*.lime.gz' --exclude='dumps' -cf - . | tar -C "$OUT" -xf -
  [ -f "$OUT/case.key" ] && rm -f "$OUT/case.key"
  cd "$CASE" || continue
  "$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json \
    --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor --json \
    > "$OUT/verify-anchored.json" 2> "$OUT/verify-anchored.err"
  echo $? > "$OUT/verify-anchored.rc"
  python3 "$HOME/virtax-twin/scripts/verify_reference.py" --ledger ledger.jsonl --pubkey @case.pub \
    --checkpoint checkpoint.json --json > "$OUT/verify-reference.json" 2> "$OUT/verify-reference.err"
  echo $? > "$OUT/verify-reference.rc"
  CH=$(python3 -c 'import json;print(json.load(open("checkpoint.json"))["checkpoint_hash"])')
  GT=$(python3 -c 'import json;print(int(json.load(open("checkpoint.anchor.json"))["gen_time_unix"]))' 2>/dev/null || date +%s)
  ok=0
  for root in "$HOME"/virtax-twin/certs/tsa/*.pem; do
    if openssl ts -verify -in checkpoint.tsr -digest "$CH" -CAfile "$root" -attime "$GT" > "$OUT/openssl-verify-try.txt" 2>&1; then
      cp "$OUT/openssl-verify-try.txt" "$OUT/openssl-verify.txt"
      echo "matching_root=$(basename "$root")" >> "$OUT/openssl-verify.txt"
      echo "rc=0" >> "$OUT/openssl-verify.txt"
      ok=1
      break
    fi
  done
  rm -f "$OUT/openssl-verify-try.txt"
  [ "$ok" -eq 1 ] || { echo "no pinned root verified incident $c checkpoint.tsr" > "$OUT/openssl-verify.txt"; echo "rc=1" >> "$OUT/openssl-verify.txt"; }
  jq -e '.pass == true
    and .ledger.verify.ok == true
    and .ledger.verify.anchored == true
    and .ledger.verify.externally_anchored == true
    and (.ledger.anchor != null)
    and .ledger.tamper_checks.tamper_detected == true
    and .ledger.tamper_checks.truncation_detected == true
    and (.stages | has("capture") and has("fork_acquisition") and has("acquire") and has("analyze") and has("replay") and has("contain") and has("remediate"))' \
    summary.json > /dev/null 2>&1
  echo $? > "$OUT/summary-check.rc"
  {
    echo "case=$c"
    echo "pass=$(jq -r '.pass' summary.json)"
    echo "ledger_entries=$(jq -r '.ledger.entries' summary.json)"
    echo "verify_ok=$(jq -r '.ledger.verify.ok' summary.json)"
    echo "verify_anchored=$(jq -r '.ledger.verify.anchored' summary.json)"
    echo "verify_externally_anchored=$(jq -r '.ledger.verify.externally_anchored' summary.json)"
    echo "anchor_gen_time=$(jq -r '.ledger.anchor.gen_time' summary.json)"
    echo "anchor_token_sha256=$(jq -r '.ledger.anchor.token_sha256' summary.json)"
    echo "anchor_tsa_root_sha256=$(jq -r '.ledger.anchor.tsa_root_sha256' summary.json)"
    echo "anchor_tsa_url=$(jq -r '.ledger.anchor.tsa_url' summary.json)"
    echo "tamper_detected=$(jq -r '.ledger.tamper_checks.tamper_detected' summary.json)"
    echo "tamper_line=$(jq -r '.ledger.tamper_checks.tampered_line' summary.json)"
    echo "tamper_code=$(jq -r '.ledger.tamper_checks.tamper_failure.code' summary.json)"
    echo "truncation_detected=$(jq -r '.ledger.tamper_checks.truncation_detected' summary.json)"
    echo "truncation_code=$(jq -r '.ledger.tamper_checks.truncation_failure.code' summary.json)"
    echo "capture_pause_ms=$(jq -r '.stages.capture.capture_pause_ms' summary.json)"
    echo "point_ready_ms=$(jq -r '.stages.capture.point_ready_ms' summary.json)"
    echo "pinned_wait_ms=$(jq -r '.stages.capture.pinned_wait_ms' summary.json)"
    echo "marker_readback_ok=$(jq -r '.stages.capture.marker_readback_ok' summary.json)"
    echo "held_guard_checked=$(jq -r '.stages.capture.guard.held_guard.checked' summary.json)"
    echo "held_guard_region_collisions=$(jq -r '.stages.capture.guard.held_guard.region_collisions' summary.json)"
    echo "held_guard_target_unsure=$(jq -r '.stages.capture.guard.held_guard.target_unsure' summary.json)"
    echo "fork_start_latency_ms=$(jq -r '.stages.fork_acquisition.start_latency_ms' summary.json)"
    echo "fork_disk_copy_ms=$(jq -r '.stages.fork_acquisition.disk_copy_ms' summary.json)"
    echo "fork_network_fresh=$(jq -r '.stages.fork_acquisition.network_fresh' summary.json)"
    echo "fork_network_members=$(jq -r '.stages.fork_acquisition.network_members' summary.json)"
    echo "fork_public_port_count=$(jq -r '.stages.fork_acquisition.public_port_count' summary.json)"
    echo "acq_tool=$(jq -r '.stages.acquire.tool' summary.json)"
    echo "acq_tool_version=$(jq -r '.stages.acquire.tool_version' summary.json)"
    echo "acq_tool_sha256=$(jq -r '.stages.acquire.tool_sha256' summary.json)"
    echo "acq_memcap_sha256=$(jq -r '.stages.acquire.memcap_sha256' summary.json)"
    echo "acq_coverage=$(jq -r '.stages.acquire.coverage.coverage' summary.json)"
    echo "acq_coverage_ok=$(jq -r '.stages.acquire.coverage_ok' summary.json)"
    echo "acq_coverage_sha256=$(jq -r '.stages.acquire.coverage_sha256' summary.json)"
    echo "acq_omitted_ranges_count=$(jq -r '.stages.acquire.coverage.omitted_ranges_count' summary.json)"
    echo "acq_zero_chunks_elided_count=$(jq -r '.stages.acquire.coverage.zero_chunks_elided_count' summary.json)"
    echo "acq_size_bytes=$(jq -r '.stages.acquire.size_bytes' summary.json)"
    echo "acq_hash_match=$(jq -r '.stages.acquire.hash_match' summary.json)"
    echo "acq_marker_occurrences=$(jq -r '.stages.acquire.marker_occurrences' summary.json)"
    echo "acq_other_marker_occurrences=$(jq -r '.stages.acquire.other_marker_occurrences' summary.json)"
    echo "analyze_ground_truth_match=$(jq -r '.stages.analyze.ground_truth_match' summary.json)"
    echo "analyze_yara_rule_hits=$(jq -r '.stages.analyze.yara.rule_hits' summary.json)"
    echo "analyze_yara_string_hits=$(jq -r '.stages.analyze.yara.string_hits' summary.json)"
    echo "analyze_yara_version=$(jq -r '.stages.analyze.yara.version' summary.json)"
    echo "analyze_yara_binary_sha256=$(jq -r '.stages.analyze.yara.binary_sha256' summary.json)"
    echo "analyze_yara_x_rule_hits=$(jq -r '.stages.analyze.yara_x.rule_hits' summary.json)"
    echo "analyze_yara_x_version=$(jq -r '.stages.analyze.yara_x.version' summary.json)"
    echo "analyze_yara_x_binary_sha256=$(jq -r '.stages.analyze.yara_x.binary_sha256' summary.json)"
    echo "analyze_yara_agreement=$(jq -r '.stages.analyze.yara_x.agreement' summary.json)"
    echo "analyze_volatility_version=$(jq -r '.stages.analyze.volatility_version' summary.json)"
    echo "analyze_isf_sha256=$(jq -r '.stages.analyze.isf_sha256' summary.json)"
    echo "analyze_rules_sha256=$(jq -r '.stages.analyze.rules_sha256' summary.json)"
    echo "analyze_pslist_rows=$(jq -r '.stages.analyze.findings.pslist_rows' summary.json)"
    echo "analyze_bash_rows=$(jq -r '.stages.analyze.findings.bash_rows' summary.json)"
    echo "analyze_sockstat_rows=$(jq -r '.stages.analyze.findings.sockstat_rows' summary.json)"
    echo "analyze_malfind_rows=$(jq -r '.stages.analyze.findings.malfind_rows' summary.json)"
    echo "replay_runs=$(jq -r '.stages.replay.runs' summary.json)"
    echo "replay_differential=$(jq -r '.stages.replay.differential_runs' summary.json)"
    echo "contain_flip_ms=$(jq -r '.stages.contain.flip_ms' summary.json)"
    echo "contain_curl_result=$(jq -r '.stages.contain.curl_result' summary.json)"
    echo "contain_dns_result=$(jq -r '.stages.contain.dns_result' summary.json)"
    echo "contain_original_http_health=$(jq -r '.stages.contain.original_http_health' summary.json)"
    echo "contain_same_network_peer_reachable=$(jq -r '.stages.contain.same_network_peer_reachable' summary.json)"
    echo "contain_egress_restored=$(jq -r '.stages.contain.egress_restored' summary.json)"
    echo "remediate_pass=$(jq -r '.stages.remediate.pass' summary.json)"
    echo "remediate_probe_differential_ok=$(jq -r '.stages.remediate.probe_differential_ok' summary.json)"
    echo "remediate_original_untouched=$(jq -r '.stages.remediate.original_untouched' summary.json)"
    echo "remediate_rollback_ok=$(jq -r '.stages.remediate.rollback_ok' summary.json)"
    echo "remediate_yara_proof_ok=$(jq -r '.stages.remediate.yara_proof.proof_ok' summary.json)"
    echo "remediate_boot_kind=$(jq -r '.stages.remediate.yara_proof.boot_kind' summary.json)"
    echo "remediate_point_id=$(jq -r '.stages.remediate.yara_proof.point_id' summary.json)"
    echo "remediate_memory_backing=$(jq -r '.stages.remediate.yara_proof.memory_backing' summary.json)"
    echo "remediate_cold_network_fresh=$(jq -r '.stages.remediate.yara_proof.cold_boot.network_fresh' summary.json)"
    echo "remediate_cold_network_members=$(jq -r '.stages.remediate.yara_proof.cold_boot.network_members' summary.json)"
    echo "remediate_cold_public_ports=$(jq -c '.stages.remediate.yara_proof.cold_boot.public_ports' summary.json)"
    echo "remediate_cold_created_with_point=$(jq -r '.stages.remediate.yara_proof.cold_boot.created_with_point' summary.json)"
    echo "remediate_cold_boot_id_changed=$(jq -r '.stages.remediate.yara_proof.cold_boot.boot_id_changed' summary.json)"
    echo "remediate_cold_probe=$(jq -r '.stages.remediate.yara_proof.cold_boot.probe' summary.json)"
    echo "remediate_cold_probe_matches=$(jq -r '.stages.remediate.yara_proof.cold_boot.probe_matches_patched_expect' summary.json)"
    echo "remediate_marker_present_fix=$(jq -r '.stages.remediate.yara_proof.marker.present_in_fix_memory' summary.json)"
    echo "remediate_marker_occ_cold=$(jq -r '.stages.remediate.yara_proof.marker.occurrences_in_cold_dump' summary.json)"
    echo "remediate_marker_prefix_cold=$(jq -r '.stages.remediate.yara_proof.marker.prefix_occurrences_in_cold_dump' summary.json)"
    echo "remediate_marker_zero=$(jq -r '.stages.remediate.yara_proof.marker_zero' summary.json)"
    echo "remediate_cold_yara_rule_hits=$(jq -r '.stages.remediate.yara_proof.cold_boot.yara.rule_hits' summary.json)"
    echo "remediate_cold_yara_string_hits=$(jq -r '.stages.remediate.yara_proof.cold_boot.yara.string_hits' summary.json)"
    echo "remediate_cold_yara_version=$(jq -r '.stages.remediate.yara_proof.cold_boot.yara.version' summary.json)"
    echo "remediate_cold_yara_x_rule_hits=$(jq -r '.stages.remediate.yara_proof.cold_boot.yara_x.rule_hits' summary.json)"
    echo "remediate_cold_yara_x_string_hits=$(jq -r '.stages.remediate.yara_proof.cold_boot.yara_x.string_hits' summary.json)"
    echo "remediate_cold_yara_x_version=$(jq -r '.stages.remediate.yara_proof.cold_boot.yara_x.version' summary.json)"
    echo "remediate_cold_pslist_beacon_rows=$(jq -r '.stages.remediate.yara_proof.cold_boot.pslist_beacon_rows' summary.json)"
    echo "remediate_cold_pslist_rows=$(jq -r '.stages.remediate.yara_proof.cold_boot.pslist_rows' summary.json)"
    echo "remediate_cold_hash_match=$(jq -r '.stages.remediate.yara_proof.cold_boot.hash_match' summary.json)"
    echo "remediate_cold_avml_version=$(jq -r '.stages.remediate.yara_proof.cold_boot.avml_version' summary.json)"
    echo "remediate_cold_avml_sha256=$(jq -r '.stages.remediate.yara_proof.cold_boot.avml_sha256' summary.json)"
    echo "remediate_cold_dump_size_bytes=$(jq -r '.stages.remediate.yara_proof.cold_boot.dump_size_bytes' summary.json)"
    echo "remediate_cold_dump_sha256=$(jq -r '.stages.remediate.yara_proof.cold_boot.dump_sha256' summary.json)"
    echo "cleanup_machines_left=$(jq -r '.cleanup.machines_left' summary.json)"
    echo "cleanup_points_left=$(jq -r '.cleanup.points_left' summary.json)"
    echo "cleanup_networks_left=$(jq -r '.cleanup.networks_left' summary.json)"
  } > "$OUT/summary-fields.txt"
  log "incident $c verified rc_verify=$(cat "$OUT/verify-anchored.rc") rc_ref=$(cat "$OUT/verify-reference.rc") summary_check=$(cat "$OUT/summary-check.rc")"
done

# Independent reference verifier on the anchors case.
if [ -f "$HOME/v127/anchors/case/ledger.jsonl" ]; then
  python3 "$HOME/virtax-twin/scripts/verify_reference.py" --ledger "$HOME/v127/anchors/case/ledger.jsonl" \
    --pubkey "@$HOME/v127/anchors/case/case.pub" --checkpoint "$HOME/v127/anchors/case/checkpoint.json" --json \
    > "$BASE/verify-reference-anchors.json" 2> "$BASE/verify-reference-anchors.err"
  echo $? > "$BASE/verify-reference-anchors.rc"
fi
log "item G done"
echo "itemG done"

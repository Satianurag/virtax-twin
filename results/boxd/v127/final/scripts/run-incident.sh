#!/usr/bin/env bash
# Fresh anchored 9-entry incident (with point.proof) on the fresh v0.1.27 EFI lab, final binary.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/env.sh"
INC="$FINAL/incident"
mkdir -p "$INC"
CASE="$HOME/cases/v127f-inc-1"
rm -rf "$CASE"
cd "$FINAL/twin-src" || exit 1
t0=$(date +%s)
"$TWIN" incident --scenario dvwa-beacon --case "$CASE" > "$INC/inc-1.log" 2>&1
rc=$?
t1=$(date +%s)
echo "$rc" > "$INC/inc-1.rc"
echo "$((t1 - t0))" > "$INC/inc-1.duration_s"
echo "[$(date -u +%FT%TZ)] incident rc=$rc duration=$((t1 - t0))s" >> "$INC/run.log"

OUT="$INC/v127f-inc-1"
rm -rf "$OUT"; mkdir -p "$OUT"
if [ -d "$CASE" ]; then
  tar -C "$CASE" --exclude='case.key' --exclude='*.lime' --exclude='*.lime.gz' --exclude='dumps' -cf - . | tar -C "$OUT" -xf -
  rm -f "$OUT/case.key"
  cd "$CASE" || exit 1
  "$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json \
    --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor --json \
    > "$OUT/verify-anchored.json" 2> "$OUT/verify-anchored.err"; echo $? > "$OUT/verify-anchored.rc"
  if sudo -n unshare -n true 2>/dev/null; then
    sudo -n unshare -n -- "$TWIN" verify --ledger "$CASE/ledger.jsonl" --pubkey "@$CASE/case.pub" \
      --checkpoint "$CASE/checkpoint.json" --anchor "$CASE/checkpoint.tsr" \
      --anchor-manifest "$CASE/checkpoint.anchor.json" --require-anchor --json \
      > "$OUT/verify-anchored-offline.json" 2> "$OUT/verify-anchored-offline.err"; echo $? > "$OUT/verify-anchored-offline.rc"
    echo true > "$OUT/verify-anchored-offline.note"
  else
    echo false > "$OUT/verify-anchored-offline.note"
  fi
  python3 "$FINAL/twin-src/scripts/verify_reference.py" --ledger ledger.jsonl --pubkey @case.pub \
    --checkpoint checkpoint.json --json > "$OUT/verify-reference.json" 2> "$OUT/verify-reference.err"; echo $? > "$OUT/verify-reference.rc"
  CH=$(python3 -c 'import json;print(json.load(open("checkpoint.json"))["checkpoint_hash"])')
  GT=$(python3 -c 'import json;print(int(json.load(open("checkpoint.anchor.json"))["gen_time_unix"]))' 2>/dev/null || date +%s)
  ok=0
  for root in "$FINAL"/twin-src/certs/tsa/*.pem; do
    if openssl ts -verify -in checkpoint.tsr -digest "$CH" -CAfile "$root" -attime "$GT" > "$OUT/openssl-verify-try.txt" 2>&1; then
      cp "$OUT/openssl-verify-try.txt" "$OUT/openssl-verify.txt"; echo "matching_root=$(basename "$root")" >> "$OUT/openssl-verify.txt"; echo "rc=0" >> "$OUT/openssl-verify.txt"; ok=1; break
    fi
  done
  rm -f "$OUT/openssl-verify-try.txt"
  [ "$ok" -eq 1 ] || { echo "no pinned root verified checkpoint.tsr" > "$OUT/openssl-verify.txt"; echo "rc=1" >> "$OUT/openssl-verify.txt"; }
  if [ -f tamper/ledger-tampered.jsonl ]; then
    "$TWIN" verify --ledger tamper/ledger-tampered.jsonl --pubkey @case.pub --checkpoint checkpoint.json --json > "$OUT/tamper-verify.json" 2> "$OUT/tamper-verify.err"; echo $? > "$OUT/tamper-verify.rc"
    "$TWIN" verify --ledger tamper/ledger-truncated.jsonl --pubkey @case.pub --checkpoint checkpoint.json --json > "$OUT/truncation-verify.json" 2> "$OUT/truncation-verify.err"; echo $? > "$OUT/truncation-verify.rc"
  fi
  {
    echo "case=1"
    echo "pass=$(jq -r '.pass' summary.json)"
    echo "ledger_entries=$(jq -r '.ledger.entries' summary.json)"
    echo "entry_kinds=$(jq -r '[.ledger.entries_kinds[]?] | join(",")' summary.json 2>/dev/null || true)"
    echo "verify_ok=$(jq -r '.ledger.verify.ok' summary.json)"
    echo "verify_anchored=$(jq -r '.ledger.verify.anchored' summary.json)"
    echo "verify_externally_anchored=$(jq -r '.ledger.verify.externally_anchored' summary.json)"
    echo "verify_manifest_checked=$(jq -r '.ledger.verify.anchor.manifest_checked' summary.json)"
    echo "anchor_gen_time=$(jq -r '.ledger.anchor.gen_time' summary.json)"
    echo "anchor_token_sha256=$(jq -r '.ledger.anchor.token_sha256' summary.json)"
    echo "anchor_tsa_root_sha256=$(jq -r '.ledger.anchor.tsa_root_sha256' summary.json)"
    echo "anchor_tsa_url=$(jq -r '.ledger.anchor.tsa_url' summary.json)"
    echo "tamper_detected=$(jq -r '.ledger.tamper_checks.tamper_detected' summary.json)"
    echo "tamper_line=$(jq -r '.ledger.tamper_checks.tampered_line' summary.json)"
    echo "tamper_code=$(jq -r '.ledger.tamper_checks.tamper_failure.code' summary.json)"
    echo "truncation_detected=$(jq -r '.ledger.tamper_checks.truncation_detected' summary.json)"
    echo "truncation_code=$(jq -r '.ledger.tamper_checks.truncation_failure.code' summary.json)"
    echo "stage_keys=$(jq -r '.stages | keys | join(",")' summary.json)"
    echo "point_proof_point_id=$(jq -r '.stages.point_proof.point_id' summary.json)"
    echo "point_proof_memory_resumed=$(jq -r '.stages.point_proof.memory_resumed' summary.json)"
    echo "point_proof_cold_fallback=$(jq -r '.stages.point_proof.cold_fallback' summary.json)"
    echo "point_proof_cold_fallback_authorized=$(jq -r '.stages.point_proof.cold_fallback_authorized' summary.json)"
    echo "point_proof_proof_ok=$(jq -r '.stages.point_proof.proof_ok' summary.json)"
    echo "point_proof_teardown_ok=$(jq -r '.stages.point_proof.teardown_ok' summary.json)"
    echo "point_proof_marker_present=$(jq -r '.stages.point_proof.marker_present' summary.json)"
    echo "point_proof_boot_id_matches=$(jq -r '.stages.point_proof.boot_id_matches' summary.json)"
    echo "point_proof_uptime_ok=$(jq -r '.stages.point_proof.uptime_ok' summary.json)"
    echo "point_proof_proof_fork_removed=$(jq -r '.stages.point_proof.proof_fork_removed' summary.json)"
    echo "point_proof_disk_copies_removed=$(jq -r '.stages.point_proof.disk_copies_removed' summary.json)"
    echo "point_proof_network_removed=$(jq -r '.stages.point_proof.network_removed' summary.json)"
    echo "point_proof_fork_ms=$(jq -r '.stages.point_proof.fork_ms' summary.json)"
    echo "point_proof_proof_ms=$(jq -r '.stages.point_proof.proof_ms' summary.json)"
    echo "point_proof_egress_probe_ok=$(jq -r '.stages.point_proof.egress_probe_ok' summary.json)"
    echo "point_proof_network_fresh=$(jq -r '.stages.point_proof.network_fresh' summary.json)"
    echo "point_proof_network_members=$(jq -r '.stages.point_proof.network_members' summary.json)"
    echo "point_proof_public_port_count=$(jq -r '.stages.point_proof.public_port_count' summary.json)"
    echo "capture_marker_readback_ok=$(jq -r '.stages.capture.marker_readback_ok' summary.json)"
    echo "capture_held_guard_checked=$(jq -r '.stages.capture.guard.held_guard.checked' summary.json)"
    echo "capture_pre_marker_planted=$(jq -r '.stages.capture.pre_marker_planted' summary.json)"
    echo "capture_post_marker_planted=$(jq -r '.stages.capture.post_marker_planted' summary.json)"
    echo "fork_network_fresh=$(jq -r '.stages.fork_acquisition.network_fresh' summary.json)"
    echo "fork_branch_token_unique=$(jq -r '.stages.fork_acquisition.branch_token_unique' summary.json)"
    echo "fork_sibling_discovery_ok=$(jq -r '.stages.fork_acquisition.sibling_discovery_ok' summary.json)"
    echo "acq_tool=$(jq -r '.stages.acquire.tool' summary.json)"
    echo "acq_tool_version=$(jq -r '.stages.acquire.tool_version' summary.json)"
    echo "acq_tool_sha256=$(jq -r '.stages.acquire.tool_sha256' summary.json)"
    echo "acq_coverage_ok=$(jq -r '.stages.acquire.coverage_ok' summary.json)"
    echo "acq_pre_marker_ok=$(jq -r '.stages.acquire.pre_marker_ok' summary.json)"
    echo "acq_post_marker_absent=$(jq -r '.stages.acquire.post_marker_absent' summary.json)"
    echo "acq_point_in_time_ok=$(jq -r '.stages.acquire.point_in_time_ok' summary.json)"
    echo "analyze_ground_truth_match=$(jq -r '.stages.analyze.ground_truth_match' summary.json)"
    echo "analyze_yara_rule_hits=$(jq -r '.stages.analyze.yara.rule_hits' summary.json)"
    echo "analyze_yara_x_rule_hits=$(jq -r '.stages.analyze.yara_x.rule_hits' summary.json)"
    echo "replay_runs=$(jq -r '.stages.replay.runs' summary.json)"
    echo "replay_differential=$(jq -r '.stages.replay.differential_runs' summary.json)"
    echo "contain_isolate=$(jq -r '.stages.contain.isolate // null' summary.json)"
    echo "contain_isolate_ok=$(jq -r '.stages.contain.isolate_ok // null' summary.json)"
    echo "contain_net_devices_before_unplug=$(jq -r '.stages.contain.isolate.net_devices_before_unplug // .stages.contain.net_devices_before_unplug // null' summary.json)"
    echo "remediate_pass=$(jq -r '.stages.remediate.pass' summary.json)"
    echo "remediate_probe_differential_ok=$(jq -r '.stages.remediate.probe_differential_ok' summary.json)"
    echo "remediate_original_untouched=$(jq -r '.stages.remediate.original_untouched' summary.json)"
    echo "remediate_rollback_ok=$(jq -r '.stages.remediate.rollback_ok' summary.json)"
    echo "remediate_yara_proof_ok=$(jq -r '.stages.remediate.yara_proof.proof_ok' summary.json)"
    echo "remediate_boot_kind=$(jq -r '.stages.remediate.yara_proof.boot_kind' summary.json)"
    echo "remediate_point_id=$(jq -r '.stages.remediate.yara_proof.point_id' summary.json)"
    echo "remediate_memory_backing=$(jq -r '.stages.remediate.yara_proof.memory_backing' summary.json)"
    echo "remediate_cold_created_with_point=$(jq -r '.stages.remediate.yara_proof.cold_boot.created_with_point' summary.json)"
    echo "remediate_cold_create_request=$(jq -c '.stages.remediate.yara_proof.cold_boot.create_request' summary.json)"
    echo "remediate_cold_network_fresh=$(jq -r '.stages.remediate.yara_proof.cold_boot.network_fresh' summary.json)"
    echo "remediate_cold_network_members=$(jq -r '.stages.remediate.yara_proof.cold_boot.network_members' summary.json)"
    echo "remediate_cold_boot_id_changed=$(jq -r '.stages.remediate.yara_proof.cold_boot.boot_id_changed' summary.json)"
    echo "remediate_cold_boot_id_changed_note=$(jq -r '.stages.remediate.yara_proof.cold_boot.boot_id_changed_note' summary.json)"
    echo "remediate_cold_probe=$(jq -r '.stages.remediate.yara_proof.cold_boot.probe' summary.json)"
    echo "remediate_cold_yara_rule_hits=$(jq -r '.stages.remediate.yara_proof.cold_boot.yara.rule_hits' summary.json)"
    echo "remediate_cold_yara_string_hits=$(jq -r '.stages.remediate.yara_proof.cold_boot.yara.string_hits' summary.json)"
    echo "remediate_cold_yara_x_rule_hits=$(jq -r '.stages.remediate.yara_proof.cold_boot.yara_x.rule_hits' summary.json)"
    echo "remediate_cold_pslist_beacon_rows=$(jq -r '.stages.remediate.yara_proof.cold_boot.pslist_beacon_rows' summary.json)"
    echo "remediate_marker_occ_cold=$(jq -r '.stages.remediate.yara_proof.marker.occurrences_in_cold_dump' summary.json)"
    echo "remediate_marker_zero=$(jq -r '.stages.remediate.yara_proof.marker_zero' summary.json)"
    echo "cleanup_machines_left=$(jq -r '.cleanup.machines_left' summary.json)"
    echo "cleanup_points_left=$(jq -r '.cleanup.points_left' summary.json)"
    echo "cleanup_networks_left=$(jq -r '.cleanup.networks_left' summary.json)"
    echo "cleanup_disks_left=$(jq -r '.cleanup.disks_left // null' summary.json)"
  } > "$OUT/summary-fields.txt"
  echo "[$(date -u +%FT%TZ)] incident verified rc_verify=$(cat "$OUT/verify-anchored.rc") rc_ref=$(cat "$OUT/verify-reference.rc")" >> "$INC/run.log"
fi
echo "run-incident done rc=$rc"

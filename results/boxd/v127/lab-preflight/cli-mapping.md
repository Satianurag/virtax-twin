# CLI mapping — checklist expectations vs the committed 7dd6228 build

_Recorded 2026-12-30 UTC by HOME-341 (report HOME-144) before provisioning the fresh v0.1.27 lab._

- Source: worktree `~/.capy/work/wt-v127lab`, branch `swarm/v127-lab`, HEAD `626c1b3`
  (merge of `7dd6228` hardening main + `c902202` lab docs/script).
- Device build (macOS arm64, rustc 1.98.1): `cargo build --release` → `twin 0.1.0`,
  sha256 `9b2355b816a68b39066966268445e07fadc5da7eec8bdf62de934f1ed6d07156` (the Linux x86-64
  build on twin-a is measured separately in `lab-preflight/twin-binary.txt`).
- Raw help output: `lab-preflight/cli.txt` (485 lines: `twin --help`, every subcommand, `ledger anchor`).

## Verdict

**No renamed or missing flag.** Every flag and JSON field required by
`docs/hardening-verification.md` exists in the committed `7dd6228` source (`src/main.rs`,
`src/stages.rs`, `src/p1.rs`, `src/incident.rs`, `src/anchor.rs`, `src/coverage.rs`,
`src/verify.rs`). No change to `scripts/v127-lab.sh` or `docs/hardening-verification.md` was
required for the CLI mapping.

## Flags checked

| Checklist item | Expected flag | Actual (`twin ... --help` / source) | Status |
|---|---|---|---|
| D anchor | `twin ledger anchor --checkpoint --out --manifest --tsa --tsa-root --json` | `ledger anchor` subcommand with all six flags (`src/main.rs:207`) | OK (note: `twin anchor` is not a top-level command; use `twin ledger anchor`) |
| D verify | `verify --ledger --pubkey --checkpoint --anchor --anchor-manifest --tsa-root --require-anchor --json` | all present (`src/main.rs:89`) | OK |
| A capture | `capture --machine --name --ledger --key --state --vx --transport auto --json` | all present; also `--marker-token`, `--skip-held-guard`, `--ssh-key`, `--ssh-user` | OK |
| A/C fork | `fork --point --name --network --egress --probe-port --probe-path --check-peer --ledger --key --state --vx --transport auto --json` | all present; controls: `--allow-non-none`, `--reuse-network` | OK |
| B acquire | `acquire --fork --tool memcap --memcap <bin> --full-zero --out --ledger --key --state --vx --transport auto --json` | all present (`--tool auto\|avml\|memcap`) | OK |
| C contain | `contain --machine --net --external-url --dns-name --local-health-url --beacon-process --c2-machine --c2-port --c2-log --peer-health-url --restore --isolate --ledger --key --state --vx --transport auto --json` | all present; `--isolate` has alias `--unplug` (`src/main.rs:571`) | OK |
| E remediate | `remediate --point --machine --original-health-url --c2-machine --c2-port --c2-log --yara-proof --rules --yara-bin --yara-x --vol-bin --isf --avml --dumps-dir --ledger --key --state --vx --transport auto --json` | all present; `--yara-proof` = cold-boot proof; `--warm-reboot-diagnostic` opt-in only; `--keep-dumps` optional | OK |
| G incident | `incident --scenario --case --replay-runs --memcap --avml --isf --rules --yara-bin --yara-x --vol-bin --vol-python --vol5 --vx --json` | all present; `--no-reboot-proof` skips the cold-boot proof (do not pass) | OK |
| H negatives | `analyze --dump --isf --rules --out --path oci\|efi\|auto --yara-bin --yara-x --vol5 --vol-bin`, `marker-check --dump --state --token`, `acquire --tool bogus`, `fork --egress eth0=all` (no `--allow-non-none`) | all present; `--path` accepts `oci`, `efi`, `auto` only | OK |

## JSON fields checked (source)

| Artifact | Required fields (checklist) | Actual JSON keys (source) | Status |
|---|---|---|---|
| capture JSON | `capture_pause_ms`, `point_ready_ms`, `point_wait_call_ms`, `pinned_wait_ms`, `marker_readback_ok`, `marker_occurrences` (acquire), `marker_token`, `guard.held_guard.{checked,region_collisions,target_unsure,refusal}`, `event_anchor.{source,events_seen}` | all present (`src/stages.rs:512-548`, `src/stages.rs:252-260`, `src/stages.rs:495`); `marker_occurrences` is in the `acquire` JSON, `marker_token`/`marker_readback_ok` in capture | OK |
| fork JSON | `twin_id`, `network_id`, `disk_copy_ids`, `address`, `start_latency_ms`, `disk_copy_ms`, `network_fresh`, `network_members`, `public_port_count`, `egress`, `control_plane_eth0_egress`, `allow_non_none`, `isolation_checks.{dns_example_com,tcp_1.1.1.1:80,tcp_1.1.1.1:443,gateway_ping,gateway_tcp_22,gateway_tcp_80,gateway_tcp_443,local_service,peer_<ip>:<port>}` | all present (`src/stages.rs:880-904`, probe script `src/stages.rs:638-664`) | OK |
| acquire JSON | `coverage_ok`, `coverage.coverage`, `coverage.omitted_ranges_count`, `coverage.zero_chunks_elided_count`, `coverage.omitted_nonzero`, `coverage_sha256`, `hash_match`, `size_in_fork_bytes`, `sha256_in_fork`, `sha256_out_of_fork`, `provenance_marker_ok`, `marker_occurrences`, `other_marker_occurrences`, `tool`, `tool_version`, `tool_sha256`, `memcap_sha256` | all present (`src/stages.rs:1384-1425`) | OK |
| coverage.json | `system_ram_ranges`, `system_ram_bytes`, `lime_records`, `record_count`, `bytes_emitted`, `headers_bytes`, `omitted_ranges`, `zero_chunks_elided`, `omitted_nonzero`, `dump_size_bytes`, `coverage`, `coverage_ok` | all present (`src/coverage.rs:24-43`); coverage strings `every_byte_of_system_ram_including_zero_pages` / `all_system_ram_nonzero_chunks` (`src/coverage.rs:264-266`) | OK |
| contain JSON | `checks.pre`, `checks.contained`, `isolate_checks`, `restore_network`, `flip_ms`, `isolate_ok`, `outbound_only`, `lateral_isolation`, `file_hash_unchanged`, `pid_unchanged`, `pass`, `egress_initial`, `egress_after`, `c2_hits_during`, `same_network_peer_reachable` | all present (`src/p1.rs:1475-1725`); `isolate_checks.local_health` is `"200"` (unprefixed) on the vx transport; `restore_network` keys `restore_network_id`, `restore_address`, `egress_restored`, `restore_curl_result`, `restore_dns_result`, `restore_local_health`, `restore_ok`; `checks.pre/contained` keys as in `src/p1.rs:1615-1660` | OK |
| remediate JSON | `pass`, `probe_differential_ok`, `probe_patched_fails`, `probe_unpatched_passes`, `original_untouched`, `rollback_ok`, `remediated_point_id`, `yara_proof.{boot_kind,point_id,memory_backing,proof_ok,marker_zero,yara_clean,yara_x_clean,marker.{present_in_fix_memory,occurrences_in_cold_dump,prefix_occurrences_in_cold_dump,zero_in_cold_dump},cold_boot.{network_fresh,network_members,public_ports,created_with_point,boot_id_changed,probe,probe_matches_patched_expect,hash_match,avml_version,avml_sha256,dump_sha256,dump_size_bytes,yara.{version,binary_sha256,rule_hits,string_hits},yara_x.{version,binary_sha256,rule_hits,string_hits},pslist_rows,pslist_beacon_rows}}` | all present (`src/p1.rs:2403-2500`, `src/p1.rs:2605-2650`); cold probe format `pid=none bin=no cron=no app=200` (`src/p1.rs:2696`) | OK |
| anchor manifest | `checkpoint_hash`, `gen_time`, `gen_time_unix`, `token_sha256`, `token_bytes`, `tsa_subject`, `policy_oid`, `hash_alg`, `tsa_root_sha256`, `tsa_url` | all present (`src/anchor.rs:95-108`) | OK |
| verify JSON | `ok`, `anchored`, `externally_anchored`, `anchor.{kind,hash_alg,manifest_checked,tsa_root_sha256,gen_time,gen_time_unix,token_sha256,token_bytes,tsa_subject,policy_oid}`, `failure.code`, `exit_code`, `warnings` | all present (`src/verify.rs`, `src/anchor.rs:111-124`); codes `anchor_signature_invalid`, `anchor_chain_untrusted`, `anchor_message_imprint_mismatch`, `anchor_manifest_mismatch`, `anchor_missing`, `anchor_invalid`, `anchor_time_invalid` | OK |
| incident summary | `pass`, `stages.{capture,fork_acquisition,acquire,analyze,replay,contain,remediate}`, `ledger.verify.{ok,anchored,externally_anchored}`, `ledger.anchor`, `ledger.tamper_checks.{tamper_detected,truncation_detected,tamper_failure.code,truncation_failure.code}`, `cleanup` | all present (`src/incident.rs:869-899`); stage keys under `.stages`; `verify.json` written in case dir (`src/incident.rs:807`) | OK |

## Notes for the run

- `vol5.py` is **not** committed on `7dd6228` (`scripts/vol5.py` absent; `evidence/gate-f/vol5.py`
  exists only in the primary checkout, sha256 `09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6`).
  `scripts/v127-lab.sh` accepts `--vol5 <path>`; the lab passes the primary-checkout copy so
  `~/evidence/vol5.py` exists for OCI analysis. The EFI incident path does not need it.
- `scripts/v127-lab.sh` refuses a dirty tracked worktree in phase 6 (`git status --porcelain
  --untracked-files=no`); commit before `--apply`.
- `boxd machine proxy add --vm twin-a --port 18080 --raw --json` returns
  `{"dns":"twin-a.boxd.sh","protocol":"tcp","public_port":<port>,...}` — matches the script's
  `jq -r '.dns'` / `jq -r '.public_port'` parsing (tested 2026-12-30, proxy removed again).
- `vx version --json` = `{"commit":"…","release":"…"}` and `vx cluster version --json` =
  `{"build":"…","differing":[],"rules":N}` — matches the script's `jq` filters.
- The host `twin` binary sha256 will differ from the device (macOS arm64) build; the host build
  from the same commit is recorded in `lab-preflight/twin-binary.txt` and `toolchain.txt`.

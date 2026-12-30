# Final-binary top-up on the fresh virtax v0.1.27 lab (twin-a) — HOME-348 / report HOME-157

Final binary = origin/main `6f259c1` (branch `swarm/v127-final`, plus tests-only commit `fb45864`:
`tests/rel.rs` hermeticity fix for hosts with `~/bin/twin-memcap`; `src/` unchanged) built on the
twin-a host (Linux `6.18.0-boxd7`, OpenSSL 3.0.13, rustc 1.101.0). Binary sha256
`1c542531aacc1d83a568019505954857371246d8983d82691bc5e27844bf72cc` (3,268,544 B).
Fresh 0.1.27 lab left in place by LAB-V127 (`p1-victim`, `p1-c2` EFI Debian 13 on `p1-open`,
`vx 0.1.27` commit `8b14ca6b…`, cluster build `c4473dc9b62ba4b2`, rules 15, module source
`3e0e4824…`, leader borrowed warnings 0, victim HTTP 200). Nothing here pools v0.1.26 results.

## Checklist verdicts (final binary)

| Item | N | Verdict | Key measured values | Artifacts |
|---|---:|---|---|---|
| G Linux tests | 121 tests | **PASS** | `cargo test --all-targets` rc 0: 62 lib + 5 ledger_roundtrip + 2 merkle_vectors + 19 rel + 33 tamper = 121 passed, 0 failed; `tamper` 33/33 incl. `anchor_fixture_verifies_offline_externally_anchored ... ok` on OpenSSL 3.0.13; fmt/clippy rc 0; `check_claims.py` rc 0; `demo.sh` 19/19 | `local/` |
| Anchors (committed inc-4/inc-5) | 2 | **PASS** | `twin verify --anchor-manifest --require-anchor` rc 0 both, `anchored=true externally_anchored=true manifest_checked=true`, warnings `[]`; independent `openssl ts -verify` (OpenSSL 3.0.13) `Verification: OK`; `verify_reference.py` rc 0 | `anchors/inc-4/`, `anchors/inc-5/` |
| Fresh 9-entry incident (`v127f-inc-1`) | 1 | **PASS** | `twin incident --scenario dvwa-beacon` rc 0, duration 357 s, `pass=true`, **entries=9**: `case.open, point.captured, point.proof, fork.created, acquisition, analysis, replay, containment, remediation`; `point.proof memory_resumed=true` (proof_ms 20405, fork_ms 170, teardown 3/3 true, egress_probe_ok true); anchored verify rc 0 offline (`unshare -n`) `externally_anchored=true manifest_checked=true`; tamper `payload_hash_mismatch` line 2, truncation `tail_truncation`; cold-boot remediation PASS (boot_kind cold, point_id null, memory_backing fresh_anonymous, create_request without `--point`, YARA/YARA-X 0, pslist beacon 0, marker 0); cleanup 2 machines / 1 network / 0 points | `incident/v127f-inc-1/` |
| E cold-boot top-up (F-10 fields) | 20 | **PASS** | 20/20 pass, 20 distinct cold dump sha256; `create_request` present + no `--point` 20/20, `boot_id_changed_note` 20/20, derived `created_with_point=false`, `boot_kind=cold`, `point_id=null`, `memory_backing=fresh_anonymous`, `network_fresh=true`, members 1, ports 0, egress eth0=none; duration median 110.5 s; independent YARA/YARA-X 0 hits on cold-01 | `cold_boot/` |
| C.3 containment top-up (F-10 fields) | 20 | **PASS** | 20/20 pass; `net_devices_before_unplug=1` 20/20, `net_devices_after_unplug=0` 20/20, isolate_ok 20/20, phase running, local health 200 via EFI serial monitor, peers fail both ways, restore to fresh network (egress all, health 200), move back to `p1-open`, hash+pid unchanged, 0 leftover restore networks; duration median 24297.5 ms | `containment/` |

## Per-item details

### G — Linux test suite (Item G re-run on the final binary)

- Host: Linux `6.18.0-boxd7`, OpenSSL 3.0.13, rustc/cargo 1.101.0 (see `local/env.txt`).
- Final source archive `v127-final-src.tgz` sha256 `ec7dae204767823a980de45bf12debfa5ee364026bd51ec34e706c131252bddd` (HEAD `6f259c1`), extracted to `~/v127-final/twin-src`, `cargo build --release --offline` 25.7 s.
- First run: `cargo test --all-targets` 120/121 — `acquire_witness_markers_pass_and_refuse_post_marker` (`tests/rel.rs`) failed because the test passed a fake `--avml` but no `--memcap`, so on a host with `~/bin/twin-memcap` installed acquire resolved the real helper and the fake vx echoed the fake-avml hash for `/tmp/twin-memcap` (excerpt in `local/linux-first-run-failure.txt`). Fixed hermetically in `tests/rel.rs` (commit `fb45864`): the test writes a fake twin-memcap, passes `--memcap`, and the fake vx returns `FAKE_VX_MEMCAP_SHA`. No test was weakened or removed.
- Re-run after fix (rc files in `local/*.rc`): fmt 0, clippy 0, `cargo test --all-targets --offline` 0 (121 passed: 62 + 5 + 2 + 19 + 33), `cargo test --test tamper` 0 (33/33, `anchor_fixture_verifies_offline_externally_anchored ... ok`), `check_claims.py` 0 (`CLAIM CHECK OK: 11 public docs + 313 video strings scanned`), `demo.sh` 0 (19 passed, 0 failed). The macOS device also passes 121/121 at `fb45864`.

### Anchors — committed inc-4/inc-5 on Linux OpenSSL 3.0.13

- `twin verify --ledger results/boxd/incident/inc-4/ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor --json` → rc 0; inc-5 same → rc 0.
- inc-4 anchor: genTime `2026-12-30T08:25:08Z`, token sha256 `e8dee3241c494ffc60ac3c4169db5c06c1acc3b0601f66bb64a2ba86b72870f9`, `tsa_subject` `C=GB, ST=Greater London, O=Sectigo Limited, CN=Sectigo Public Time Stamping Signer R37`, `manifest_checked=true`.
- inc-5 anchor: genTime `2026-12-30T08:30:58Z`, token sha256 `8dc09c9e9d37b74a8290c1078a4e59d1bcb4bce5d7b7ac5deedd64f92036c1b0`, `manifest_checked=true`.
- Independent `openssl ts -verify -attime <gen_time_unix> -CAfile certs/tsa/sectigo-usertrust-rsa.pem`: `Verification: OK` for both. `scripts/verify_reference.py` rc 0 for both.

### Fresh 9-entry incident with `point.proof` (`v127f-inc-1`)

- Command: `twin incident --scenario dvwa-beacon --case ~/cases/v127f-inc-1` (default `--replay-runs 1`, no `--allow-cold-fallback`), from `~/v127-final/twin-src` (scenario `dvwa-beacon`; EFI victim `p1-victim` `mch_e631b5e5404d71b384a3`).
- Result: rc 0, 357 s, `pass=true`, `ledger.entries=9`, kinds in order: `case.open`, `point.captured`, `point.proof`, `fork.created`, `acquisition`, `analysis`, `replay`, `containment`, `remediation` (`ledger.jsonl` 9 lines).
- `point.proof`: point `pnt_b862d68a043ea5e89531`, proof fork `mch_c8764a8ee4bc1ce85ef6`, `memory_resumed=true`, `marker_present=true`, `marker_sha256=2e5974c84387c490d7bc1df655409ed46a50c214180af0dbed97ff96826ba53c`, `boot_id=point_boot_id=b5635b35-eeb9-4e86-921c-5e3f561ede95`, `uptime_s=14964 >= point_uptime_s=14949`, `uptime_ok=true`, `proof_ok=true`, `teardown_ok=true`, `proof_fork_removed/disk_copies_removed/network_removed=true`, `network_fresh=true`, `network_members=1`, `public_port_count=0`, `egress=eth0=none`, `egress_probe_ok=true`, `fork_ms=170`, `disk_copy_ms=21`, `guest_ready_ms=1488`, `proof_ms=20405`, `guest_transport=ssh`.
- Ledger verify: `twin verify ... --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor` rc 0, `ok=true anchored=true externally_anchored=true manifest_checked=true`, entries 9, head `5c7167ada4f60eb2f4735a464304a4cbbf866815b59eb388b6d6964725af4911`, Merkle root `a918cdf6c0f96507b2190faec0055bc66a3a79c08575ae964d20527c94181bab`, key fp `6e547c31daa54d79`; offline `unshare -n` verify rc 0; `verify_reference.py` rc 0; independent `openssl ts -verify` `Verification: OK`.
- Anchor: Sectigo `https://timestamp.sectigo.com`, genTime `2026-12-30T14:35:06Z` (unix 1798641306), token sha256 `f3e0e457fd08e7e900b7764decdbafbcf0246a859676dc2838874df0f13c09ce` (6,636 B), policy `1.3.6.1.4.1.6449.2.1.1`, root sha256 `e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2`, query sha256 `4c6f94b3b25ccc5b59f1cad89d56d259667687ae7267b9f954dd9af0e709c49b`.
- Tamper + truncation: `tamper/ledger-tampered.jsonl` → rc 1 `payload_hash_mismatch` line 2; `tamper/ledger-truncated.jsonl` → rc 1 `tail_truncation` (8 entries vs checkpoint 9, missing seq 8).
- Cold-boot remediation: `pass=true`, probe differential ok (`beacon_present_app_200` → `beacon_absent_app_200`), original untouched, rollback ok, `yara_proof.proof_ok=true`, `boot_kind=cold`, `point_id=null`, `memory_backing=fresh_anonymous`, cold network fresh/members 1/ports 0/`created_with_point=false`, `create_request=["machine","create","dsk_b5348b8bb384abfecc1c","--name","twin-cold-1798641197","--kind","efi","--cpus","2","--memory","2048M","--block","seed=dsk_333d57f977a15ab79d06","--net","eth0=net_3ce9ba99f10a4c0e4a8b","--egress","eth0=none","--wait","--json"]`, `boot_id_changed=true` + `boot_id_changed_note`, cold probe `pid=none bin=no cron=no app=200`, YARA 4.6.0 0 hits/0 strings, YARA-X 1.25.0 0 hits, pslist rows > 0 with beacon rows 0, marker occurrences 0 in cold dump, `marker_zero=true`, hash match; acquisition `twin-memcap 1.0.0` `sha256 1507377d…`, coverage_ok true, witness fields `pre_marker_ok=true post_marker_absent=true point_in_time_ok=true`; fork `branch_token_unique=true sibling_discovery_ok=true`; analyze `findings.ground_truth_match=true banner_match=true yara 1/1 yara_x 1/1`; replay 1/1; contain egress all→none, curl blocked_timeout, dns nxdomain, health 200, restore egress all; cleanup `machines_left=2 networks_left=1 points_left=0` (6 disks).
- Note: `summary-fields.txt` prints `analyze_ground_truth_match=null` because the field lives at `.stages.analyze.findings.ground_truth_match` (`true`); it is not a failure.

### E — cold-boot clean-memory remediation top-up (N=20, final binary)

- Base point `pnt_3f219c79e2939e36ddf5` captured from `p1-victim` with the final binary; each trial forks a fresh fix copy, patches, rolls back, checks original untouched, stops the fix fork, cold-boots the patched disk with `vx machine create … --kind efi … --egress eth0=none` (no `--point`) on a fresh network, then AVML 0.22.0 dump + YARA 4.6.0 + YARA-X 1.25.0 + Vol3.
- 20/20 PASS (`cold_boot.csv`, `summary.json`): every trial rc 0, `probe_differential_ok`, `original_untouched`, `rollback_ok`, `yara_proof.proof_ok`, `boot_kind=cold`, `point_id=null`, `memory_backing=fresh_anonymous`, marker present in fix memory / 0 in cold dump (`marker_zero`), YARA 0/0, YARA-X 0/0, pslist beacon 0, hash match, `remediated_point_id` present, rules sha `76aa63d9…`.
- F-10 fields: `cold_boot.create_request` present and `--point`-free 20/20, `created_with_point=false` derived 20/20, `boot_id_changed_note` present 20/20, `network_fresh=true` derived from `network_created` 20/20; `cold_egress=eth0=none` 20/20.
- Stats: duration_s min 103 / median 110.5 / p95 115.05 / worst 116; marker_stop_ms median 4364; cold_disk_copy_ms median 19; cold_create_ms median 105.5; cold_guest_ready_ms median 12953; cold_probe_ms median 1604; cold_avml_wall_ms median 43256.5; cold_copyout_ms median 6207; cold_pslist_rows median 106; distinct cold dump sha256 = 20.
- Independent check on `cold-01.lime` (`independent-cold-01-check.txt`): sha256 `c07192a7…` matches `rem.json`; YARA 4.6.0 0 lines; YARA-X 1.25.0 no matches (rc 0).

### C.3 — original containment top-up (N=20, final binary)

- 20/20 PASS (`containment_matrix.csv`, `summary.json`): each trial egress-only (curl blocked_timeout, dns nxdomain, health 200, peers reachable both ways, C2 hits > 0), then `--isolate` unplug (`net_devices_before_unplug=1`, `net_devices_after_unplug=0`, phase running, isolate_ok true, local health 200 via EFI serial monitor, external/DNS fail, peers fail both ways), then `--restore` fresh network (egress all, curl allowed, DNS resolved, health 200), moved back to `p1-open`, restore network removed, beacon file hash + pid unchanged.
- Stats: duration_ms min 24082 / median 24297.5 / p95 24533.4 / worst 24579; flip_ms median 5.5 (5–7); unplug_ms median 5 (4–7); `net_devices_before_unplug` values `['1']`; `net_devices_after_unplug` values `['0']`; 0 leftover restore networks.

## Deviations and limitations

- **Linux test fix:** one test (`tests/rel.rs::acquire_witness_markers_pass_and_refuse_post_marker`) depended on the host lacking `~/bin/twin-memcap`; fixed hermetically in `fb45864` (tests-only). Item G on Linux is PASS at `fb45864`; release binary is from `6f259c1` source (unchanged by the test fix).
- **EFI-only fresh lab:** OCI ISF analysis / `vx machine exec` path not exercised here (LAB-V127 Item H case-7c N/A remains).
- **AVML cold-boot coverage:** AVML 0.22.0 elides zero blocks and emits no coverage manifest; full-zero coverage is proven for twin-memcap acquisitions (LAB-V127 Item B; D2 acquisitions here all `twin-memcap 1.0.0` 2,143,334,496 B).
- **Host state after top-up:** `p1-victim`/`p1-c2` running on `p1-open`, 6 baseline disks, 0 points (see cleanup in report).

## Reproduce

```bash
# on twin-a, from ~/v127-final (final source in ~/v127-final/twin-src, scripts in ~/v127-final/scripts)
bash scripts/run-incident.sh
bash scripts/run-cold-boot.sh
bash scripts/run-containment.sh
bash scripts/run-c1.sh
bash scripts/run-d2.sh
bash scripts/run-matched.sh
FINAL=$HOME/v127-final python3 scripts/agg_final.py all
```

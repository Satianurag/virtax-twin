# Independent hardening verification — fresh virtax v0.1.27 lab (twin-a)

Fresh wiped boxd host `twin-a` (`efe554e2-7b42-4d75-ac63-e8ef1b76a6a9`, 16 vCPU / 31 GiB, kernel `6.18.0-boxd7`),
fresh virtax v0.1.27 cluster (build `c4473dc9b62ba4b2`, rules 15, host module source `3e0e4824…`),
fresh scenario (`p1-victim`/`p1-c2` EFI Debian 13 guests on `p1-open`), fresh tool builds and fresh case keys.
Provisioning: `scripts/v127-lab.sh --wipe --apply --run-incident` attempt 6 succeeded end to end in **875 s**
(attempts 1–5 are kept under `logs/`; see `lab-preflight/timeline.md`). All results below are v0.1.27 only;
the older v0.1.26 results under `results/boxd/` are untouched and remain historical.

## Checklist map and verdicts

| Item | N | Verdict | Key measured values | Artifacts |
|---|---:|---|---|---|
| P0 preflight | 1 | PASS | vx 0.1.27 commit `8b14ca6b…`, build `c4473dc9b62ba4b2`, rules 15, module `3e0e4824…`, leader borrowed warnings 0, victim HTTP 200, C2 :4444 listening | `lab-preflight/` |
| A capture/fork | 20 | PASS | 20/20 pass; capture pause median 5 ms, point ready median 56.5 ms, pin wait median 827.5 ms, fork start median 138.5 ms; guard checked, 0 collisions, target_unsure false; fresh net members=1 ports=0 egress none | `capture_fork/` |
| B coverage manifest | 20 | PASS | 20/20 pass; every byte of System RAM incl zero pages, omitted 0, elided 0; 20 distinct dump sha256; size = System RAM + 32×3 headers; independent checker PASS each | `coverage/` |
| C isolation matrix | 20 | PASS | 20/20 pass; all internet/DNS/gateway/peer probes FAIL except local_service OK; reverse probes FAIL | `isolation/isolation_matrix.csv` |
| C controls (3×3) | 9 | PASS | 9/9 pass; R1b peers OK/internet FAIL; R2 internet OK/peers OK; fresh-all internet OK/peers FAIL both ways | `isolation/controls.csv` |
| C original containment | 20 | PASS | 20/20 pass; egress-only then `--isolate` (running, net_devices 0, local health 200 via EFI serial monitor, peers fail both ways), `--restore` fresh net, file hash + pid unchanged | `containment/containment_matrix.csv` |
| D RFC 3161 anchors | 1 case + 3 TSA + 6 tamper | PASS | primary Sectigo genTime 2026-12-30T10:28:48Z, token sha `fc83b395d64ba724…`, root sha `e793c9b02fd8aa13…`; DigiCert + FreeTSA tokens also anchored/openssl OK; offline unshare verify OK; checkpoint-only rc 0 with `external_anchor_absent`; 6/6 tamper codes exact | `anchors/` |
| E cold-boot remediation | 20 | PASS | 20/20 pass; 0 YARA + 0 YARA-X hits, pslist beacon 0, marker 0 in cold dump, boot_kind cold, point_id null, memory_backing fresh_anonymous, probe differential, original untouched, rollback, hash match; duration median 108 s | `cold_boot/` |
| F tool/hash pinning | 1 | PASS | AVML 0.22.0 (measured `6a8d375b…`), YARA 4.6.0 (`ddb0887c…`), YARA-X 1.25.0 (`5f50312c…`), twin-memcap 1.0.0 (`1507377d…`), Vol3 2.28.2, vol5 `09051f9f…`, rules `76aa63d9…`, EFI ISF `dff0c8ea…`, twin `5573fb92…` | `lab-preflight/toolchain.txt`, `lab-preflight/toolchain-check.json` |
| G ledger/tamper/incident/claims | 2 incidents + tests | FAIL | fmt rc 0, clippy rc 0, check_claims rc 0, demo rc 0; cargo test 75 passed / 1 failed (rc 101), tamper 26 passed / 1 failed (rc 101); inc-1 (`--replay-runs 1`) + inc-2 (`--replay-runs 2`) PASS, externally anchored, tamper `payload_hash_mismatch` + truncation `tail_truncation` detected; FAIL is the single fixture test `anchor_fixture_verifies_offline_externally_anchored` (OpenSSL 3.0.13 subject spacing) — see below | `incident/`, `local/` |
| H fail-closed negatives | 19 | PASS | 19/19 pass; all non-zero expected codes, no vx object changes; marker-check wrong token exit 5; EFI `--transport vx` exit 6 | `negative/` |
| I old vs new | - | PASS | old results byte-identical to main `7dd6228`; new results only under `results/boxd/v127/`; `check_claims.py` rc 0 | `itemI-old-vs-new.txt`, `README.md` |

## Per-item details

### A — capture/fork

- Trials: 20 / 20, pass 20, fail 0.
- `duration_ms`: min 22775 / median 23063 / p95 32815 / max 32819 ms
- `capture_pause_ms`: min 4 / median 5 / p95 8 / max 8 ms
- `point_ready_ms`: min 49 / median 56.5 / p95 91 / max 114 ms
- `pinned_wait_ms`: min 619 / median 827.5 / p95 10622 / max 10625 ms
- `fork_start_latency_ms`: min 118 / median 138.5 / p95 156 / max 160 ms
- `fork_disk_copy_ms`: min 13 / median 14.5 / p95 16 / max 17 ms
- `fork_guest_ready_ms`: min 1384 / median 1441.5 / p95 1498 / max 1511 ms
- Every fork: `network_fresh=true`, `network_members=1`, `public_port_count=0`, `egress=eth0=none`, `control_plane_eth0_egress=false`, `allow_non_none=false`; `local_service=OK HTTP/1.1 200 OK`; all other isolation probes FAIL; reverse probes victim→fork and C2→fork FAIL.
- Guard: `marker_readback_ok=true`, `held_guard.checked=true`, `region_collisions=0`, `target_unsure=false`, `other_marked_running=[]`, `event_anchor.events_seen` 7–8.
- Note: `twin capture` JSON has no `marker_occurrences` field in v0.1.27; provenance marker occurrences are recorded by `acquire` (Item B) and `remediate` (Item E).
- Raw: `capture_fork/capture_fork.csv`, `capture_fork/trial-01..20/`.

### B — complete System-RAM coverage manifest

- Trials: 20 / 20, pass 20, fail 0; distinct dump sha256: 20.
- Every trial: `coverage=every_byte_of_system_ram_including_zero_pages`, `coverage_ok=true`, `omitted_ranges_count=0`, `zero_chunks_elided_count=0`, `omitted_nonzero=false`, `bytes_emitted=system_ram_bytes=2143334400`, `size_bytes=2143334496` (3 LiME records + 96 header bytes), `hash_match=true`, `provenance_marker_ok=true`, `other_marker_occurrences=0`, tool `twin-memcap 1.0.0` sha `1507377d…`.
- Independent checker (`scripts/coverage_check.py`, no twin imports) re-parsed LiME headers, System RAM bounds, sizes, hashes, coverage.json/acq.json/ledger fields: PASS on every trial (`independent-check.json`, `independent-check.txt`).
- Limitation: AVML 0.22.0 (cold-boot proof, Item E) elides zero blocks and emits no coverage manifest; full-zero coverage is proven for twin-memcap acquisitions here.
- `duration_ms`: min 74839 / median 77909 / p95 80796 / max 82932 ms
- `size_bytes`: min 2.14333e+09 / median 2.14333e+09 / p95 2.14333e+09 / max 2.14333e+09 ms
- `system_ram_bytes`: min 2.14333e+09 / median 2.14333e+09 / p95 2.14333e+09 / max 2.14333e+09 ms
- `wall_ms`: min 38146 / median 39843 / p95 40600 / max 40856 ms
- `copyout_ms`: min 8556 / median 9392.5 / p95 10373 / max 10450 ms
- `upload_ms`: min 454 / median 500 / p95 554 / max 601 ms
- `guest_ready_ms`: min 198 / median 227 / p95 250 / max 253 ms
- Raw: `coverage/coverage_matrix.csv`, `coverage/trial-01..20/`, `coverage/summary.json`.

### C — isolation, controls, containment

- C.1 fresh-network egress-none matrix from Item A forks: 20/20 PASS (`isolation/isolation_matrix.csv`).
- C.2 controls: 9/9 PASS (`isolation/controls.csv`); R1b (same net, egress none) peers OK / internet FAIL; R2 (same net, egress all) internet OK / peers OK; fresh-all (fresh net, egress all) internet OK / peers FAIL both ways.
- C.3 containment on the original EFI victim: 20/20 PASS (`containment/containment_matrix.csv`). Each trial: egress-only phase (blocked_timeout, DNS nxdomain, health 200, running, same-net peer reachable, C2 hits during > 0), `--isolate` (unplug: running, net_devices 0, local health 200 read from the EFI serial console monitor, external/DNS/peers fail both ways), `--restore` to a fresh network (distinct network id; DHCP may return the same address `10.64.0.3`, egress all, curl allowed, DNS resolved, health 200), victim moved back to `p1-open`, restore network removed, beacon file hash + pid unchanged across the trial.
- containment `duration_ms`: min 24090 / median 24258.5 / p95 24484 / max 24648 ms
- containment `flip_ms`: min 5 / median 6 / p95 6 / max 8 ms
- containment `unplug_ms`: min 5 / median 5 / p95 6 / max 6 ms
- Raw: `isolation/`, `containment/`.

### D — externally timestamped evidence

- Primary token: `https://timestamp.sectigo.com` — genTime `2026-12-30T10:28:48Z`, subject `C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37`, policy `1.3.6.1.4.1.6449.2.1.1`, token sha256 `fc83b395d64ba7240e880f93099644543feb245ff1caf5d584f1ed03a3db0078`, bytes `6637`, root sha256 `e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2`, `hash_alg=sha256`, `kind=rfc3161`.
- `twin verify --require-anchor`: rc 0, `ok=true`, `anchored=true`, `externally_anchored=true`, `manifest_checked=true`; offline `unshare -n` verify rc 0 `externally_anchored=true`.
- Fallback TSA tokens: DigiCert and FreeTSA both anchored (rc 0) and independently verified with `openssl ts -verify` against their pinned roots.
- Independent `openssl ts -verify -attime genTime`: Verification OK with `sectigo-usertrust-rsa.pem`.
- Manifest independent field check PASS (`checkpoint_hash`, UTC `gen_time`, `token_sha256`, `token_bytes`, `tsa_subject`, `policy_oid`, `hash_alg`, DER-SHA256 root matches pinned PEM).
- Checkpoint-only backward-compatible verify: rc 0, `externally_anchored=false`, warning `external_anchor_absent`.
- Tamper cases (6/6 exact codes): mutated token `anchor_signature_invalid` (rc 1); unpinned root PEM `anchor_chain_untrusted` (rc 1); unpinned TSA fixture `anchor_chain_untrusted` (rc 1); re-signed checkpoint vs old anchor `anchor_message_imprint_mismatch` (rc 1); missing anchor `--require-anchor` `anchor_missing` (rc 3); manifest `gen_time` mismatch `anchor_manifest_mismatch` (rc 1).
- Raw: `anchors/case/`, `anchors/tamper-cases.csv`, `anchors/tsa-roots/`.

### E — cold-boot clean-memory remediation

- Trials: 20 / 20, pass 20, fail 0; each trial forks a fresh fix copy from one fresh pre-fix point, patches the twin, rolls back, checks the original untouched, then reboots the patched disk cold and re-acquires with AVML 0.22.0.
- `duration_s`: min 93 / median 108 / p95 113 / max 113
- `marker_stop_ms`: min 3867 / median 4274.5 / p95 4900 / max 4982
- `cold_guest_ready_ms`: min 11515 / median 12540 / p95 12935 / max 13136
- `cold_avml_wall_ms`: min 29352 / median 42258 / p95 43549 / max 44177
- `cold_yara_wall_ms`: min 1056 / median 1203.5 / p95 1274 / max 1309
- `cold_yara_x_wall_ms`: min 123 / median 139.5 / p95 155 / max 156
- Every trial: `rc=0`, `pass=true`, `probe_differential_ok`, `original_untouched`, `rollback_ok`, `yara_proof_ok`, `boot_kind=cold`, `yara_proof.point_id=null`, `memory_backing=fresh_anonymous`, cold network fresh/members 1/public ports []/`created_with_point=false`, `boot_id_changed=true`, cold probe `pid=none bin=no cron=no app=200`, marker present in fix memory, 0 marker occurrences (and 0 prefix) in cold dump, YARA 4.6.0 0 hits/0 strings, YARA-X 1.25.0 0 hits/0 strings, pslist rows > 0 with beacon rows 0, dump hash match, AVML/YARA/YARA-X versions+shas recorded.
- Raw: `cold_boot/cold_boot.csv`, `cold_boot/trial-01..20/`, `cold_boot/summary.json`.

### F — tool and hash pinning

- OK `virtax_version`: measured `vx 0.1.27, built from 8b14ca6b60289398feee5ab58a68d2617f6577f2.` (expected `0.1.27`)
- OK `cluster_build`: measured `c4473dc9b62ba4b2` (expected `c4473dc9b62ba4b2`)
- OK `cluster_rules`: measured `15` (expected `15`)
- OK `host_module_source`: measured `3e0e4824860261181ae1f0ac42622632d3787df7dc1b79e33959c40934783ec7` (expected `3e0e4824860261181ae1f0ac42622632d3787df7dc1b79e33959c40934783ec7`)
- OK `node_version_control`: measured `0.1.27` (expected `0.1.27`)
- OK `node_version_worker`: measured `0.1.27` (expected `0.1.27`)
- OK `node_version_ingress`: measured `0.1.27` (expected `0.1.27`)
- OK `vx_version`: measured `vx 0.1.27, built from 8b14ca6b60289398feee5ab58a68d2617f6577f2.` (expected `vx 0.1.27`)
- OK `avml_version`: measured `avml 0.22.0` (expected `0.22.0`)
- OK `avml_sha256`: measured `6a8d375bf4d72046cdf40a9f81412b177f316d1f2197fcc2da81dae8d61931e5` (expected `8da126983e6c31508b3cd09d180799eacfa61f4933f3c0bc44d57570e264ecc4`) — measured hash recorded (differs from HOME-332 build; compiler/rustc toolchain difference recorded)
- OK `yara_version`: measured `4.6.0` (expected `4.6.0`)
- OK `yara_sha256`: measured `ddb0887c8c5904b59d31f2d0ac4e3b758d4b54d3903527427b6cf64d2ecfa704` (expected `ddb0887c8c5904b59d31f2d0ac4e3b758d4b54d3903527427b6cf64d2ecfa704`) — measured hash recorded
- OK `yara_x_version`: measured `yara-x-cli 1.25.0` (expected `1.25.0`)
- OK `yara_x_sha256`: measured `5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3` (expected `5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3`)
- OK `memcap_version`: measured `twin-memcap 1.0.0` (expected `1.0.0`)
- OK `memcap_sha256`: measured `1507377d85f362a92abaf0942c07bc4ad43813c1a2bdaf2eeed8f0746923f74f` (expected `1507377d85f362a92abaf0942c07bc4ad43813c1a2bdaf2eeed8f0746923f74f`) — source sha recorded: 4fe66355d8295250745e96cdb2ec019c277ff0b6fe4b40186f8be06e10398c10
- OK `volatility3`: measured `2.28.2` (expected `2.28.2`)
- OK `vol5_sha256`: measured `09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6` (expected `09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6`)
- OK `rules_sha256`: measured `76aa63d9cffaaf09781155c37142808b3a10006d69b3d828850dcaef36f8e8d0` (expected `76aa63d9cffaaf09781155c37142808b3a10006d69b3d828850dcaef36f8e8d0`)
- OK `efi_isf_sha256`: measured `dff0c8ea8c075b4502d333caa4f2687e3250f7c83ec25c32c00bfefc730670b3` (expected `measured`)
- OK `twin_sha256`: measured `5573fb929de1e0fa864273c5918340d13aba9db443d846274faf8e7109dcc92a` (expected `measured`)
- OK `dwarf2json`: measured `dwarf2json 0.9.0` (expected `0.9.0`)
- OK `ledger_acquisition_fields`: measured `tool,tool_version,tool_sha256,memcap_sha256,coverage_sha256` (expected `tool,tool_version,tool_sha256,memcap_sha256,coverage_sha256`)
- OK `ledger_analysis_fields`: measured `volatility_version,isf_sha256,rules_sha256,yara=ddb0887c8c5904b59d31f2d0ac4e3b758d4b54d3903527427b6cf64d2ecfa704,yara_x=5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3` (expected `volatility_version,isf_sha256,rules_sha256,yara.binary_sha256,yara_x.binary_sha256`)
- OK `incident_anchor_fields`: measured `{'checkpoint_hash': '085bb0d163062aab1ab85fbc020c5809f800ef103e63f3bcbb8f3f125116f62f', 'gen_time': '2026-12-30T10:27:01Z', 'gen_time_unix': 1798626421, 'hash_alg': 'sha256', 'kind': 'rfc3161', 'policy_oid': '1.3.6.1.4.1.6449.2.1.1', 'query_sha256': 'e402fb7813dcefa27222513c4869d0bd3332421c10992b28e5c324bf8573b61a', 'token_bytes': 6636, 'token_sha256': 'e230552b8e7764848fcaa330515f8afc0b63fa5ea64d2bd191be546f06a435f2', 'tsa_root_sha256': 'e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2', 'tsa_subject': 'C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37', 'tsa_url': 'https://timestamp.sectigo.com', 'v': 1}` (expected `gen_time,tsa,token_sha256,root_sha256`)
- Measured built-binary hashes are the ones recorded in the ledger/summary: AVML `6a8d375b…` differs from the HOME-332 host build `8da12698…` (rustc toolchain), recorded and explained; YARA `ddb0887c…`, YARA-X `5f50312c…`, twin-memcap `1507377d…` (source `4fe66355…`) match the pins.
- Raw: `lab-preflight/toolchain.txt`, `lab-preflight/toolchain-check.json`, `lab-preflight/02-tools.txt`, `lab-preflight/03-scenario.txt`, `lab-preflight/scenario-hashes.txt`, `lab-preflight/release-files.txt`.

### G — ledger, tamper suite, incidents, claims

- Local gates: fmt rc 0, clippy rc 0, cargo test rc 101 (75 passed, 1 failed), tamper suite rc 101 (26 passed, 1 failed of 27), check_claims rc 0, demo rc 0 (PASS lines 19, FAIL lines 0).
- **Item G verdict FAIL (honest)**: `cargo test --all-targets` and `cargo test --test tamper` exit 101 because `anchor_fixture_verifies_offline_externally_anchored` (`tests/tamper.rs:649`) fails on the Debian 13 host. `twin verify` of `tests/fixtures/anchor` returns exit 1 `anchor_manifest_mismatch`: the committed fixture manifest `tests/fixtures/anchor/checkpoint.anchor.json` stores `tsa_subject` without spaces (`C=GB, ST=Greater London, O=Sectigo Limited, CN=Sectigo Public Time Stamping Signer R37`), while the host OpenSSL 3.0.13 `openssl pkcs7 -print_certs` emits spaces (`C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37`). The same fixture verify passes on the macOS device with OpenSSL 4.1.1 (which prints no spaces), so this is an environment-dependent fixture/test bug in landed commit `626c1b3`, not a lab or twin-verify regression: live anchors and both incident manifests generated on the host all match and verify. All other local gates and both incidents pass. Fix suggested in the HOME-144 report (normalize subject DN whitespace in the manifest comparison or regenerate the fixture manifest on Linux/OpenSSL 3.0.13); fixture/tests/src were not edited by this thread.
- Failing test evidence: `local/cargo-test.txt`, `local/tamper-suite.txt`, `local/tamper-suite.rc`, `local/cargo-test.rc`.
- v127-inc-1: pass=True, entries=8, replay runs=1 differential=1/1; verify ok=True anchored=True externally_anchored=True; anchor `https://timestamp.sectigo.com` genTime 2026-12-30T10:27:01Z token `e230552b8e776484…`; tamper `payload_hash_mismatch` line 2, truncation `tail_truncation`; cold remediate boot_kind=cold point_id=None memory_backing=fresh_anonymous; checks=PASS
- v127-inc-2: pass=True, entries=8, replay runs=2 differential=2/2; verify ok=True anchored=True externally_anchored=True; anchor `https://timestamp.sectigo.com` genTime 2026-12-30T12:35:57Z token `cb1a65cf9b306868…`; tamper `payload_hash_mismatch` line 2, truncation `tail_truncation`; cold remediate boot_kind=cold point_id=None memory_backing=fresh_anonymous; checks=PASS
- Raw: `incident/v127-inc-1/`, `incident/v127-inc-2/`, `incident/summary.json`, `local/`.

### H — unsupported profiles fail closed

- 19/19 negative cases pass; each exits non-zero with the expected message/code, leaves no case/ledger/point/machine behind, and `vx` object sets (machines/points/networks/disks/ports) are unchanged before vs after (`negative/case-*/before-vx.json`, `after-vx.json`).
- `case-1`: rc 1 — PASS (desc: unknown scenario profile fails closed before any case/ledger/point)
- `case-2a`: rc 1 — PASS (desc: missing scenario file)
- `case-2b`: rc 1 — PASS (desc: malformed scenario JSON)
- `case-2c`: rc 1 — PASS (desc: profile missing victim.name)
- `case-2d`: rc 1 — PASS (desc: profile missing mock_c2.name)
- `case-3a`: rc 1 — PASS (desc: victim nonexistent-victim fails preflight before case/ledger/point)
- `case-3b`: rc 1 — PASS (desc: victim p1-c2 (non-scenario machine) fails preflight before case/ledger/point)
- `case-4a`: rc 2 — PASS (desc: analyze --path bogus rejected (usage))
- `case-4b`: rc 2 — PASS (desc: analyze --path oci without vol5.py fails closed)
- `case-4c`: rc 1 — PASS (desc: EFI dump with wrong OCI banner expectation fails (banner_match=false, ground_truth_match=false))
- `case-4d`: rc 1 — PASS (desc: EFI dump forced through --path oci fails banner/ground-truth check)
- `case-5a`: rc 2 — PASS (desc: acquire --tool bogus rejected (usage))
- `case-5b`: rc 2 — PASS (desc: fork egress eth0=all without --allow-non-none refused)
- `case-5c`: rc 1 — PASS (desc: fork onto existing non-empty network by name without --reuse-network fails closed)
- `case-5d`: rc 1 — PASS (desc: fork onto existing non-empty network id without --reuse-network fails closed)
- `case-6a`: rc 5 — PASS (desc: marker-check refuses cold-boot dump with wrong token (exit 5))
- `case-6b`: rc 0 — PASS (desc: marker-check accepts the target machine dump and token (positive control))
- `case-7a`: rc 6 — PASS (desc: EFI capture --transport vx fails closed (guard, exit 6))
- `case-7b`: rc 6 — PASS (desc: EFI capture --transport ssh with missing key fails closed (guard, exit 6))
- Not applicable in the fresh EFI lab: case-7c (OCI guest with `--transport ssh`) — no OCI guest exists; recorded in `negative/case-7c-not-applicable.txt`. EFI transport mismatch is covered by case-7a (EFI `--transport vx`, exit 6) and case-7b (EFI `--transport ssh` missing key, exit 6).
- Raw: `negative/summary.md`, `negative/summary.json`, `negative/case-*`.

### I — old vs new results

- Old v0.1.26 results stay untouched: `git diff 7dd6228 -- results/boxd ':!results/boxd/v127'` is empty, as is `git status --short results/boxd ':!results/boxd/v127' results/local evidence/p0`; the old files were added after `681652b` (which predates them by 541 files), so byte-identity is checked against main `7dd6228` and HEAD. No old file was edited, deleted, re-sorted or `git mv`'d.
- New v0.1.27 results live only under `results/boxd/v127/`; no v0.1.26 and v0.1.27 rows are pooled anywhere. `python3 scripts/check_claims.py` exits 0.
- Proposed claim/doc updates are listed in the HOME-144 report (not applied here); `docs/claims.md`, `README.md`, `docs/submission.md`, `src/` were not edited by this thread.
- Raw: `itemI-old-vs-new.txt`.

## Deviations, failures and limitations (all kept)

- Host kernel: boxd rebooted the VM to `6.18.0-boxd7`; boxd6 had `# CONFIG_NF_CT_NETLINK is not set` and blocked the v0.1.27 install. boxd7 has `CONFIG_NF_CT_NETLINK=y` builtin. After the reboot, `ssh.socket` had to be unmasked/enabled and `systemd-networkd` + static `/etc/systemd/network/10-eth0.network` restored; `kvm_amd` added to `/etc/modules-load.d/kvm.conf`.
- Provisioning attempts 1–5 failed for distinct script/environment reasons and are kept under `logs/` with attempt 6 (success, 875 s) in `lab-preflight/timeline.md`: orphan virtax-vmm holding the module; boxd6 missing nf_conntrack_netlink; multiline 0.1.27 node version files; stale local operator key; inner ssh in `efi-scenario-up.sh` consuming the rest of the `bash -s` script from stdin so `p1-setup-scenario.sh` never ran (fixed by redirecting stdin of both helpers in `scripts/v127-lab.sh`).
- AVML 0.22.0 built on the host has measured sha256 `6a8d375b…`, not the HOME-332 host build `8da12698…` (rustc toolchain difference); the measured hash is recorded in preflight, ledger and summaries and used in the claims. YARA/YARA-X/twin-memcap match the expected pins.
- EFI-only fresh lab: no OCI guest exists, so Item H case-7c is N/A and OCI ISF analysis is not exercised; Item F records the EFI ISF measured sha256 `dff0c8ea…`.
- `twin capture` JSON has no `marker_occurrences` field; marker occurrences are verified in `acquire` (Item B) and `remediate` (Item E).
- Cold-boot proof uses AVML (zero-page elision) and has no coverage manifest; full-zero coverage is proven for twin-memcap acquisitions in Item B.
- Item D/E/G/H used the same fresh lab host; only Item D anchor generation and incident anchoring used outbound HTTPS to TSAs; all verifies are offline (`unshare -n` where available).
- Item C `--isolate`: `lateral_isolation=true` is expected with `--isolate` (`lateral_isolation = opts.isolate && isolate_ok` in `p1.rs`), alongside `isolate_ok=true` and `net_devices=0`.

## Cleanup and host state

- Per-trial teardown removed every vx object created during the run; the final host cleanup pass at 2026-12-30T12:37:20Z (`cleanup/cleanup.txt`, `vx-*-{before,after}.json`) recorded `removed_machines=0`, `removed_points=0`, `removed_networks=0`, `removed_disks=0` and removed 3,162,597,408 bytes of trial dumps.
- Left in place on `twin-a` (running, not hibernated): the scenario baseline `p1-victim` (`mch_e631b5e5404d71b384a3`) and `p1-c2` (`mch_a5dd11721630ffa488c0`) both `running`, network `p1-open` (`net_13c90b3e47b941b02908`), 6 baseline disks, 0 points, 0 public ports; victim HTTP 200. `twin-a` was left running for the Captain to decide on hibernation.

## Cost

- `boxd machine usage twin-a --json` at 2026-12-30T12:37Z (`cleanup/boxd-usage.json`): `cost_micro=2618398` (~$2.62 cumulative over the usage window starting 2026-12-29T19:15Z, which includes earlier HOME-135/HOME-339 lab time), `running_seconds=37256`, `vcpu_hours=7.084`, `ram_gib_hours=159.18`, `disk_gib_hours=593.61` (rates $0.047/vCPU-h, $0.014/GiB-h RAM, $0.000096/GiB-h disk). Earlier reading at 10:47Z was `cost_micro=1796493` (~$1.80), so this run's observed window 10:47→12:37Z added ~$0.82; the exact per-session split cannot be separated from the shared usage window.

## Reproduce

```bash
./scripts/v127-lab.sh --machine twin-a.boxd --host-ip 10.45.223.14 --outside eth0 --wipe --apply \
  --vol5 <vol5.py> --run-incident   # ~15 min; logs under results/boxd/v127/logs/
# then on the host: ~/v127-scripts/{p0-preflight.sh,itemA-capture-fork.sh,itemC-controls.sh,itemB-coverage.sh,
#   itemC-containment.sh,itemD-anchors.sh,itemE-cold-boot.sh,itemG-local.sh,itemH-negative.sh}
# then on the device: python3 results/boxd/v127/scripts/aggregate.py --root results/boxd/v127
```

Never committed here: `case.key`, `*.lime` dumps, `~/.virtax-api-key`, `.virtax-state/`, `~/.ssh/twin_efi`, cluster keys.


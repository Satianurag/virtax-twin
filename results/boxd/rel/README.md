# LAB-C1 / LAB-D2 lab run on the fresh virtax v0.1.27 lab (twin-a) — final binary (HOME-348 / HOME-157)

Final binary = origin/main `6f259c1` + tests-only `fb45864` + `scripts/lab-rel.sh` cold-arm
app-readiness retry `feec85f` (branch `swarm/v127-final`), built on twin-a (Linux
`6.18.0-boxd7`, OpenSSL 3.0.13, rustc 1.101.0), sha256
`1c542531aacc1d83a568019505954857371246d8983d82691bc5e27844bf72cc`. Fresh 0.1.27 EFI lab
(`p1-victim`, `p1-c2` on `p1-open`), `vx 0.1.27` commit `8b14ca6b…`, cluster build
`c4473dc9b62ba4b2`, rules 15, leader borrowed warnings 0. EFI-only lab (no OCI guest).

## Verdicts

| Lab | N | Verdict | Key measured values | Artifacts |
|---|---:|---|---|---|
| LAB-C1 point restore proof | 10 | **PASS** | 10/10 `memory_resumed=true`, `cold_fallback=false`, `cold_fallback_authorized=false`, `marker_present=true`; `marker_sha256=07c4681e…` == capture marker (10/10); `boot_id=point_boot_id=b5635b35-…` == capture boot_id, `uptime_ok=true` (10/10); teardown `proof_fork_removed && disk_copies_removed && network_removed` 10/10; `proof_ok/teardown_ok` 10/10; `network_fresh=true`, members 1, ports 0, `egress=eth0=none`, `egress_probe_ok=true` 10/10; ledger 12 entries (case.open + point.captured + 10 point.proof) verifies **anchored** rc 0 (`externally_anchored=true`, `manifest_checked=true`, Sectigo genTime `2026-12-30T15:46:23Z`, token `65688e29…`); fork_ms median 159 (151–173), proof_ms median 22003 (21911–22129) | `point_proof.csv`, `c1_point_proof.csv`, `run-20261230T154231Z/`, `c1-*.json`, `c1-case/` |
| LAB-C1 live negatives | 4 | **PASS** | wrong marker in state vs ledger `point.captured` → exit **6** (`refusing proof`), ledger unchanged (12→12 entries, no `point.proof`); existing network `p1-open` → exit **2**; `fork` without valid `point.proof` (no `--allow-cold-fallback`) → exit **6** before creating resources; `acquire` into a ledger without `point.proof` → exit **6**, **0 acquisition entries**; `fork --allow-cold-fallback` without proof → exit 0 and seals a `proof_skipped_by_flag` `point.proof` entry | `negatives/` |
| LAB-D2 witness markers | 20 | **PASS** | 20/20 trials: capture_rc 0, proof_rc 0, fork_rc 0, acquire_rc 0; `pre_marker_ok=true` 20/20, `post_marker_absent=true` 20/20, `point_in_time_ok=true` 20/20; `pre_marker_occurrences` 4–9 (≥1), `post_marker_occurrences=0` 20/20, `other_marker_occurrences=0` 20/20; witness sha256 in acquire == capture 20/20; `marker_fstype=tmpfs` 20/20; `branch_token_unique=true` 20/20, `branch_token_found_in_fork=true`/`in_original=false` 20/20, `sibling_discovery_ok=true` 20/20; 20 distinct capture markers; acquisition `twin-memcap 1.0.0` full-zero 2,143,334,496 B 20/20, coverage_ok/hash_match 20/20; ledger 81 entries (case.open + 20×(point.captured, point.proof, fork.created, acquisition)) verifies **anchored** rc 0 (genTime `2026-12-30T16:52:56Z`, token `1dae8303…`) | `d2_witness.csv`, `d2-run.log`, `d2-*.json`, `d2-case/` |
| LAB-D2 matched fork vs cold | 20 + 20 | **PASS** | 40 rows: fork arm 20/20 ok, cold arm 20/20 ok (HTTP 200 app probe); fork `ready_ms` min 1644 / median 1675 / p95 1730.2 / worst 1734, `app_http_ms` median 266 (233–342); cold `ready_ms` min 11394 / median 11742.5 / p95 11839.25 / worst 11844, `app_http_ms` median 331.5 (230–571); cold app readiness retry after guest ready: median ~1.9 s (2–4 attempts). Cold arm is a **boot-time baseline only** (fresh anonymous memory; different app state; not a service-level comparison) | `fork_vs_cold.csv`, `matched-run.log`, `run-20261230T171914Z/`, `matched-case/` |
| Matched first attempt (kept) | 2 pairs | **FAIL (kept, fixed)** | cold trials 1–2 `ok=false` (`ready_ms` 12328/12336, `app_http_ms` 354/300): probe ran ~1–2 s after SSH readiness on a cold-booted EFI guest, before apache2/mariadb answered 200; aborted after trial 3 fork. Fixed in `scripts/lab-rel.sh` `feec85f` (retry app probe until HTTP 200 within `COLD_APP_TIMEOUT_S`, default 120 s; wait/attempts logged); re-run above passes 40/40. Raw kept in `run-20261230T171507Z-aborted-probe-race/` | `run-20261230T171507Z-aborted-probe-race/` |

## LAB-C1 details

- Case `~/cases/v127f-lab-c1` (`c1-case/`): point `pnt_396ede0f514a62639ae8` captured from `p1-victim` (marker `07c4681e…`, `marker_fstype=tmpfs`, `pre_marker_planted=true`, `post_marker_planted=true`, boot_id `b5635b35-…`, uptime 19350 s). 10 fresh proof networks `rel-proof-iso-<TS>-1..10`; every proof tears its fork, disk copies and network down before sealing (`teardown_ok=true`), `guest_transport=ssh`.
- Ledger: 12 entries; checkpoint + RFC 3161 anchor (`c1-checkpoint.json`, `c1-anchor.json`, `c1-verify-anchored.json` rc 0, `c1-verify-reference.json` rc 0); head/root/key fp in `c1-verify-anchored.json`; anchor root sha `e793c9b0…`.
- Live negatives (`negatives/`): see table; `negatives/no-proof-case/` holds the fresh case (capture, fork refusal, authorized fork `proof_skipped_by_flag`, acquire refusal `acquire_entries=0`).
- Forced live cold-boot negative (rel-notes §6.2 a): **not forceable on stock v0.1.27** — `vx machine create --point` resumes the point (or fails), there is no cold-boot flag and no fault injection on the lab. The cold-fallback refusal/authorization branch is covered by the passing mock tests on Linux: `tests/rel.rs::point_proof_cold_fallback_refused_without_flag_then_authorized`, `tests/rel.rs::point_proof_wrong_marker_fails_even_with_flag`, `src/stages.rs::point_proof_cold_fallback_refused_without_flag_and_authorized_with_flag` (121/121 cargo test on twin-a, see `../v127/final/local/`). This live negative is recorded as **inconclusive/not forceable**, not as a live pass.

## LAB-D2 witness markers details

- 20 sequential trials in `~/cases/v127f-lab-d2` (`d2-case/`): each captures a fresh point from `p1-victim` (new provenance marker + pre/post witness markers), `twin point-proof` (fresh network), `twin fork --egress eth0=none` (fresh network), `twin acquire --tool auto` (twin-memcap 1.0.0 full-zero, 2,143,334,496 B, coverage_ok, hash match), then checks `pre_marker_ok`, `post_marker_absent`, `point_in_time_ok`, branch-token uniqueness; per-trial cleanup removes fork, disk copies, network and point (no dumps kept).
- Measured per-trial stats: capture pause min 6 / median 7 / max 8 ms; point ready min 78 / median 91 / max 122 ms; pinned wait min 627 / median 5033.5 / max 8816 ms; proof fork min 172 / median 191 / max 223 ms; proof stage min 20828 / median 23023 / max 24413 ms; fork start latency min 163 / median 183.5 / max 211 ms; fork guest ready min 1436 / median 1465.5 / max 1528 ms; acquire wall min 40261 / median 40807.5 / max 43254 ms; copyout min 8559 / median 9780 / max 10997 ms; upload min 444 / median 483.5 / max 529 ms.
- Witness occurrence counts: `pre_marker_occurrences` {4: 8, 5: 5, 6: 5, 7: 1, 9: 1}; `post_marker_occurrences` 0 (20/20); `other_marker_occurrences` 0 (20/20); `marker_occurrences` (provenance target token) 4–7; `marker_fstype=tmpfs` 20/20; `branch_token_unique=true` 20/20 with `siblings_checked=0`.
- Ledger: 81 entries, anchored verify rc 0 (`d2-verify-anchored.json`, `d2-checkpoint.json`, `d2-anchor.json`), `externally_anchored=true`, `manifest_checked=true`.

## Matched baseline details

- Runner: `scripts/lab-rel.sh --mode matched --n 20` (fixed `feec85f`, copy in `scripts/lab-rel.sh`), case `~/cases/v127f-lab-matched` (`matched-case/`), point `pnt_e03b71e7b5ae53c60e2a` captured once + one `twin point-proof` before the trials (bootstrap in `ensure_proof`).
- Per trial: fork arm `twin fork --point … --network rel-iso-fork-… --egress eth0=none --probe-port 8080 --probe-path /login.php`; cold arm `vx network create` + `vx disk copy` (point boot + seed disks) + `vx machine create <copy> --kind efi --cpus 2 --memory 2048M --block seed=… --net eth0=<fresh> --egress eth0=none --wait` (no `--point`), guest SSH ready poll, then in-guest HTTP GET `127.0.0.1:8080/login.php` (retried until 200 up to `COLD_APP_TIMEOUT_S=120` s; wait/attempts logged). Cleanup removes machine, disk copies, network each trial.
- Results (`fork_vs_cold.csv`, `run-20261230T171914Z/fork_vs_cold_summary.json`):
  - fork: n 20, ok 20, ready_ms min 1644 / median 1675 / p95 1730.2 / worst 1734; app_http_ms min 233 / median 266 / p95 293.55 / worst 342.
  - cold: n 20, ok 20, ready_ms min 11394 / median 11742.5 / p95 11839.25 / worst 11844; app_http_ms min 230 / median 331.5 / p95 545.35 / worst 571; app wait after guest ready 1166–2674 ms (2–4 attempts).
  - `ready_ms` = disk copy + machine create + guest ready (as documented in `lab-rel.sh`); `app_http_ms` is the successful in-guest probe; cold boot is a boot-time baseline only (never a service-level "N× faster" claim).
- First attempt (`run-20261230T171507Z-aborted-probe-race/`): fork trials 1–3 ok, cold trials 1–2 `ok=false` (probe raced guest app startup); the run was stopped after trial 3's fork arm and the script fixed; the failed raw JSON/log are kept.

## Artifacts

- `point_proof.csv` — lab-rel.sh LAB-C1 CSV (12 columns); `c1_point_proof.csv` — aggregated per-trial with capture-marker/boot match and pass flag.
- `c1-run.log`, `c1-*.json/.rc`, `c1-case/` (ledger, state, checkpoint, anchor, proof.json, rel.point; no key).
- `run-20261230T154231Z/` — C1 raw: capture.json, proof-1..10.json (stdout payloads), proof-1..10.proof.json (stage proof.json copies), proof-1..10.err, run.log.
- `negatives/` — wrong-marker, existing-net, no-proof-case (capture/fork/acquire refusals, authorized-fork entry, ledger copies; no keys).
- `d2_witness.csv`, `d2-run.log`, `d2-*.json/.rc`, `d2-case/` (ledger 81 entries, state, checkpoints/anchor, trial-01..20 raw capture/proof/fork/acquire JSON + rc/err; no keys/dumps).
- `fork_vs_cold.csv` (40 rows), `matched-run.log`, `matched-run-dir.txt`, `run-20261230T171914Z/` (point.json, fork-N.json, cold-N.json, .err, fork_vs_cold_summary.json, run.log), `matched-case/` (ledger, state, rel.point, proof.json; no key), `run-20261230T171507Z-aborted-probe-race/` (kept failure).
- `rel_summary.json` (machine aggregate), `scripts/` (`lab-rel.sh` fixed, `agg_final.py`, run scripts in `../v127/final/scripts/`).

## Deviations / limitations

- EFI-only fresh lab: OCI `vx machine exec` path not exercised (EFI guest control is SSH; all `guest_transport=ssh`).
- Live forced cold-boot refusal is not forceable on stock v0.1.27 (see LAB-C1); mock-covered by 121/121 passing tests.
- Matched cold arm needs the app-readiness retry fixed in `feec85f`; first attempt failures kept.
- Cold arm is a boot-time baseline only (fresh anonymous memory, different app state).

## Reproduce

```bash
# on twin-a, from ~/v127-final (final tree ~/v127-final/twin-src, scripts ~/v127-final/scripts)
bash scripts/run-c1.sh
bash scripts/run-d2.sh
bash scripts/run-matched.sh
FINAL=$HOME/v127-final python3 scripts/agg_final.py rel
```

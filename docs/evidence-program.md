# Evidence program

The Tier-1 evidence bar (HOME-116 `bar.md` §3–§4, HOME-122 P0-7): repeated measured runs, raw logs
committed, public CI, one-command repro, a real failure injection, and a ≤3:00 video of a real run.
This file defines every artifact and its columns, and marks what is **real today** versus
`TODO(evidence)`. A first full P0 run (N=1) ran on boxd machine `twin-a` on 2026-12-29 (controlled
scenario; raw bundle in `evidence/p0/`); repeated trials (N≥100 / N≥20) and the replay/containment/
remediation stages remain `TODO(evidence)`.

**Rule:** no number enters README/docs/video without N, host, CPU steal, and a link to a committed
artifact. Unmeasured values stay `TODO(evidence)`. Vendor figures (virtax capture 0.118 s, start from
a point 0.087 s on their hardware) are cited as *virtax's published figures*, never as ours.

## 1. Status at a glance

| # | Requirement | Target | Status | Artifact |
|---:|---|---|---|---|
| E1 | Capture pause + point-ready + fork-to-running trials on boxd | N ≥ 100 | **N=1 measured** on twin-a (1 capture + 3 forks incl. controls; 5 / 1374 / 127·126·90 ms; steal 0.02%); N≥100 `TODO(evidence)` | `results/boxd/capture_fork.csv`, `evidence/p0/` |
| E2 | In-fork acquisition + hash + copy-out + marker check | N ≥ 20 | **N=1 measured** on twin-a (1/1: AVML 0.21.0, 2,147,086,368 B, in==out sha256, marker 43×, other 0); N≥20 `TODO(evidence)` | `results/boxd/acquisition.csv`, `results/boxd/controls.log`, `evidence/p0/` |
| E3 | Volatility 3 + YARA analysis matches ground truth | N ≥ 20 | **N=1 measured** on twin-a (1/1 ground truth; Vol3 2.28.2 OCI LA57; ISF/rules hashes; analyst host = twin-a); EFI stock path also 1/1; N≥20 `TODO(evidence)` | `results/boxd/analysis.csv`, `evidence/p0/analysis/`, `evidence/p0/efi-analyze-result.json` |
| E4 | Branching replay differential (R1 vs R2 vs R1b) | N ≥ 20 | `TODO(evidence)` | `results/boxd/replay.csv` |
| E5 | Containment checks (outbound cut, DNS, original health, same-network peer) | N ≥ 20 | `TODO(evidence)` | `results/boxd/containment.csv` |
| E6 | Remediation proof (probe patched fails / unpatched passes / original untouched) | N ≥ 20 | `TODO(evidence)` | `results/boxd/remediation.csv` |
| E7 | Ledger tamper suite | 21 cases | **DONE — 21/21 pass** | `tests/tamper.rs`, `results/local/tamper-suite.txt` |
| E8 | Clean-shell ledger + tamper demo | 19 checks | **DONE — 19/19 pass** | `scripts/demo.sh`, `results/local/demo-run.txt` |
| E9 | Independent Python reference verifier cross-check | clean + edited + truncated | **DONE** | `scripts/verify_reference.py`, `tests/ledger_roundtrip.rs` |
| E10 | Failure injection ≥ 1 real fault with recovery | ≥ 1 | `TODO(evidence)` | `results/boxd/failure_injection.log` |
| E11 | Raw logs/CSVs committed under `results/` | — | local logs **DONE**; boxd N=1 logs **DONE** (`results/boxd/`, `evidence/p0/`); repeated-trial logs `TODO(evidence)` | `results/local/`, `results/boxd/`, `evidence/p0/` |
| E12 | Public CI green (fmt, clippy, test, tamper suite, demo, local bench) | — | workflow committed; run URL `TODO(evidence)` until pushed | `.github/workflows/ci.yml` |
| E13 | `make bench` (local microbench real; boxd bench pending) | — | local **DONE**; boxd `TODO(evidence)` | `scripts/bench.sh`, `results/local/ledger-bench.txt` |
| E14 | One-command clean-shell repro on the boxd machine | 1 command | ledger demo **DONE**; P0 quickstart **DONE** on twin-a (`scripts/p0-quickstart.sh`, N=1 run log committed); fresh-host rerun `TODO(evidence)` | `scripts/demo.sh`, `scripts/p0-quickstart.sh`, `evidence/p0/logs/p0-twin-a-run.log` |
| E15 | Demo video ≤ 3:00 of a real run | ≤ 180 s | script ready; recording `TODO(evidence)` | `docs/demo-script.md` |
| E16 | Negative/control tests on boxd | ≥ 4 | **22/22 PASS** on twin-a (N=1) + twin-b EFI controls | `results/boxd/controls.log` |
| E17 | Environment + steal + disk/pool/RAM measurements | 1 run | **DONE** (twin-a: 16 vCPU / 32 GiB, steal 0.02%, pool 48 GiB free after cleanup; twin-b EFI environment) | `results/boxd/environment.txt`, `results/boxd/hour0.log` |

## 2. Headline numbers table (fill from `results/boxd/` only)

| Metric | N | Median | p95 | Worst | Host / steal | Comparator / note | Status |
|---|---:|---:|---:|---:|---|---|---|
| Capture pause (ms) | ≥100 | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | virtax vendor figure 0.118 s (their hardware, not ours) | `TODO(evidence)` |
| Point ready (ms) | ≥100 | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | — | `TODO(evidence)` |
| Fork → running on fresh network, egress none (ms) | ≥100 | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | cold boot comparator `TODO(evidence)` | `TODO(evidence)` |
| In-fork dump size (MiB) / throughput (MiB/s) | ≥20 | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | AVML v0.21.0 | `TODO(evidence)` |
| Analysis wall time (s) / peak RSS (MiB) | ≥20 | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | `TODO(evidence)` | Vol3 + YARA | `TODO(evidence)` |
| Ground-truth match | ≥20 | — | — | — | — | `X/Y` runs | `TODO(evidence)` |
| Replay differential (R1 blocked / R2 answered / R1b same-network reached) | ≥20 | — | — | — | — | `X/Y` runs | `TODO(evidence)` |
| Containment outbound cut verified | ≥20 | — | — | — | — | `X/Y` runs | `TODO(evidence)` |
| Remediation probe differential | ≥20 | — | — | — | — | `X/Y` runs | `TODO(evidence)` |
| Ledger tamper cases detected at exact entry | 21 | — | — | — | Apple M1 Pro (local) | 21/21 | **DONE** |
| Local ledger append (ms/entry) | 1000 | 0.028 | 0.034 | 0.146 | Apple M1 Pro, local | local microbench only, not Tier-1 | **DONE (local)** |
| Local ledger verify (ms/entry) | 1000 | 0.044 | — | — | Apple M1 Pro, local | 44.134 ms total for 1000 entries | **DONE (local)** |

### Measured P0 run on twin-a (N=1, 2026-12-29, controlled scenario)

Single run, host `twin-a` (boxd 16 vCPU / 32 GiB, fra), CPU steal 0.02%, stock virtax 0.1.26, kernel
6.18.0-boxd6. Raw bundle: `evidence/p0/`; logs: `results/boxd/hour0.log`, `results/boxd/controls.log`.
These are N=1 observations — not medians/p95 and not reliability claims.

| Metric | Value | Artifact |
|---|---|---|
| Capture pause | 5 ms | `results/boxd/capture_fork.csv` |
| Point ready | 1374 ms | `results/boxd/capture_fork.csv` |
| Fork → running (acq-1 / open-1 / r1b) | 127 / 126 / 90 ms | `results/boxd/capture_fork.csv` |
| Dump size | 2,147,086,368 B (LiME image of non-zero physical ranges; zero 16 MiB blocks elided) | `results/boxd/acquisition.csv` |
| AVML wall / copy-out | 31,759 ms / 5,442 ms | `results/boxd/acquisition.csv`, `results/boxd/hour0.log` |
| In-fork vs out-of-fork sha256 | equal (`68b4c6c2…21a8`) | `results/boxd/acquisition.csv` |
| Provenance marker occurrences | 43 target; 0 other | `results/boxd/acquisition.csv`, `evidence/p0/` |
| Analysis wall / peak RSS | 71,122 ms / 2,111,404 KiB (analyst host `twin-a`) | `results/boxd/analysis.csv` |
| Ground-truth match | 1/1 (banner, pslist 79 rows, bash 7 rows, sockstat 99 rows, malfind 0 expected, YARA 1 rule / 137 strings) | `results/boxd/analysis.csv` |
| EFI stock Vol3 path (separate dump `mem-efi2.lime`) | 1/1, wall 37,151 ms, peak RSS 2,073,756 KiB | `evidence/p0/efi-analyze-result.json` |
| Ledger + offline verify | 7 entries; VERIFIED; root `f2a67a71…`; tamper refused at line 4 seq 3; tail truncation refused | `evidence/p0/ledger.jsonl`, `evidence/p0/verify-*.json` |
| Negative/control checks | 22/22 PASS | `results/boxd/controls.log` |

## 3. Artifact schemas (`results/boxd/`)

All CSVs are committed raw with a header row. Timestamps are UTC (`YYYY-MM-DDTHH:MM:SSZ`). No tokens,
API keys, dumps or personal data in any file. `results/boxd/acquisition.csv` merges twin-b EFI rows
(1–3) and the twin-a P0 row (4); `results/boxd/controls.log` and `results/boxd/hour0.log` append the
twin-a P0 section after the twin-b EFI section. The full twin-a P0 raw bundle (ledger, checkpoint,
pubkey, stage JSONs, verify/tamper outputs, analysis outputs, trimmed mock-C2 sample, run log) is in
`evidence/p0/`; the case signing key and the 2.1 GB dump are not committed.

### `capture_fork.csv` (E1, N ≥ 100 trials)

`trial,run_kind,machine,point_id,fork_id,capture_pause_ms,point_ready_ms,fork_start_ms,host,cpu_steal_pct,notes`

- `run_kind` ∈ `capture`, `fork`; capture rows fill `capture_pause_ms` and `point_ready_ms`; fork rows
  fill `fork_start_ms` (from `vx machine create --point ... --wait` start to the machine answering).
- `host`: boxd machine id/name; `cpu_steal_pct`: measured during the trial (60 s steal probe);
  `notes`: anomalies (e.g. #3051 slow first writes, #2966 marker result).
- Report median, p95, worst, N and steal in the table above; `X/Y` valid trials.

### `acquisition.csv` (E2, N ≥ 20)

`run,trial_at,fork_id,tool,tool_version,tool_sha256,dump_size_bytes,sha256_in_fork,sha256_out_of_fork,hash_match,proc_version,la57_flag,provenance_marker_ok,started_at,ended_at,wall_ms,notes`

### `analysis.csv` (E3, N ≥ 20)

`run,analyst_machine_id,volatility_version,isf_sha256,rules_sha256,banner_match,plugins_run,pslist_match,bash_match,sockstat_match,malfind_expected,yara_hits,yara_rule,ground_truth_match,wall_ms,peak_rss_kb,notes`

`ground_truth_match` is `true` only when the expected findings in `scenario/ground_truth.json` are all
present (or honestly absent, e.g. `malfind` empty for the userland beacon).

### `replay.csv` (E4, N ≥ 20)

`run,point_id,r1_twin_id,r1_network,r1_egress,r1_attempts,r1_answered,r2_twin_id,r2_network,r2_egress,r2_attempts,r2_answered,r1b_twin_id,r1b_egress,r1b_attempts,r1b_answered,conntrack_method,differential_ok,notes`

`conntrack_method` ∈ `flush`, `wait_2min`. `differential_ok` = R1 answered 0, R2 answered ≥ 1,
R1b answered ≥ 1 (same-network probe).

### `containment.csv` (E5, N ≥ 20)

`run,machine_id,net,egress_before,egress_after,curl_internet,dns_result,original_http_health,same_network_peer_reachable,original_still_running,notes`

### `remediation.csv` (E6, N ≥ 20)

`run,fix_fork_id,remediated_point_id,proof_fork_id,probe_patched_result,probe_unpatched_result,probe_differential_ok,original_untouched,rollback_ok,notes`

### `failure_injection.log` (E10, ≥ 1 real fault)

Free-form timestamped log with the fault, recovery and measured outcome. Required scenario:

1. Start acquisition in the fork; while AVML is running, `kill -9` the fork's VMM process on the
   worker (or stop/force-kill the fork via API) — record the exact command and time.
2. Observe: the original keeps serving (HTTP 200, unchanged `vx machine get`); the dump is absent or
   its hash does not match → discard it.
3. Fork again from the same retained point; acquisition succeeds; record the retry dump hash and the
   recovery time.
4. Append a `failure.injected` + `acquisition.retry` ledger entry pair with the hashes.
5. Record whether the original's point/memory was affected (must be no).

### `marker_check.log` (E2/T-F9)

Two machines on one worker with unique in-memory markers; restart worker/box; capture machine A;
verify the point/dump contains A's marker and not B's. Record `X/Y` matches. If #2966 reproduces,
record the repro, capture one machine per worker, file upstream, and never seal an unverified point.

### `environment.txt` and `controls.log` (E17/E16)

- Environment: `uname -a`, `rustc --version`, `vx --version`, `vx cluster version`, `vx node list`,
  `vx cluster pool`, `df -h /`, CPU model, 60 s steal probe, machine size, pool size, `put_away` state.
- Controls: negative-control twin (`--egress eth0=all`) reaches internet/mock C2; cross-network `nc`
  fails; R1b same-network reaches mock C2; original unaffected; fork shows `out: nothing`.

## 4. Failure injection protocol (summary)

At least one real fault with recovery must be shown in the repo and the video (10–15 s segment):
`kill -9` the fork VMM mid-acquisition → discard the bad/absent dump → re-fork from the retained
point → acquisition succeeds → original untouched (HTTP health + API state + probe) → ledger records
both attempts. Measure recovery time and data loss (0: the original is untouched; the failed dump is
discarded, not used).

## 5. CI and reproducibility

- `.github/workflows/ci.yml` runs on push/PR: `cargo fmt --check`, `cargo clippy --all-targets
  --all-features -- -D warnings`, `cargo test --all-targets`, the explicit tamper suite, the
  clean-shell `scripts/demo.sh`, `make bench`, and uploads `results/local/`.
- Live boxd E2E cannot run on a GitHub-hosted runner (needs a boxd machine with nested KVM and the
  virtax 0.1.26 install). It is a gated manual/scripted job: `scripts/p0-quickstart.sh` on the boxd
  machine runs the P0 loop (capture → fork acq-1 → acquire → analyze → control forks → checkpoint →
  verify/tamper/truncation → cleanup → emit). The 2026-12-29 N=1 run on `twin-a` is committed under
  `results/boxd/` and `evidence/p0/`; a fresh-host rerun and repeated trials remain `TODO(evidence)`.
- `make bench` runs `scripts/bench.sh` (local ledger microbenchmark, labelled
  `scope: local-microbench:not-tier1-evidence`). The boxd bench is `TODO(evidence)`:
  `scripts/bench_boxd.sh` will wrap the `capture_fork.csv` loop once Gate F fixes the exact CLI flags.
- Clean-shell repro: `./scripts/demo.sh` (ledger + tamper + reference verifier, 19/19 checks) works
  today on a clean checkout. The boxd one-command quickstart is `scripts/p0-quickstart.sh` (N=1 run
  log in `evidence/p0/logs/p0-twin-a-run.log`).

## 6. Video

Script and timing: `docs/demo-script.md` (≤ 3:00, hard cap 180 s). Record a real run on the boxd
machine, show the timer and on-screen numbers filled from the table above, and commit the raw logs
referenced in the video. `TODO(evidence)` until recorded.

## 7. Negative / control tests (must appear in the evidence)

1. **No egress control (R2):** same point, own network, `--egress eth0=all` reaches internet / mock C2.
2. **Same-network probe (R1b):** mock-C2 network, `--egress eth0=none` still reaches mock C2 — proves
   a separate network (not egress) is what isolates the twin.
3. **Cross-network isolation:** a machine on another network cannot reach the twin (both directions).
4. **Original unaffected:** original still serves HTTP 200 and keeps its egress; `vx machine get`
   unchanged after capture/fork.
5. **Negative control for remediation:** probe passes on the unpatched twin, fails on the patched one.
6. **Unanchored verify:** truncated tail passes chain-only (`UNANCHORED`, exit 3) but fails anchored
   (`tail_truncation`, exit 1) — why checkpoints are required.
7. **#2966 provenance refusal:** `twin marker-check` on a dump of the mock-C2 machine (different
   machine, no target marker) exits 5 (`provenance.refused`) with `target_occurrences=0`, while the
   acquired dump has the target marker 43 times; `held.json` guard checked on the worker (2 machines,
   0 region collisions, `target_unsure=false`).

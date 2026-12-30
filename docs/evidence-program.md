# Evidence program

The Tier-1 evidence bar (HOME-116 `bar.md` §3–§4, HOME-122 P0-7): repeated measured runs, raw logs
committed, public CI, one-command repro, a real failure injection, and a ≤3:00 video of a real run.
This file defines every artifact and its columns, and marks what is **real today** versus
`TODO(evidence)`.

**Measured on boxd machine `twin-a` on 2026-12-29/30 (stock virtax 0.1.26, controlled benign
scenario, CPU steal 0.02%):** N=100 capture/fork trials (100/100 captures, 100/100 forks),
N=20 in-fork acquisition runs (20/20 hash-match + provenance marker), N=20 Volatility 3 + YARA
analysis runs (ground-truth match **15/20**: banner/pslist/bash/malfind/YARA 20/20, `linux.sockstat`
15/20 — see §2 note), and 1 real failure injection with recovery (`kill -9` of the fork's VMM
mid-AVML, re-fork from the same point, retry acquisition OK). Rows are in `results/boxd/` and the
generated table is `results/boxd/summary.md`. Raw per-trial logs live under
`evidence/evidence-program/` (gitignored; no dumps, keys or tokens).

The first full P0 run (N=1) also ran on `twin-a` on 2026-12-29 (raw bundle in `evidence/p0/`); its
legacy rows are preserved in the CSVs with `trial_id` `p0-home324` (and `tf5-twinb` for the twin-b EFI
rows 1–3).

**Measured on boxd machine `twin-b` on 2026-12-29/30 (EFI Debian 13 victim, stock virtax 0.1.26,
controlled benign scenario, host recorded in `results/boxd/p1-scenario.json`):** N=20 branching replay
runs (**20/20 differential**), N=20 containment runs (**20/20 pass**), N=20 remediation-proof runs
(**20/20 differential, 20/20 original untouched, 20/20 rollback**), plus one-command `twin incident`
runs (see `results/boxd/incident/` and `results/boxd/p1-*.txt`). Rows are in
`results/boxd/{replay,containment,remediation}.csv`; the scenario values are folded into
`scenario/ground_truth.json` under `profiles.dvwa-beacon`. The demo video (E15) is recorded:
[docs/media/virtax-twin-demo.mp4](media/virtax-twin-demo.mp4) (178.0 s, 1280x720, H.264, sha256
`733cb1da21aca3c000cf86aa4b5922e820f37f76f5103cd9182e3841396adf01`; poster
[docs/media/poster.png](media/poster.png)); public CI is green on GitHub (E12): [run 52804644460](https://github.com/Satianurag/virtax-twin/actions/runs/52804644460) on pushed head `e1c6421` (live status: [Actions](https://github.com/Satianurag/virtax-twin/actions/workflows/ci.yml)).

**Hardening runs on 2026-12-30 (five changes that remove the earlier "honest limits"):**
RFC 3161 external timestamp anchors on the P0 checkpoint with pinned TSA roots
(`results/boxd/hardening/anchors/`, 33-case tamper suite = 21 ledger/checkpoint + 12 anchor cases);
N=20 per-fork dedicated-network isolation plus 3×3 controls on twin-a OCI
(`results/boxd/hardening/isolation/`); N=20 full System RAM full-zero acquisitions on twin-a OCI
(`results/boxd/hardening/coverage/`); N=20 `twin contain --isolate` unplug + restore runs on twin-a
OCI (`results/boxd/hardening/containment/`); N=20 cold-boot clean-memory remediation proofs on
twin-b EFI (`results/boxd/hardening/cold_boot/`); and YARA 4.6.0 + YARA-X 1.25.0 dual-scan
regression on real OCI and EFI dumps (`results/boxd/hardening/analysis-regression/`).

**Competitor-technique lab reproductions (twin-b EFI, 2026-12-30):** E-FIX-1 (Uchron
three-branch record-ID/response oracle, 10/10 + 50/50 controls), E-FIX-2 (ForkProof warm vs cold,
10/10 + 3/3), E-FIX-3 (ForkDiff trace diff, 10/10 + 9/9), E-FIX-4 (RewindLens bounded reducer,
20/20 + 7/7, host-side), E-FIX-5 (sentinel held-out oracle, N=20: 20/20 PASS, `strict_match`
20/20, full-zero coverage 20/20, YARA/YARA-X agreement 20/20; 5/5 wrong-answer controls caught;
3/3 killed-sentinel controls INCONCLUSIVE, never pass; 1/1 no-sentinel excluded; `score.py` LISTEN
local-port gap found and fixed, recheck 20/20), E-FIX-6 (Rewind sibling isolation, 10/10 + 3/3)
and E-FIX-7 (consistent-cut across two VMs: 10/10 coordinated consistent with zero in flight 10/10
vs 10/10 uncoordinated fail-closed + 5/5 checker fail-closed controls) against the synthetic
`scenario/fixtures/` Python harnesses — all main rows and controls passed. Limits:
hostname/machine-id are copied unchanged by a fork (0/10 distinct), E-FIX-5 observes `/proc` over
SSH with scoring on the boxd host, E-FIX-7's witness is a third EFI VM (host-process witness
unreachable from guests) and claims no arbitrary TCP continuity or >2-VM scale, and the fixtures
are not wired into the `twin` CLI or ledger. Summary:
[`results/boxd/fixtures/summary.md`](../results/boxd/fixtures/summary.md); write-up
[`docs/design/fixtures-lab-results.md`](design/fixtures-lab-results.md); raw rows
`results/boxd/fixtures/{efix1,efix2,efix3,efix4,efix5,efix6,efix7}/`; claim rows in `docs/claims.md`.

**Fresh virtax v0.1.27 lab verification (twin-a and twin-b, 2026-12-30):**
- **twin-a (LAB-V127):** independent hardening re-proof on a wiped boxd host with pinned virtax
  v0.1.27 (build `c4473dc9b62ba4b2`, rules 15, EFI Debian 13 victim) — P0 preflight and Items
  A/B/C/D/E/F/H/I PASS, **Item G FAIL on that code** (one environment-dependent OpenSSL 3.0.13
  fixture test fails on Debian 13, fixed on final main by `227bdc4`; both anchored incidents and
  the live gates pass). Results live only under [`results/boxd/v127/`](../results/boxd/v127/),
  never pooled with the v0.1.26 rows; full report
  [`results/boxd/v127/README.md`](../results/boxd/v127/README.md).
- **twin-b (final audit, repo head `6f259c1`):** wiped host rebooted `6.18.0-boxd6` → `6.18.0-boxd7`
  for `nf_conntrack_netlink`; `scripts/v127-lab.sh --wipe --apply --run-incident` attempt 3 rc 0
  in **894 s** (wipe→verified anchored incident 890 s; attempts 1–2 failed on a dirty
  `viewer/tests/out` worktree and a missing `~/.ssh/twin_efi.pub` — both fixed, logs kept);
  fresh-lab incident `dvwa-beacon-1798646729` **PASS, 9 entries, 338 s**; doc-literal fresh-host
  quickstart incident `dvwa-beacon-1798647672` **PASS, 9 entries, 334 s** (the original §7 verify
  without anchor flags exits 0 with `externally_anchored=false`; anchored verify rc 0
  `externally_anchored=true`); tamper 33/33 on Debian 13 OpenSSL 3.0.13; `cargo test` 121/121
  macOS, 120/121 prepared Debian 13 host pre-`fb45864` (one rel test env-dependent on
  `~/bin/twin-memcap`, fixed); offline `--all-targets` needs dev-dep `bitflags` v2.13.3; cleanup
  to 0 vx objects. Artifacts: [`results/boxd/final-audit/`](../results/boxd/final-audit/)
  (`summary.json`, `timing.json`, `audit-findings.json`, `recompute.json`, `incident/`,
  `incident-doc-literal/`, `logs/`).
- **twin-a final-binary top-up (HOME-348/HOME-157, `6f259c1` + tests-only `fb45864` + `feec85f`):**
  Linux Item G PASS — `cargo test --all-targets --offline` **121/121** (62+5+2+19+33), tamper 33/33
  incl. `anchor_fixture_verifies_offline_externally_anchored` on OpenSSL 3.0.13, fmt/clippy/claims
  rc 0, demo 19/19; committed inc-4/inc-5 anchors verify rc 0 on OpenSSL 3.0.13 with independent
  `openssl ts -verify` OK; fresh 9-entry incident `v127f-inc-1` (`dvwa-beacon-1798640950`) PASS in
  **357 s** — `point.proof` seq 2 `memory_resumed=true` (proof_ms 20,405, fork_ms 170, teardown
  3/3, `egress_probe_ok`), head `5c7167ad…af4911`, root `a918cdf6…181bab`, key fp
  `6e547c31daa54d79`, Sectigo genTime `2026-12-30T14:35:06Z`, token 6,636 B `f3e0e457…`,
  `manifest_checked=true`, offline (`unshare -n`) anchored verify rc 0, tamper `payload_hash_mismatch`
  line 2 + truncation `tail_truncation`, cold `create_request` without `--point`, cleanup 2
  machines / 1 network / 0 points; E cold-boot top-up 20/20 (F-10 fields, 20 distinct cold dumps,
  median 110.5 s); C.3 containment top-up 20/20 (net_devices 1→0, `isolate_ok`, serial-monitor
  health 200, restore fresh network, median 24.3 s); LAB-C1 point restore proof 10/10 + 4/4 live
  negatives (forced live cold-boot negative not forceable on stock 0.1.27, mock-covered); LAB-D2
  witness markers 20/20 (81-entry anchored ledger rc 0, genTime `2026-12-30T16:52:56Z`, token
  `1dae8303…`); matched fork-vs-cold 20+20 (fork `ready_ms` median 1,675 vs cold 11,742.5 —
  boot-time baseline only; first attempt's probe race kept and fixed in `feec85f`). Artifacts:
  [`results/boxd/v127/final/`](../results/boxd/v127/final/),
  [`results/boxd/rel/`](../results/boxd/rel/).

**Rule:** no number enters README/docs/video without N, host, CPU steal, and a link to a committed
artifact. Unmeasured values stay `TODO(evidence)`. Vendor figures (virtax capture 0.118 s, start from
a point 0.087 s on their hardware) are cited as *virtax's published figures*, never as ours.

## 1. Status at a glance

| # | Requirement | Target | Status | Artifact |
|---:|---|---|---|---|
| E1 | Capture pause + point-ready + fork-to-running trials on boxd | N ≥ 100 | **N=100 measured** on twin-a (2026-12-29/30; 100/100 captures, 100/100 forks; pause 5 / 8 / 9 ms, point ready 41 / 70 / 596 ms, fork 98 / 121 / 141 ms median/p95/worst; steal 0.02%); legacy P0 N=1 rows preserved | `results/boxd/capture_fork.csv`, `results/boxd/summary.md` |
| E2 | In-fork acquisition + hash + copy-out + marker check | N ≥ 20 | **N=20 measured** on twin-a (20/20: AVML 0.21.0, 2,147,086,368 B each, in-fork == out-of-fork sha256, marker ok, la57 true; wall 30,666 / 33,571 / 33,995 ms median/p95/worst); legacy P0 + twin-b EFI rows preserved | `results/boxd/acquisition.csv`, `results/boxd/summary.md`, `results/boxd/controls.log` |
| E3 | Volatility 3 + YARA analysis matches ground truth | N ≥ 20 | **N=20 measured** on twin-a (ground-truth match **15/20**; banner/pslist/bash/malfind/YARA 20/20; `linux.sockstat` 15/20 — 5 runs missed the SYN_SENT row (sockstat timing), see §2; Vol3 2.28.2 OCI LA57, analyst host = twin-a; wall 70.6 / 84.6 / 85.4 s, peak RSS 2,061.9 MiB median/p95/worst); EFI stock path 1/1 | `results/boxd/analysis.csv`, `results/boxd/summary.md`, `evidence/p0/analysis/` |
| E4 | Branching replay differential (R1 vs R2 vs R1b) | N ≥ 20 | **DONE — N=20 measured on twin-b EFI (20/20 differential)**: R1 fresh isolated net `eth0=none` 3 attempts/run (60 total), 0 answered; R2 `p1-open` `eth0=all` 6–7 attempts (123 total), 129 ACK lines; R1b `p1-open` `eth0=none` 6–7 attempts (122 total), 126 ACK lines; `conntrack_method=flush` every run; capture call 6–13 ms, point ready 22–83 ms, fork create 114–258 ms | `results/boxd/replay.csv`, `results/boxd/p1-scenario.json` |
| E5 | Containment checks (outbound cut, DNS, original health, same-network peer) | N ≥ 20 | **DONE — N=20 measured on twin-b EFI (20/20 pass)**: egress `all → none` via API (flip 6–10 ms), `curl` internet `blocked_timeout` 20/20, DNS `nxdomain` 20/20 (after `resolvectl flush-caches`), original HTTP 200 20/20 and running 20/20, same-network peer reachable both directions 20/20, same-network mock C2 still ACKing the beacon during containment (4–5 hits/6 s trial) — outbound-internet only, not lateral isolation; egress restored 20/20 | `results/boxd/containment.csv` |
| E6 | Remediation proof (probe patched fails / unpatched passes / original untouched) | N ≥ 20 | **DONE — N=20 measured on twin-b EFI (20/20 differential, 20/20 original untouched, 20/20 rollback)**: patched proof `beacon_absent_app_200` vs unpatched `beacon_present_app_200`; historical N=20 remediation patch sha `f3a29741…` (incident runs use `996fb589…`; 2026-12-30 cold-boot N=20 uses `dc0ebe46…`); YARA recorded as measured: P1 patched in-memory proof dump 1 rule hit / 4 offsets (freed pages), after reboot (16,061 ms) 0 hits, pslist beacon 0, apache2 6, mariadbd 1, app 200; incident runs with YARA proof: inc-2 1 rule hit / 12 string hits in patched memory and 1 rule hit / 24 string hits after warm reboot (14,817 ms), quickstart inc-1 0/0 in patched memory and 1 rule hit / 1 string hit after warm reboot (16,562 ms), inc-3 ran `--no-reboot-proof` (no YARA proof); 2026-12-30 inc-4/inc-5 use the cold-boot gate: pre-fix 1 rule hit / 10,816 and 1 / 10,623 string hits, cold-boot dump 0 hits on YARA 4.6.0 and YARA-X 1.25.0, marker 0, `warm_reboot_diagnostic=null` — not a pass gate | `results/boxd/remediation.csv`, `results/boxd/p1-proof-summary.txt`, `results/boxd/p1-rbproof-summary.txt` |
| E7 | Ledger tamper suite | 33 cases | **DONE — 33/33 pass** (21 ledger/checkpoint + 12 RFC 3161 anchor cases) | `tests/tamper.rs`, `results/local/tamper-suite.txt` |
| E8 | Clean-shell ledger + tamper demo | 19 checks | **DONE — 19/19 pass** | `scripts/demo.sh`, `results/local/demo-run.txt` |
| E9 | Independent Python reference verifier cross-check | clean + edited + truncated | **DONE** | `scripts/verify_reference.py`, `tests/ledger_roundtrip.rs` |
| E10 | Failure injection ≥ 1 real fault with recovery | ≥ 1 | **DONE — 1 real fault + recovery** (SIGKILL fork VMM mid-AVML: acquisition rc=1, fork unreachable, original HTTP 200 + running, point intact, re-fork 7.2 s after kill → retry acquisition completes 50.2 s after kill (AVML wall 30.4 s), hash + marker OK; 4 mid-capture kill attempts completed capture before the kill; see §4) | `results/boxd/failure_injection.log` |
| E11 | Raw logs/CSVs committed under `results/` | — | local logs **DONE**; boxd CSVs + failure log **DONE** (`results/boxd/`); raw per-trial logs on twin-a in `evidence/evidence-program/` (gitignored) | `results/local/`, `results/boxd/`, `evidence/p0/` |
| E12 | Public CI green (fmt, clippy, test, tamper suite, demo, local bench) | — | **DONE** — first public run green on GitHub Actions: [run 52681455871](https://github.com/Satianurag/virtax-twin/actions/runs/52681455871); hardening run green: [run 52804644460](https://github.com/Satianurag/virtax-twin/actions/runs/52804644460) on pushed head `e1c6421` (the clippy failure on `76bf9ad` was fixed by `6f259c1`; workflow `ci`, job `fmt + clippy + tests + ledger tamper suite`, conclusion success; live status: [Actions](https://github.com/Satianurag/virtax-twin/actions/workflows/ci.yml)); repo [github.com/Satianurag/virtax-twin](https://github.com/Satianurag/virtax-twin) | `.github/workflows/ci.yml` |
| E13 | `make bench` (local microbench real; boxd bench) | — | local **DONE**; boxd evidence bench **DONE** (`scripts/bench-evidence.sh` / `make evidence`, `scripts/bench_emit.py`, `results/boxd/summary.md`) | `scripts/bench.sh`, `scripts/bench-evidence.sh`, `results/local/ledger-bench.txt` |
| E14 | One-command clean-shell repro on the boxd machine | 1 command | ledger demo **DONE**; P0 quickstart **DONE** on twin-a (`scripts/p0-quickstart.sh`); evidence bench **DONE** on twin-a (`scripts/bench-evidence.sh`); **one-command incident loop DONE**: `twin incident --scenario dvwa-beacon --case <dir>` on twin-b EFI (capture → point-proof → fork → acquire → analyze → replay → contain → remediate → checkpoint → offline verify → tamper/truncation self-checks → `summary.json`/`summary.md`; see `results/boxd/incident/`); scenario bring-up `scripts/efi-scenario-up.sh` + `scripts/p1-setup-scenario.sh`; **fresh-host quickstart DONE** on a wiped `twin-a` 2026-12-30 (virtax 0.1.26): clean host → verified incident PASS in 21m59s (historical 8-entry ledger, before the `point.proof` stage) (25m32s incl. standalone `efi-analyze.sh`/`efi-collector.sh` + cleanup), deviations fixed, gaps recorded; **rerun on a wiped `twin-b` with virtax 0.1.27 / final main `6f259c1`**: doc-literal quickstart incident `dvwa-beacon-1798647672` PASS, 9 entries, 334 s (Sectigo `16:26:45Z`, anchored verify rc 0), §8 cleanup rc 0 → 0 vx objects, plus the full fresh-lab run (`scripts/v127-lab.sh --wipe --apply --run-incident`, 894 s) with 9-entry incident `dvwa-beacon-1798646729` (338 s) | `scripts/demo.sh`, `scripts/p0-quickstart.sh`, `scripts/bench-evidence.sh`, `scripts/efi-scenario-up.sh`, `scripts/p1-setup-scenario.sh`, `scripts/setup-efi-tools.sh`, `scripts/build-efi-seed.sh`, `scripts/v127-lab.sh`, `docs/fresh-host-quickstart.md`, `docs/quickstart-validation.md`, `results/boxd/quickstart.log`, `results/boxd/quickstart/`, `results/boxd/incident/`, `results/boxd/final-audit/`, `evidence/p0/logs/p0-twin-a-run.log` |
| E15 | Demo video ≤ 3:00 of a real run | ≤ 180 s | **DONE — 178.0 s (2:58), 1280x720, H.264 High / yuv420p, 10 fps, faststart, 2,327,713 B (2.22 MiB), sha256 `733cb1da21aca3c000cf86aa4b5922e820f37f76f5103cd9182e3841396adf01`; rendered from real boxd evidence with claim-checked on-screen text (313 strings, 13 beats); poster `docs/media/poster.png` (sha256 `9faded69fd89b9eef4e805c51cae924720f064fdd5444f7fbaabf233cc5248f3`); beat sheet `docs/media/beat-sheet.md`; regenerate with `make video`** | `docs/media/virtax-twin-demo.mp4`, `docs/media/poster.png`, `docs/media/beat-sheet.md`, `docs/demo-script.md` |
| E16 | Negative/control tests on boxd | ≥ 4 | **22/22 PASS** on twin-a (N=1) + twin-b EFI controls; 100/100 fork isolation checks in E1 | `results/boxd/controls.log`, `results/boxd/capture_fork.csv` |
| E17 | Environment + steal + disk/pool/RAM measurements | 1 run | **DONE** (twin-a: 16 vCPU / 32 GiB, steal 0.02% main run measured at hour 0 in `hour0.log` (no separate steal probe recorded for the failure-injection case), pool 48 GiB free after cleanup, per-trial pool + mem_avail in `capture_fork.csv` notes; twin-b EFI environment) | `results/boxd/environment.txt`, `results/boxd/hour0.log`, `results/boxd/capture_fork.csv` |
| E18 | RFC 3161 external timestamp anchor (pinned TSA roots, fail closed) | 3 live TSAs + edge cases + 12 tamper cases | **DONE** — Sectigo/DigiCert/FreeTSA anchors on P0 checkpoint `c7cd6af1…99f90`: genTime `2026-12-30T07:42:56Z` / `07:43:01Z` / `07:43:02Z`, token 6,637 / 6,007 / 4,662 B, `openssl ts -verify` OK 3/3; `twin verify --require-anchor` exit 0 anchored; checkpoint-only exit 0 with `external_anchor_absent`; `--require-anchor` with no anchor or no checkpoint exit 3 `anchor_missing`; valid unpinned `--tsa-root` PEM `anchor_chain_untrusted` (non-PEM input `anchor_invalid`); manifest cross-check compares canonical DN `tsa_subject` (OpenSSL 3/4 spacing), `policy_oid`, `tsa_url` and `query_sha256`; inc-4/inc-5/p0/DigiCert/FreeTSA/fixture `--anchor-manifest` rc=0 on OpenSSL 4.1.1 (`manifest-verify.log`); 33/33 tamper suite | `results/boxd/hardening/anchors/`, `tests/tamper.rs`, `docs/ledger.md` |
| E19 | Per-fork dedicated network isolation + controls | N=20 + 3×3 | **DONE** — N=20 isolated forks 20/20: `network_fresh=true`, `network_members=1`, `public_port_count=0`, egress none, DNS/TCP/peer/reverse probes blocked (gateway ping/TCP 22/80/443 recorded but non-discriminating: FAIL in 9/9 control rows where internet works, so not counted as isolation evidence), local service 200; 3×3 controls R1b (same net egress none: peers OK, internet blocked), R2 (same net egress all: internet+peers OK), fresh-all (fresh net egress all: internet OK, peers blocked both ways) | `results/boxd/hardening/isolation/` |
| E20 | Full System RAM full-zero acquisition coverage | N=20 | **DONE** — twin-memcap 1.0.0, 20/20: full-zero `every_byte_of_system_ram_including_zero_pages`, 2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes, 3 records, omitted ranges 0, coverage_ok, hash match, 20 distinct sha256, marker ok 20/20 (29–170 target, 0 other); wall 40,093 / 41,635 / 59,652 / 59,820 ms (min/median/p95/max), copy-out 5,880 / 7,257 / 18,971 / 19,073 ms; `coverage_sha256` in ledger | `results/boxd/hardening/coverage/` |
| E21 | `twin contain --isolate` unplug + restore | N=20 | **DONE** — twin-a OCI 20/20 pass: flip 4–7 ms, egress-none phase blocked/DNS nxdomain/health 200/running/same-network peers reachable (C2 hits 7–11); unplug phase running, 0 net devices, local 200, external blocked, DNS nxdomain, peers fail both ways; restore fresh network (20 distinct ids, egress all, curl allowed, DNS resolved, health 200) 20/20; file hash + PIDs unchanged 20/20 | `results/boxd/hardening/containment/` |
| E22 | Cold-boot clean-memory remediation proof | N=20 | **DONE** — twin-b EFI 20/20: patched probe `beacon_absent_app_200`, unpatched `beacon_present_app_200`, original untouched, rollback; cold twin created without `--point` on fresh network, AVML 0.22.0 dump (885,044,928–1,103,149,152 B, median 1,002,485,664), YARA 4.6.0 0 hits 20/20 (median 1,176.5 ms), YARA-X 1.25.0 0 hits 20/20 (median 145 ms), Vol3 pslist beacon 0 20/20, marker 0/0 20/20, hash in==out 20/20, boot_id changed 20/20 (supporting evidence only; provenance fields derived from the recorded `vx machine create` request), pslist rows 100–109; trial duration 105–117 s (median 112 s) | `results/boxd/hardening/cold_boot/` |
| E23 | YARA 4.6.0 + YARA-X 1.25.0 dual-scan regression | 2 OCI dumps + EFI incident | **DONE** — OCI positive full-zero dump `88cb0631…` (2,147,085,408 B): both engines 1 rule hit / 208 string hits (104 marker + 104 proto), YARA 2.49 s / RSS 2,110,804 KB, YARA-X 0.24 s / RSS 2,114,068 KB; OCI trial-20 full-zero dump `c8962d37…`: both engines 0 hits; EFI incident pre-fix dumps: both 1 rule hit / 10,816 string hits (`inc-4`) and 10,623 (`inc-5`), agreement true; EFI cold-boot dumps: both 0 hits 20/20 | `results/boxd/hardening/analysis-regression/`, `results/boxd/hardening/cold_boot/` |
| E24 | Fresh virtax v0.1.27 lab re-proof (wiped `twin-a` hardening + wiped `twin-b` on final main `6f259c1`) | P0 + Items A–I + fresh-lab | **twin-a (LAB-V127): P0 + A/B/C/D/E/F/H/I PASS, Item G FAIL on that code** — v0.1.27 only, never pooled with v0.1.26: A capture/fork 20/20; B full-zero coverage 20/20; C isolation 20/20 + controls 9/9 + containment 20/20; D RFC 3161 anchors + 6/6 tamper; E cold-boot remediation 20/20; F tool/hash pinning 25/25; H fail-closed negatives 19/19 (case-7c N/A EFI-only); I old results byte-identical to main `7dd6228`; **G FAIL** — `cargo test` 75/76 + tamper 26/27 on Debian 13 OpenSSL 3.0.13 (fixture `anchor_fixture_verifies_offline_externally_anchored` subject-DN spacing; passes on macOS OpenSSL 4.1.1), fmt/clippy/claims/demo pass, both anchored `v127` incidents PASS (8-entry ledgers on 7dd6228-based code); AVML measured sha `6a8d375b…`. **twin-b (final-audit, `6f259c1`, boxd7):** provisioning 894 s (attempt 3 rc 0; attempts 1–2 failed on dirty `viewer/tests/out` and missing `~/.ssh/twin_efi.pub`, logs kept), fresh-lab incident `dvwa-beacon-1798646729` PASS 9 entries 338 s, doc-literal quickstart incident `dvwa-beacon-1798647672` PASS 9 entries 334 s, tamper 33/33 on Debian 13 OpenSSL 3.0.13 (fixture fixed by `227bdc4`), cargo test 121/121 macOS / 120/121 prepared host pre-`fb45864` (rel test env-dependent on `~/bin/twin-memcap`), offline `--all-targets` needs dev-dep `bitflags` v2.13.3; cleanup 0 vx objects. **twin-a final-binary top-up (`6f259c1` + tests-only `fb45864` + `feec85f`):** Linux Item G PASS — `cargo test --all-targets --offline` 121/121 (62+5+2+19+33), tamper 33/33 incl. the fixture on OpenSSL 3.0.13; inc-4/inc-5 anchored verify rc 0 on OpenSSL 3.0.13; `v127f-inc-1` 9-entry incident PASS 357 s (head `5c7167ad…af4911`, root `a918cdf6…181bab`, genTime `2026-12-30T14:35:06Z`, token `f3e0e457…`, `manifest_checked=true`, tamper + truncation detected, cold `create_request` without `--point`, cleanup 2/1/0); E cold-boot top-up 20/20; C.3 containment top-up 20/20; EFI-only lab; AVML measured sha `13637086…`; EFI image sha `b874a1a2…` build-dependent; cold-boot AVML has no coverage manifest; `twin capture` JSON has no `marker_occurrences` in v0.1.27 | `results/boxd/v127/README.md`, `results/boxd/v127/summary.json`, `results/boxd/v127/itemI-old-vs-new.txt`, `results/boxd/v127/final/README.md`, `results/boxd/v127/final/incident/v127f-inc-1/`, `results/boxd/final-audit/summary.json`, `results/boxd/final-audit/timing.json`, `results/boxd/final-audit/incident/`, `results/boxd/final-audit/incident-doc-literal/` |
| E25 | Competitor-technique lab reproductions on twin-b EFI (E-FIX-1..7) | 7 experiments + controls | **DONE** — E-FIX-1 Uchron 10/10 + 50/50 controls; E-FIX-2 ForkProof 10/10 + 3/3; E-FIX-3 ForkDiff 10/10 + 9/9; E-FIX-4 RewindLens 20/20 + 7/7 (host-side); E-FIX-5 sentinel oracle N=20 20/20 PASS (`strict_match` 20/20, full-zero coverage 20/20, YARA/YARA-X agreement 20/20; 5/5 wrong-answer caught; 3/3 killed-sentinel INCONCLUSIVE, never pass; 1/1 no-sentinel excluded; `score.py` LISTEN local-port gap fixed, recheck 20/20); E-FIX-6 sibling isolation 10/10 + 3/3; E-FIX-7 consistent-cut 2-VM 10/10 coordinated consistent (zero in flight 10/10) vs 10/10 uncoordinated fail-closed + 5/5 checker controls. Synthetic Python fixtures, not wired into the `twin` CLI or ledger; hostname/machine-id copied unchanged by a fork (0/10 distinct); E-FIX-5 `/proc` over SSH + host-side scoring; E-FIX-7 witness is a third EFI VM, no arbitrary TCP-continuity or >2-VM scale claim | `results/boxd/fixtures/summary.md`, `results/boxd/fixtures/{efix1,efix2,efix3,efix4,efix5,efix6,efix7}/`, `docs/design/fixtures-lab-results.md` |
| E26 | LAB-C1 point restore proof, LAB-D2 witness markers, matched fork-vs-cold (twin-a v0.1.27 final binary) | 10 + 4 negatives / 20 / 20+20 | **DONE** — LAB-C1 10/10 `memory_resumed=true` (`cold_fallback=false`), marker sha/boot_id/uptime match, teardown 10/10, fresh egress-none network 10/10, 12-entry anchored ledger rc 0 (Sectigo `2026-12-30T15:46:23Z`, token `65688e29…`), fork_ms median 159 / proof_ms median 22,003; live negatives 4/4 (wrong marker exit 6, existing network exit 2, fork without proof exit 6, acquire without proof exit 6 with 0 entries; `--allow-cold-fallback` seals `proof_skipped_by_flag`); forced live cold-boot negative not forceable on stock 0.1.27 (mock-covered by 121/121 tests). LAB-D2 20/20 `pre_marker_ok`/`post_marker_absent`/`point_in_time_ok`, `post_marker_occurrences=0`, `other_marker_occurrences=0`, `marker_fstype=tmpfs`, `branch_token_unique=true`, full-zero 2,143,334,496 B 20/20, 81-entry anchored ledger rc 0 (genTime `2026-12-30T16:52:56Z`, token `1dae8303…`). Matched fork-vs-cold 20+20 PASS: fork `ready_ms` median 1,675 (1,644–1,734) / `app_http_ms` median 266 (233–342); cold `ready_ms` median 11,742.5 (11,394–11,844) / `app_http_ms` median 331.5 (230–571), app retry ~1.9 s (2–4 attempts); cold arm is a boot-time baseline only; first attempt's 2 cold probe-race failures kept and fixed in `feec85f` | `results/boxd/rel/README.md`, `results/boxd/rel/{c1_point_proof.csv,d2_witness.csv,fork_vs_cold.csv,negatives/}`, `results/boxd/v127/final/README.md` |

## 2. Headline numbers table (fill from `results/boxd/` only)

All rows below are from `results/boxd/summary.md` (generated by `scripts/bench_emit.py summary` from
the CSVs; statistics over the `trial_id` prefix `ep-` rows; p95 = nearest-rank
`sorted[ceil(0.95*N)-1]`).

| Metric | N | Median | p95 | Worst | Host / steal | Comparator / note | Status |
|---|---:|---:|---:|---:|---|---|---|
| Capture pause (ms) | 100 | 5 | 8 | 9 | twin-a (16 vCPU / 32 GiB, fra), steal 0.02% | virtax vendor figure 0.118 s (their hardware, not ours) | **DONE (N=100)** |
| Point ready (ms) | 100 | 41 | 70 | 596 | same | worst = first trial after setup (`ep-cf-001`); min 33 ms | **DONE (N=100)** |
| Point pin wait after ready (ms) | 100 | 2257 | 2268 | 10041 | same | `twin capture` pins the point on worker-0; first trial 10,041 ms, steady state ~2.26 s | **DONE (N=100)** |
| Fork → running on fresh network, egress none (ms) | 100 | 98 | 121 | 141 | same | 100/100 forks; boot-disk copy median 8 ms; cold boot comparator `TODO(evidence)` | **DONE (N=100)** |
| In-fork dump size (MiB) / throughput (MiB/s) | 20 | 2047.6 / 66.8 | 2047.6 / 68.0 | 2047.6 / 68.4 | same | AVML v0.21.0; LiME image of non-zero physical ranges; wall 30,666 / 33,571 / 33,995 ms median/p95/worst; copy-out 4,648 / 6,327 / 8,186 ms | **DONE (N=20)** |
| Analysis wall time (s) / peak RSS (MiB) | 20 | 70.6 / 2061.9 | 84.6 / 2061.9 | 85.4 / 2061.9 | same | Vol3 2.28.2 (OCI LA57 via `vol5.py`) + YARA 4.5.0; analyst host = twin-a (not an isolated analyst machine) | **DONE (N=20)** |
| Ground-truth match | 20 | — | — | — | same | **15/20** full match; banner 20/20, pslist 20/20, bash 20/20, malfind 20/20 (empty expected), YARA 20/20; `linux.sockstat` 15/20 (timing-sensitive, see note) | **DONE (N=20, 15/20)** |
| Failure injection (E10) | 1 | — | — | — | twin-a (host steal 0.02% measured at hour 0, `hour0.log`) | SIGKILL fork VMM mid-AVML → acquire rc=1, no dump copied; original running/HTTP 200, point intact; recovery fork 7,166 ms after kill, retry acquire completes 50,243 ms after kill (AVML wall 30,395 ms), retry hash + marker OK, data loss none | **DONE (1 fault + recovery)** |
| Replay differential (R1 blocked / R2 answered / R1b same-network reached) | 20 | — | — | — | twin-b EFI (16 vCPU / 32 GiB, fra), controlled scenario | 20/20 differential: R1 3 attempts/run 0 answered (60 total); R2 123 attempts / 129 ACK lines; R1b 122 attempts / 126 ACK lines; `conntrack -F` every run; capture call 6–13 ms, point ready 22–83 ms, fork create 114–258 ms | **DONE (N=20)** |
| Containment outbound cut verified | 20 | — | — | — | same | 20/20: flip 6–10 ms, curl `blocked_timeout`, DNS `nxdomain` (cache flush), original HTTP 200 + running, same-network peer reachable both ways 20/20, C2 kept ACKing beacon 4–5 hits/6 s during containment; restored 20/20 | **DONE (N=20)** |
| Remediation probe differential | 20 | — | — | — | same | 20/20 differential (`beacon_absent_app_200` vs `beacon_present_app_200`), 20/20 original untouched, 20/20 rollback; YARA recorded as measured (P1: in-memory 1 rule hit / 4 offsets, after reboot 16,061 ms → 0 hits; incident runs with YARA proof: inc-2 1 rule hit / 12 string hits in patched memory and 1 rule hit / 24 string hits after warm reboot 14,817 ms; quickstart inc-1 0/0 and 1 rule hit / 1 string hit after warm reboot 16,562 ms; inc-3 `--no-reboot-proof`, no YARA proof) | **DONE (N=20)** |
| Ledger tamper cases detected at exact entry | 33 | — | — | — | Apple M1 Pro (local) | 33/33 (21 ledger/checkpoint + 12 RFC 3161 anchor) | **DONE** |
| Local ledger append (ms/entry) | 1000 | 0.028 | 0.034 | 0.146 | Apple M1 Pro, local | local microbench only, not Tier-1 | **DONE (local)** |
| Local ledger verify (ms/entry) | 1000 | 0.044 | — | — | Apple M1 Pro, local | 44.134 ms total for 1000 entries | **DONE (local)** |

**Hardening supersedes the legacy acquisition/containment/remediation rows below:** E18–E23 record the
2026-12-30 runs (RFC 3161 anchors, dedicated-network isolation, full-zero System RAM coverage,
`twin contain --isolate`, cold-boot clean-memory proof, YARA 4.6.0 + YARA-X 1.25.0 dual scan); the
rows below preserve the 2026-12-29/30 historical measurements (AVML 0.21.0 / YARA 4.5.0 / warm-reboot
diagnostic) with their failed rows.

**Note on the 15/20 ground-truth match (honest failure rate).** In 5 of 20 runs `twin analyze`
returned `ground_truth_match=false` because only `linux.sockstat` missed its expected
`SYN_SENT` row toward the mock C2 (`10.64.0.2:4444`): the 5 failed rows are `ep-aa-004`,
`ep-aa-005`, `ep-aa-016`, `ep-aa-017`, `ep-aa-019` (`status=fail`, `rc=1`; raw per-run logs are not
committed). Everything else matched in all 20 runs (banner,
pslist 77–78 rows, bash 7 rows, malfind 0 rows expected, YARA rule `Twin_Benign_Beacon_Strings`
with 48–121 string hits). The cause is the controlled scenario, not Volatility: the benign beacon's
blocking `connect()` to the unreachable cross-network mock C2 cycles (SYN_SENT → timeout/close →
retry), and the dump is taken ~33 s after the fork starts from a point captured from a victim whose
beacon socket is in some phase of that cycle. `linux.sockstat` reported the true state; the
expectation `SYN_SENT` is timing-sensitive across forks. We did not weaken the check or drop the
failed rows: the real success rate is **15/20** for the full ground-truth predicate, **20/20** for
banner/pslist/bash/malfind/YARA, and **20/20** for acquisition hash-match and provenance marker.

### Measured evidence-program run on twin-a (N=100 / N=20 / 1 fault, 2026-12-29/30, controlled scenario)

Host `twin-a` (boxd 16 vCPU / 32 GiB, fra), CPU steal 0.02% (60 s probe), stock virtax 0.1.26,
kernel 6.18.0-boxd6, guest kernel 6.18.66 with `la57` (2 `/proc/cpuinfo` lines). One case
(`ep-1229222634`) holds the 100 capture/fork trials and 20 acquisition/analysis runs; a second case
(`ep-fi1229235108`) holds the failure injection. Rows: `results/boxd/{capture_fork,acquisition,analysis}.csv`;
generated table: `results/boxd/summary.md`; failure log: `results/boxd/failure_injection.log`; raw
stage JSON/err logs on the host: `evidence/evidence-program/` (gitignored).

| Stage | Result | Evidence |
|---|---|---|
| Capture (N=100) | 100/100 OK; pause 5 / 8 / 9 ms (median/p95/worst, min 4); point ready 41 / 70 / 596 ms (min 33); pin wait 2,257 / 2,268 / 10,041 ms; marker planted + read back every trial; held.json guard checked (0 collisions, `target_unsure=false`); guest la57 true 100/100; per-trial pool + `MemAvailable` recorded | `results/boxd/capture_fork.csv` (`trial_id` `ep-cf-001`…`ep-cf-100`), `results/boxd/summary.md` |
| Fork (N=100) | 100/100 OK; start latency 98 / 121 / 141 ms (min 74); boot-disk copy 8 / 11 / 14 ms; every fork on a fresh network with `--egress eth0=none`, `dns=FAIL`, `tcp_1.1.1.1:80=FAIL`, `tcp_1.1.1.1:443=FAIL`, local DVWA HTTP/1.1 200 OK; guest la57 true 100/100 | `results/boxd/capture_fork.csv` (`run_kind=fork`), `results/boxd/summary.md` |
| Acquire (N=20) | 20/20 OK; AVML 0.21.0 (`e75597dc…4460`), dump 2,147,086,368 B each, 20 distinct sha256, in-fork == out-of-fork hash 20/20, provenance marker ok 20/20 (target token present, 0 other markers), la57 true 20/20; AVML wall 30,666 / 33,571 / 33,995 ms; copy-out 4,648 / 6,327 / 8,186 ms | `results/boxd/acquisition.csv` (`trial_id` `ep-aa-001`…`ep-aa-020`), `results/boxd/summary.md` |
| Analyze (N=20) | 15/20 full ground-truth match (banner/pslist/bash/malfind/YARA 20/20; sockstat 15/20 as noted above); Vol3 2.28.2 OCI LA57 via `vol5.py`, ISF `2cb4b7d0…30d52`, rules `76aa63d9…e8d0`; wall 70.6 / 84.6 / 85.4 s; peak RSS 2,061.9 MiB; analyst host `twin-a` (not an isolated analyst machine) | `results/boxd/analysis.csv` (`trial_id` `ep-aa-001`…`ep-aa-020`), `results/boxd/summary.md` |
| Failure injection (1 fault + recovery) | Fork VMM `pid 542799` SIGKILLed 1.2 s into AVML (30,969,856 B written): `twin acquire` rc=1 (`avml acquire failed in fork (exit 125)`), no dump copied out; fork exec fails rc=125; `vx machine get` still reported `running` (stale); original victim running, same id/address, HTTP 200, marker files present; point still `ready=true` pinned on worker-0; worker active; re-fork from the same point 7,166 ms after the kill (`start_ms=95`); retry acquire rc=0, sha256 `d5a9eb67…e6b`, hash_match + marker_ok true, 50,243 ms after the kill; ledger `failure.injected` seq 7 + `acquisition.retry` seq 8 | `results/boxd/failure_injection.log` |
| Mid-capture kill attempts (4) | Attempted `SIGKILL` of a disposable 512 MiB machine's VMM 2–30 ms after starting `vx machine capture` (pid resolved from the worker journal before the capture). Every capture completed first (capture RPC → `captured point` ≈ 10 ms; pause ≈ 5 ms): `vx machine capture` rc=0, point created, machine then stopped by the kill, no `unsure` region in `held.json`, victim still capturable afterwards (rc=0). We did not manage to land the kill inside the ~10 ms capture window; no corrupt point or poisoned held region was observed | `results/boxd/failure_injection.log` (`RESULT experiment2 …`), raw `midcap-*` in `evidence/evidence-program/fi1229235108/failure/` |

### Measured P0 run on twin-a (N=1, 2026-12-29, controlled scenario)

Single run, host `twin-a` (boxd 16 vCPU / 32 GiB, fra), CPU steal 0.02%, stock virtax 0.1.26, kernel
6.18.0-boxd6. Raw bundle: `evidence/p0/`; logs: `results/boxd/hour0.log`, `results/boxd/controls.log`.
These are N=1 observations (legacy rows in the CSVs with `trial_id` `p0-home324`).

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

### Measured P1 runs on twin-b (N=20 each, 2026-12-29/30, EFI Debian 13 victim, controlled scenario)

Host `twin-b` (boxd 16 vCPU / 32 GiB, fra, id `863009f0-f8d4-4f45-ba05-19f266905900`), stock virtax
0.1.26, EFI Debian 13 victim (`6.12.122+deb13-cloud-amd64`, `no5lvl`), mock C2 `p1-c2` `10.64.0.2:4444`,
network `p1-open`, analyst on the twin-b host. Scenario values: `results/boxd/p1-scenario.json`
(folded into `scenario/ground_truth.json` → `profiles.dvwa-beacon`).

| Stage | Result | Evidence |
|---|---|---|
| Branching replay (N=20) | **20/20 differential**; R1 fresh isolated net `eth0=none`: 3 attempts/run (60 total), 0 answered; R2 `p1-open` `eth0=all`: 6–7 attempts (123 total), 129 ACK lines; R1b `p1-open` `eth0=none`: 6–7 attempts (122 total), 126 ACK lines; `conntrack_method=flush` (`sudo conntrack -F`, table emptied, exit 1 quirk); capture call 6–13 ms, point ready 22–83 ms, fork create 114–258 ms; each run captured a `point_id` and forked 3 twins (`r1`/`r2`/`r1b` ids recorded per run) | `results/boxd/replay.csv` |
| Containment (N=20) | **20/20 pass**; egress `all → none` via API (flip 6–10 ms), curl `blocked_timeout` 20/20, DNS `nxdomain` 20/20 (after `resolvectl flush-caches`), original HTTP 200 20/20 and running 20/20, same-network peer reachable both directions 20/20, same-network C2 kept ACKing beacon 4–5 hits/6 s while contained; restored 20/20 | `results/boxd/containment.csv` |
| Remediation proof (N=20) | **20/20 differential** (`beacon_absent_app_200` patched vs `beacon_present_app_200` unpatched), **20/20 original untouched**, **20/20 rollback**; historical N=20 remediation patch sha `f3a29741…` (incident runs `996fb589…`; cold-boot N=20 `dc0ebe46…`); YARA recorded as measured: patched in-memory proof dump 1 rule hit / 4 offsets (freed pages), pslist beacon 0; after reboot (16,061 ms) 0 hits, pslist beacon 0, apache2 6, mariadbd 1, app 200; incident runs with YARA proof: inc-2 1 rule hit / 12 string hits in patched memory and 1 rule hit / 24 string hits after warm reboot (14,817 ms), quickstart inc-1 0/0 and 1 rule hit / 1 string hit (16,562 ms), inc-3 `--no-reboot-proof` (no YARA proof) — not a pass gate | `results/boxd/remediation.csv`, `results/boxd/p1-proof-summary.txt`, `results/boxd/p1-rbproof-summary.txt` |
| EFI acquisition + analysis (`acq1`/`acq2`/`acq3`) | `acq1` dump 2,109,784,032 B `sha256 6566be68…`, AVML 47.017 s, copy-out 8.878 s (226.6 MiB/s), hash match; Vol3 2.28.2 + ISF `a4c9265a…`: banner match, pslist beacon 13859 + apache2 ×6 + mariadbd, psaux cmdline, bash 4/4 GT lines, malfind 0 (expected), envars marker, YARA 1 rule hit (881 marker + 876 proto occurrences), provenance victim marker 15 / C2 marker 0 — ground truth true; `linux.sockstat` 0 TCP rows in `acq1`/`acq2` (transient connect socket); `acq3` with beacon `SIGSTOP`-frozen mid-`SYN_SENT`: row `beacon 13859 fd 3 TCP 10.64.0.5:49076 → 10.64.0.2:4444 SYN_SENT`, dump `7f03e415…`, AVML 51.788 s, hash match | `results/boxd/p1-analysis-summary.txt`, `results/boxd/p1-acq3-summary.txt`, `results/boxd/p1-scenario.json` |
| Ledger | case `p1-home128`, 10 entries; offline verify anchored rc=0; reference verifier rc=0; tamper at seq 7 `payload_hash_mismatch`; 9/10 truncation `tail_truncation` | `results/boxd/p1-ledger.jsonl`, `results/boxd/p1-checkpoint.json`, `results/boxd/p1-pubkey.txt` |
| Cleanup | `p1-cleanup.txt` final state = 0 machines / 0 points / 0 disks / 0 networks, pool 48 GiB free; `p1-final-state.txt` records the original machine's final state (no counts) | `results/boxd/p1-cleanup.txt`, `results/boxd/p1-final-state.txt` |
| One-command `twin incident` (N=2, hardening 2026-12-30) | **2/2 PASS** on twin-b EFI: `inc-4` (`dvwa-beacon-1798618788`, capture→summary 5m16s): capture pause 4 ms, point ready 100 ms, fork 251 ms + guest ready 1,463 ms on fresh network (members 1, public ports 0, egress none), full-zero `twin-memcap` 1.0.0 dump 2,143,334,496 B `sha256 51517f21…7fff01` in==out (wall 45,827 ms, copy-out 10,263 ms, coverage ok sha `5170461f…`), analysis wall 71,025 ms (pslist 111 / bash 8 / sockstat 231 / malfind 0; YARA 4.6.0 + YARA-X 1.25.0 both 1 rule hit / 10,816 strings, agreement true), replay 1/1 (R1 3/0, R2 6/7, R1b 5/6), contain flip 8 ms (curl `blocked_timeout`, DNS `nxdomain`, HTTP 200, peer reachable, running, restored; outbound-only), remediate incident patch sha `996fb589…` (differential, original untouched, rollback), cold-boot proof dump 985,708,416 B (AVML 30,366 ms, copy-out 5,390 ms; YARA 4.6.0 0 / YARA-X 1.25.0 0, pslist rows 106 beacon 0, marker 0/0, hash match, boot_id changed), historical 8-entry ledger (pre-`point.proof`) head `e4e6fdba…6e4383`, root `a1fdc872…f0e18ea5`, key fp `9c9b786f1f584d45`, RFC 3161 genTime `2026-12-30T08:25:08Z` token 6,635 B, anchored verify exit 0, tamper line 2 `payload_hash_mismatch` + `tail_truncation` detected; cleanup 2 machines / 1 network / 1 point. `inc-5` (`dvwa-beacon-1798619110`, capture→summary 5m45s, `--replay-runs 2`): capture pause 6 ms, point ready 91 ms, fork 219 ms + guest ready 1,429 ms, dump 2,143,334,496 B `sha256 a3abaeea…2e2a8f` in==out (wall 46,463 ms, copy-out 12,937 ms, coverage sha `ac48c2f3…`), analysis wall 72,185 ms (pslist 112 / bash 8 / sockstat 231 / malfind 0; both engines 1 rule hit / 10,623 strings, agreement true), replay 2/2 (R1 5/0, R2 10/16, R1b 12/14), contain flip 5 ms, remediate differential/original untouched/rollback, cold-boot proof dump 1,019,262,912 B (AVML 30,993 ms, copy-out 6,781 ms; YARA 0 1,240 ms / YARA-X 0 154 ms, pslist rows 104 beacon 0, marker 0/0, hash match, boot_id changed), historical 8-entry ledger (pre-`point.proof`) head `f929c25f…bf037`, root `c8583f22…bebaec`, key fp `723f6586daef3e4f`, genTime `2026-12-30T08:30:58Z` token 6,636 B, anchored verify exit 0, tamper + truncation detected; cleanup 2 machines / 1 network / 1 point. Historical `inc-2`/`inc-3` (2026-12-29) in `results/boxd/incident/inc-2/`, `inc-3/` | `results/boxd/incident/inc-4/`, `results/boxd/incident/inc-5/` |

## 3. Artifact schemas (`results/boxd/`)

All CSVs are committed raw with a header row. Timestamps are UTC (`YYYY-MM-DDTHH:MM:SSZ`). No tokens,
API keys, dumps or personal data in any file. Every row carries a `trial_id` column: legacy rows keep
`p0-home324` (twin-a P0) or `tf5-twinb` (twin-b EFI rows 1–3 in `acquisition.csv`); evidence-program
rows use `ep-cf-NNN` (capture + fork rows of one trial share the id) and `ep-aa-NNN` (acquisition +
analysis rows of one run share the id). Rows are appended idempotently by `scripts/bench_emit.py
append` (existing rows and legacy values are preserved). `results/boxd/summary.md` is generated from
the CSVs by `scripts/bench_emit.py summary`. `results/boxd/controls.log` and
`results/boxd/hour0.log` keep the twin-b EFI section followed by the twin-a P0 section. The full
twin-a P0 raw bundle is in `evidence/p0/`; the case signing key and the 2.1 GB dumps are not committed.

### `capture_fork.csv` (E1, N ≥ 100 trials)

`trial_id,trial,run_kind,machine,point_id,fork_id,capture_pause_ms,point_ready_ms,fork_start_ms,host,cpu_steal_pct,notes`

- `run_kind` ∈ `capture`, `fork`; capture rows fill `capture_pause_ms` and `point_ready_ms`; fork rows
  fill `fork_start_ms` (from `vx machine create --point ... --wait` start to the machine answering).
- `notes` carries `status=ok|fail`, `wall_ms`, `pinned_wait_ms`, `marker_pid`, `marker_readback`,
  `guest_la57`, `held_guard`, `pool_before`/`pool_after` (or `pool_after_fork`), `mem_avail_mib` for
  capture rows; `disk_copy_ms`, `address`, `network`, `egress`, `guest_la57`, `dns`,
  `tcp_1.1.1.1:80`, `tcp_1.1.1.1:443`, `local_service`, `pool_after_fork`, `mem_avail_mib` for fork rows.
- `host`: boxd machine id/name; `cpu_steal_pct`: measured once per case (60 s steal probe);
  `notes`: anomalies (e.g. #3051 slow first writes, #2966 marker result).
- Report median, p95, worst, N and steal in the table above; `X/Y` valid trials.

### `acquisition.csv` (E2, N ≥ 20)

`trial_id,run,trial_at,fork_id,tool,tool_version,tool_sha256,dump_size_bytes,sha256_in_fork,sha256_out_of_fork,hash_match,proc_version,la57_flag,provenance_marker_ok,started_at,ended_at,wall_ms,notes`

`run` is assigned sequentially on append (legacy twin-b EFI rows 1–3, P0 row 4, evidence-program
runs 5–24). `notes` carries `status=ok|fail`, `capture_pause_ms`, `point_ready_ms`, `pinned_wait_ms`,
`fork_start_ms`, `copyout_ms`, `upload_ms`, `in_fork_path`, marker token/occurrences and other-marker
counts, `la57_lines`.

### `analysis.csv` (E3, N ≥ 20)

`trial_id,run,analyst_machine_id,volatility_version,isf_sha256,rules_sha256,banner_match,plugins_run,pslist_match,bash_match,sockstat_match,malfind_expected,yara_hits,yara_rule,ground_truth_match,wall_ms,peak_rss_kb,notes`

`ground_truth_match` is `true` only when the expected findings in `scenario/ground_truth.json` are all
present (or honestly absent, e.g. `malfind` empty for the userland beacon). `notes` carries
`status=ok|fail`, `rc`, `path`, `capture_pause_ms`, `fork_start_ms`, `avml_wall_ms`, `copyout_ms`,
plugin row counts and `yara_rule_hits`; the analyst host is recorded (`twin-a`).

### `replay.csv` (E4, N ≥ 20)

`run,point_id,r1_twin_id,r1_network,r1_egress,r1_attempts,r1_answered,r2_twin_id,r2_network,r2_egress,r2_attempts,r2_answered,r1b_twin_id,r1b_egress,r1b_attempts,r1b_answered,conntrack_method,differential_ok,notes`

`conntrack_method` ∈ `flush`, `wait_2min`. `differential_ok` = R1 answered 0, R2 answered ≥ 1,
R1b answered ≥ 1 (same-network probe). `notes` carries `cap_ms`, `ready_ms`, `fork_ms`, `window_ms`,
`sent_delta`, `orig_http`, `c2_ips` per run; the twin-b rows used `flush` (`sudo conntrack -F`,
table emptied; conntrack-tools 1.4.8 prints `invalid parameters` after emptying on kernel 6.18).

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

The log also carries `RESULT` lines parsed into `summary.md`, and a note on the discarded first
attempt of 2026-12-29 23:42 UTC (a script copy error selected the original victim's VMM and then the
worker process; systemd restarted the worker; the run was discarded and re-executed with the
journal-based VMM mapping).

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

**Measured on twin-a (2026-12-29 23:56 UTC, case `ep-fi1229235108`; `results/boxd/failure_injection.log`):**

- Fault: fork `mch_68ad2613294102151ba1` (from point `pnt_837293d8372bccc0b2ad`), AVML running for
  1.2 s (30,969,856 B written to `/mem-twin.lime`), fork VMM `pid 542799`
  (`vmm.18f5dec43d125426.sock`, resolved from the worker journal as the spare consumed at fork start)
  SIGKILLed with `sudo -n kill -9 542799`.
- Effect: worker logged `a vmm was ended by a signal this worker did not send … signal=9`; `twin
  acquire` returned rc=1 (`avml acquire failed in fork (exit 125): the machine's worker, or init in
  the machine, does not answer`); no dump was copied out; `vx machine exec` on the fork failed rc=125
  while `vx machine get` still reported `phase=running` (stale control-plane state); the worker
  marked the fork's VMM gone. The original victim stayed `running` with the same id/address, HTTP 200
  and its marker files; `vx point get` showed the point still `ready=true`, pinned on `worker-0`; the
  worker service stayed active.
- Recovery: re-fork from the same point 7,166 ms after the kill (`start_ms=95`), `twin acquire` rc=0,
  dump 2,147,086,368 B, sha256 `d5a9eb67be842c06bd023975644bcdb159c5383212e76c044b0c354b4a957e6b`,
  `hash_match=true`, `provenance_marker_ok=true`, 50,243 ms after the kill; ledger entries
  `failure.injected` (seq 7) and `acquisition.retry` (seq 8) appended and the 10-entry ledger verified
  offline (`OK (unanchored)`).
- Data loss: none on the original or the point; the failed attempt produced no host dump (discarded
  by construction). Mid-capture kill attempts (4, 2–30 ms delays) all completed the capture first
  (~10 ms capture RPC) — recorded honestly in the log.

## 5. CI and reproducibility

- `.github/workflows/ci.yml` runs on push/PR: `cargo fmt --check`, `cargo clippy --all-targets
  --all-features -- -D warnings`, `cargo test --all-targets`, the explicit tamper suite, the
  clean-shell `scripts/demo.sh`, `make bench`, and uploads `results/local/`.
- Live boxd E2E cannot run on a GitHub-hosted runner (needs a boxd machine with nested KVM and the
  virtax 0.1.26 install). It is a scripted job: `scripts/p0-quickstart.sh` on the boxd machine runs
  the P0 loop (capture → fork acq-1 → acquire → analyze → control forks → checkpoint →
  verify/tamper/truncation → cleanup → emit), and `scripts/bench-evidence.sh` runs the evidence
  program (`MODE=all|setup|capture-fork|acquire-analyze|failure|summarize|cleanup`; `CF_N=100`,
  `AA_N=20`, `CF_START`/`AA_START` to resume). `make evidence` calls it. It writes rows to
  `results/boxd/{capture_fork,acquisition,analysis}.csv` via `scripts/bench_emit.py append`, writes
  `results/boxd/failure_injection.log`, regenerates `results/boxd/summary.md`, and keeps raw stage
  JSON/err logs under `evidence/evidence-program/<run>/` (gitignored; no dumps or keys).
- `make bench` runs `scripts/bench.sh` (local ledger microbenchmark, labelled
  `scope: local-microbench:not-tier1-evidence`).
- Clean-shell repro: `./scripts/demo.sh` (ledger + tamper + reference verifier, 19/19 checks) works
  today on a clean checkout. The boxd one-command quickstart is `scripts/p0-quickstart.sh` (N=1 run
  log in `evidence/p0/logs/p0-twin-a-run.log`); the evidence bench is `scripts/bench-evidence.sh`.
- A fresh-host rerun of `make evidence` (the N=100/N=20 bench) remains `TODO(evidence)`; the
  fresh-host incident quickstart is done (see E14 and `docs/quickstart-validation.md`).

## 6. Video

Script and timing: `docs/demo-script.md` (≤ 3:00, hard cap 180 s). **Recorded:** `docs/media/virtax-twin-demo.mp4` — 178.0 s (2:58), 1280x720, H.264 High / yuv420p, 10 fps, faststart, 2,327,713 B (2.22 MiB), sha256 `733cb1da21aca3c000cf86aa4b5922e820f37f76f5103cd9182e3841396adf01`; poster `docs/media/poster.png`; beat sheet `docs/media/beat-sheet.md`. Rendered from the real boxd evidence above (13 beats: hook + exact HOME-134 §4 claim + qualifier, problem/status quo, controlled scenario, capture/fork, acquisition + failure injection, analysis, replay, containment, remediation + cold-boot proof, hardening — five limits removed, ledger verify/tamper + RFC 3161 anchor, numbers table, limits/closing; host, N, steal, date UTC and commit on screen). On-screen text lives in `scripts/video_content.py` and every string passes `scripts/check_claims.py`; regenerate with `make video` (`scripts/make-video.py`, ImageMagick frames + ffmpeg). The raw logs referenced in the video are committed under `results/boxd/`.

## 7. Negative / control tests (must appear in the evidence)

1. **No egress control (R2):** same point on the mock-C2 network (`p1-open`; `open-1` in the P0 run), `--egress eth0=all` reaches internet / mock C2.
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

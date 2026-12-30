# Virtax Twin

[![CI](https://github.com/Satianurag/virtax-twin/actions/workflows/ci.yml/badge.svg)](https://github.com/Satianurag/virtax-twin/actions/workflows/ci.yml) · **[github.com/Satianurag/virtax-twin](https://github.com/Satianurag/virtax-twin)** — public repo, branch `main`; first CI run green: [actions/runs/52681455871](https://github.com/Satianurag/virtax-twin/actions/runs/52681455871).

> "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, acquires and analyses memory inside it, replays the attack on branches, proves the fix in a patched twin, and verifies the evidence offline; as of 2026-12-29 we found no shipping product that does this full loop, though adjacent tools cover parts of it."

**Status: full loop end-to-end, all stages real, one-command incident run (2026-12-30).** The Rust `twin` CLI implements real `capture`, `fork`, `acquire`, `analyze`, `marker-check`, `replay`, `contain`, `remediate` and the one-command `twin incident` loop against stock virtax 0.1.26, plus the Ed25519 hash-chained ledger, Merkle checkpoints, offline verifier and 21-case tamper suite.

Measured on boxd machines in the controlled benign scenario (host recorded, raw rows under [results/boxd/](results/boxd/)):
- `twin-a` OCI, 2026-12-29/30: P0 loop N=1; **N=100 capture/fork** (100/100 each; capture pause median 5 ms / p95 8 ms / worst 9 ms, fork ready 98 / 121 / 141 ms, steal 0.02%); **N=20 in-fork acquisition** (20/20 hash-match + provenance marker, AVML wall 30,666 ms median); **N=20 Volatility 3 + YARA analysis** (ground truth **15/20** — banner/pslist/bash/malfind/YARA 20/20, `linux.sockstat` 15/20 timing-sensitive); failure injection (SIGKILL fork VMM mid-AVML → re-fork + retry OK, original untouched).
- `twin-b` EFI Debian 13, 2026-12-29/30: **N=20 branching replay** (20/20 differential), **N=20 containment** (20/20 pass; outbound-internet only, not lateral isolation), **N=20 remediation proof** (20/20 differential, original untouched, rollback; YARA hits on patched memory recorded as measured), and two one-command `twin incident --scenario dvwa-beacon --case <dir>` runs, both PASS: `inc-2` (6m28s, replay 1 run, YARA reboot proof) and `inc-3` (4m36s, replay 2 runs, `--no-reboot-proof`), each an 8-entry ledger verified offline with tamper + truncation detected and cleanup back to 2 base machines / 0 points / 1 network / 6 disks.

OCI image packaging remains `TODO(evidence)`; the demo video is recorded — [docs/media/virtax-twin-demo.mp4](docs/media/virtax-twin-demo.mp4) (174.0 s, 1280x720, H.264, sha256 `e1eda6f5a7005f3144e3243581a13c584a9963134f54ab79a7155002a2fc93bb`), poster [docs/media/poster.png](docs/media/poster.png), beat sheet [docs/media/beat-sheet.md](docs/media/beat-sheet.md). Public CI is green on GitHub: [run 52681455871](https://github.com/Satianurag/virtax-twin/actions/runs/52681455871). The clean-host rerun is done: on 2026-12-30 a wiped `twin-a` went from SSH-only to a verified 8-entry `twin incident` PASS in **21m59s** ([docs/quickstart-validation.md](docs/quickstart-validation.md)).

## What it does

- **Capture without an agent on the original** — `twin capture` takes a memory + CPU + devices + disks **point** of a live virtax machine (stock virtax 0.1.26). No agent is installed on the original machine.
- **Fork, acquire, analyse, replay, contain, remediate** — the twin is forked from the point onto a **fresh network** with explicit `--egress eth0=none`; memory acquisition runs **inside the disposable fork** (AVML → `/proc/kcore`); Volatility 3 + YARA run against the acquired dump with recorded tool/ISF/rule hashes (on the boxd host; an isolated analyst OCI machine is planned packaging, `TODO(evidence)`); branching replay compares an isolated twin with a mock-C2-answering control twin and a same-network probe; containment cuts the original's outbound internet with `vx machine egress <machine> eth0 --none` and verifies curl/DNS/health/peer checks; remediation is proven in a patched twin (probe fails on the patched proof twin, passes on the unpatched one, original untouched; YARA hits on patched memory recorded as measured) and the original is never auto-patched.
- **One command for the whole loop** — `twin incident --scenario dvwa-beacon --case <dir>` runs preflight → capture → fork → acquire → analyze → replay → contain → remediate → checkpoint → offline verify → tamper/truncation self-checks and writes `summary.json` + `summary.md` into the case directory.
- **Seal and verify offline** — every stage appends a hash-chained Ed25519 entry to a case ledger; signed Merkle checkpoints anchor the head; `twin verify` runs offline against a **pinned** public key and fails at the exact line / seq on tamper, including tail truncation and re-signed-chain attacks.

Wording that must stay attached to "agentless": **agentless on the original; acquisition runs inside the fork.** There is no hypervisor-level memory dump in the 0.1.26 API; the point is the primary evidence and the dump is a fork-acquired replica.

## How to run (60 seconds, real today)

```bash
cargo build --release
./scripts/demo.sh        # clean-shell ledger + tamper demo: 19/19 checks pass
make test                # 65 tests: 37 unit + 5 CLI roundtrip + 2 Merkle vectors + 21 tamper
make bench               # local ledger microbenchmark -> results/local/ledger-bench.txt
./target/release/twin --help
./target/release/twin verify --help
./target/release/twin fork --point p-1 --name acq-1 --network twin-isolated --egress eth0=none
```

On the boxd machine (repo copy with `vx` and the case binaries), `./scripts/p0-quickstart.sh` runs the full P0 loop — build, 60 s steal probe, keygen/ledger init, victim + mock C2 + scenario setup, capture → fork `acq-1` → acquire → analyze, negative-control forks, checkpoint → offline verify → tamper/truncation tests, cleanup, and evidence emission. Raw output from the 2026-12-29 run is in [evidence/p0/](evidence/p0/).

### Fresh-host quickstart (clean boxd machine → verified incident)

From a clean boxd machine (SSH access only) to a verified 8-entry incident ledger, follow [docs/fresh-host-quickstart.md](docs/fresh-host-quickstart.md): host headers + Docker forwarding rules, `virtax-install up` 0.1.26 single-node (pinned `version = "0.1.26"`), `vx` 0.1.26, the repo build (Rust), `scripts/setup-efi-tools.sh` (AVML 0.21.0, Volatility 3 2.28.2, YARA, Debian 6.12.122 ISF), `scripts/build-efi-image.sh` + `scripts/build-efi-seed.sh`, scenario staging, `scripts/efi-scenario-up.sh` + `scripts/p1-setup-scenario.sh`, then `twin incident --scenario dvwa-beacon --case <dir>`. Measured 2026-12-30 on a wiped `twin-a`: **21m59s** from the first setup command to the offline-verified incident (25m32s including standalone `efi-analyze.sh`/`efi-collector.sh` checks and cleanup). Commands, wall times, deviations fixed and remaining gaps: [docs/quickstart-validation.md](docs/quickstart-validation.md); raw log: [results/boxd/quickstart.log](results/boxd/quickstart.log); case evidence: [results/boxd/quickstart/](results/boxd/quickstart/).

### One-command incident run on the EFI cluster

Prerequisites on the boxd host: stock virtax 0.1.26 single-node with `vx` on `PATH` and `VIRTAX_API`/`VIRTAX_API_KEY` set; the repo copy built with `cargo build --release`; the EFI scenario up (`scripts/efi-scenario-up.sh` creates network `p1-open`, mock C2 `p1-c2` at `10.64.0.2:4444`, victim `p1-victim` at `10.64.0.3` from the customized Debian 13 EFI image, and writes `~/p1/state.env`; `scripts/p1-setup-scenario.sh` installs DVWA 2.5, the benign beacon, the cron fixture, bash-history ground truth and the mock C2 listener); SSH key `~/.ssh/twin_efi` for `twin@<guest-ip>`; tools `avml`, `vol` (Volatility 3 2.28.2 venv), ISF `6.12.122+deb13-cloud-amd64.json`, `yara` on the host. The from-zero setup commands are in [docs/fresh-host-quickstart.md](docs/fresh-host-quickstart.md).

```bash
./target/release/twin incident --scenario dvwa-beacon --case ~/cases/inc-1 --replay-runs 1
# flags: --replay-runs N (default 1), --no-reboot-proof (skip the rebooted YARA proof)
# case dir gets: case.key (0600, never commit), case.pub, ledger.jsonl, checkpoint.json,
#   verify.json, tamper/, summary.json, summary.md, stage-*.json, state.json
# summary.md ends with the verdict, every stage's measured values, ledger head/root, verify + tamper
#   results and cleanup counts (machines/points/networks/disks left)
```

Scenario profile: `scenario/ground_truth.json` → `profiles.dvwa-beacon` (victim/mock-C2/network, expected analysis values, replay/containment/remediation specs, measured P1 numbers). The EFI Guest transport uses host→guest SSH because EFI guests have no virtax guest channel; OCI machines use `vx machine exec/fs` (auto-detected). Measured runs and raw case summaries are in [results/boxd/incident/](results/boxd/incident/).

Real ledger commands:

```bash
twin keygen --out case-1                               # case-1.key (0600) + case-1.pub
twin ledger init --ledger ledger.jsonl --case incident-1 --key case-1.key
twin ledger append --ledger ledger.jsonl --key case-1.key --kind point.captured --payload '{"point_id":"pt-1"}'
twin ledger checkpoint --ledger ledger.jsonl --key case-1.key --out checkpoint.json
twin verify --ledger ledger.jsonl --pubkey "$(cat case-1.pub)" --checkpoint checkpoint.json
# tamper a byte, truncate the tail, or re-sign with another key -> verify exits 1 at the exact line/seq
python3 scripts/verify_reference.py --ledger ledger.jsonl --pubkey "$(cat case-1.pub)" --checkpoint checkpoint.json
```

`twin verify` exit codes: `0` verified (anchored), `1` verification failed (tamper / truncation / rewrite / bad signature), `2` usage or I/O error, `3` chain intact but unanchored (no checkpoint supplied; tail truncation is not detectable). Pin the public key **out-of-band** (not from the ledger folder) and store `checkpoint.json` outside the ledger directory; see [docs/ledger.md](docs/ledger.md).

## What is new — built during the hackathon vs pre-existing

**Built during the hackathon (29–30 Dec 2026):** everything in this repository — the Rust `twin` CLI, the evidence-ledger format (TCJ canonical JSON, domain-separated SHA-256 chain, Ed25519 signatures, RFC 6962-style Merkle checkpoints + inclusion proofs), the offline verifier, the independent Python reference verifier, the 21-case tamper suite, the stage plans for the boxd side, the controlled-scenario fixtures, and all docs.

**Pre-existing (not ours):** virtax 0.1.26 and its `vx` CLI/API (boxd), Volatility 3, AVML, YARA, LiME, OWASP Juice Shop and DVWA (scenario apps), and the Rust crates listed in [NOTICE](NOTICE). No code was copied from virtax core or kernel; this repo is Apache-2.0 and builds against virtax's Apache-2.0 SDK/CLI/API edge.

**What is new in the full loop:** an integrated workflow — live point → egress-isolated fork on a fresh network → in-fork acquisition → Volatility 3/YARA → branching replay → containment → remediation proof in a twin → hash-chained Ed25519 ledger with offline verification — which as of 2026-12-29 we did not find in any shipping product (adjacent tools cover parts of it; see [docs/claims.md](docs/claims.md)).

## How it uses virtax under the hood

| Load-bearing primitive | Use in Twin | Negative / control test (N=1 on twin-a; N=100/20 evidence program on twin-a; N=20 replay/containment/remediation on twin-b EFI) |
|---|---|---|
| **Point** (`vx machine capture`, `vx point wait`, `vx point pin`) | Freezes memory + CPU + devices + disks at one instant; point retained as primary evidence | Without the point there is no twin to fork |
| **Fork from point + CoW disk copy** (`vx disk copy`, `vx machine create --point`) | Disposable acquisition/replay/remediation twins; new address/MAC/hostname per fork | Fork on the original network without `--egress eth0=none` reaches production peers |
| **Network + per-device egress** (`vx network create`, `--net eth0=<fresh>`, `--egress eth0=none`, `vx machine egress`) | Fresh network per case; outbound internet cut on the twin and on the original at containment | Negative-control twin with `--egress eth0=all` on its own network reaches the internet/mock C2; egress-none twin on the same network as mock C2 still reaches it (why a separate network is required) |
| **Pins + cluster events** | Keeps the active point whole on the single worker; event positions anchored in the ledger | — |
| **Host/guest services (P1, optional)** | `after-start-from-point` hook / optional collector; not used in P0 | `virtax-install up` restarts nodes; EFI machines take no guest services |

No core patches; stock virtax 0.1.26 pinned; single boxd machine, single node, x86-64. Exact commands and API calls are in [docs/architecture.md](docs/architecture.md). The P0 stages were run on `twin-a` on 2026-12-29; raw logs and CSVs are in [results/boxd/](results/boxd/) and [evidence/p0/](evidence/p0/).

## Evidence index

| Evidence | N | Result | Link |
|---|---:|---|---|
| Ledger tamper suite (edit byte, kind, signature, reorder, delete, duplicate, truncate tail, re-sign with wrong key, key-holder rewrite, forged append, tampered checkpoint, wrong pinned key, corrupt JSON, case mismatch, float payload, append-to-tampered) | 21 cases | **21/21 pass** | [tests/tamper.rs](tests/tamper.rs), [results/local/tamper-suite.txt](results/local/tamper-suite.txt) |
| Clean-shell demo (ledger + tamper + independent verifier) | 19 checks | **19/19 pass** | [scripts/demo.sh](scripts/demo.sh), [results/local/demo-run.txt](results/local/demo-run.txt) |
| Independent Python reference verifier (stdlib only, pure-Python Ed25519) | clean + edited + truncated | agrees with `twin verify` | [scripts/verify_reference.py](scripts/verify_reference.py), [tests/ledger_roundtrip.rs](tests/ledger_roundtrip.rs) |
| Cross-language Merkle vectors (n = 0..5) | 6 sizes | match | [tests/merkle_vectors.rs](tests/merkle_vectors.rs) |
| Local ledger microbenchmark (1000 entries; Apple M1 Pro; **local only, not Tier-1 evidence**) | 1000 | append median 0.028 ms; verify 0.044 ms/entry | [results/local/ledger-bench.txt](results/local/ledger-bench.txt) |
| P0 capture/fork on twin-a (single controlled run; host + steal recorded) | 1 | capture pause **5 ms**, point ready **1374 ms**, fork start **127 / 126 / 90 ms** (3 forks), steal 0.02% | [results/boxd/capture_fork.csv](results/boxd/capture_fork.csv), [results/boxd/hour0.log](results/boxd/hour0.log), [evidence/p0/](evidence/p0/) |
| Capture/fork pause trials on twin-a (N≥100; median/p95/worst; steal + host) | 100 | **100/100 captures, 100/100 forks**; capture pause **5 / 8 / 9 ms**, point ready **41 / 70 / 596 ms**, fork ready **98 / 121 / 141 ms** (median/p95/worst), steal 0.02%; fork isolation checks OK 100/100 | [results/boxd/capture_fork.csv](results/boxd/capture_fork.csv), [results/boxd/summary.md](results/boxd/summary.md) |
| P0 in-fork acquisition on twin-a (single run; AVML 0.21.0) | 1 | 2,147,086,368 B; in-fork == out-of-fork sha256; marker 43 occurrences, other markers 0; **1/1** | [results/boxd/acquisition.csv](results/boxd/acquisition.csv), [evidence/p0/](evidence/p0/) |
| Acquisition + analysis on twin-a (N≥20; ground-truth match) | 20 | **20/20** acquisition hash-match + provenance marker (AVML wall 30,666 ms median); analysis ground truth **15/20** (banner/pslist/bash/malfind/YARA 20/20; `linux.sockstat` 15/20 timing-sensitive); wall 70.6 s median, peak RSS 2,061.9 MiB | [results/boxd/acquisition.csv](results/boxd/acquisition.csv), [results/boxd/analysis.csv](results/boxd/analysis.csv), [results/boxd/summary.md](results/boxd/summary.md) |
| P0 Volatility 3 + YARA analysis on twin-a (single run; Vol3 2.28.2 OCI LA57 path, ISF + rules hashes recorded) | 1 | banner/pslist/bash/sockstat/malfind/YARA ground-truth **1/1**; wall 71,122 ms; peak RSS 2,111,404 KiB; analyst host `twin-a` | [results/boxd/analysis.csv](results/boxd/analysis.csv), [evidence/p0/analysis/](evidence/p0/analysis/) |
| EFI stock Volatility 3 path on twin-a (`mem-efi2.lime`, Debian 6.1.0-59 ISF, Vol3 2.28.2) | 1 | banner/bash/malfind/ground-truth **1/1**; wall 37,151 ms; peak RSS 2,073,756 KiB | [evidence/p0/efi-analyze-result.json](evidence/p0/efi-analyze-result.json) |
| P0 ledger + #2966 marker guard on twin-a | 7 entries | offline verify **VERIFIED**; tamper refused at line 4 seq 3 (`payload_hash_mismatch`); tail truncation refused (`tail_truncation`); `marker-check` refused a wrong-machine dump (exit 5) | [evidence/p0/ledger.jsonl](evidence/p0/ledger.jsonl), [evidence/p0/verify-clean.json](evidence/p0/verify-clean.json), [evidence/p0/verify-tamper.json](evidence/p0/verify-tamper.json), [evidence/p0/verify-trunc.json](evidence/p0/verify-trunc.json) |
| P0 negative/control tests on twin-a (egress-none isolation, open control, same-network probe, original untouched, mock C2 log, provenance refusal) | 22 checks | **22/22 PASS** | [results/boxd/controls.log](results/boxd/controls.log) |
| Branching replay differential on twin-b EFI (R1 blocked / R2 answered / R1b same-network reached) | 20 | **20/20 differential**: R1 3 attempts/run 0 answered (60 total); R2 123 attempts / 129 ACK lines; R1b 122 / 126; `conntrack -F` every run; capture call 6–13 ms, point ready 22–83 ms, fork create 114–258 ms | [results/boxd/replay.csv](results/boxd/replay.csv), [results/boxd/p1-scenario.json](results/boxd/p1-scenario.json) |
| Containment checks on twin-b EFI (outbound cut, DNS, original health, same-network peer) | 20 | **20/20 pass**: flip 6–10 ms, curl `blocked_timeout`, DNS `nxdomain`, HTTP 200, running, peer reachable both ways; same-network C2 kept ACKing beacon 4–5 hits/6 s while contained; restored 20/20 | [results/boxd/containment.csv](results/boxd/containment.csv) |
| Remediation proof on twin-b EFI (patched probe fails / unpatched passes / original untouched / rollback) | 20 | **20/20 differential, 20/20 original untouched, 20/20 rollback**; patch sha `f3a29741…`; YARA recorded as measured (P1: in-memory 1 rule hit / 4 offsets, after reboot 0 hits; incident runs: in-memory 0 hits, after reboot 1 rule hit / 1–2 string offsets) | [results/boxd/remediation.csv](results/boxd/remediation.csv), [results/boxd/p1-proof-summary.txt](results/boxd/p1-proof-summary.txt), [results/boxd/p1-rbproof-summary.txt](results/boxd/p1-rbproof-summary.txt) |
| EFI scenario acquisition + Vol3/YARA analysis on twin-b (`acq1`/`acq3`) | 2 dumps | dump 2,109,784,032 B `sha256 6566be68…`, AVML 47.017 s, copy-out 8.878 s (226.6 MiB/s); banner, pslist, psaux, bash 4/4, malfind 0, envars, YARA 1 rule hit, provenance marker 15/0 — ground truth true; `acq3` (SIGSTOP mid-`SYN_SENT`) recovered the `linux.sockstat` row `10.64.0.5:49076 → 10.64.0.2:4444 SYN_SENT` | [results/boxd/p1-analysis-summary.txt](results/boxd/p1-analysis-summary.txt), [results/boxd/p1-acq3-summary.txt](results/boxd/p1-acq3-summary.txt), [results/boxd/p1-scenario.json](results/boxd/p1-scenario.json) |
| One-command `twin incident --scenario dvwa-beacon --case <dir>` on twin-b EFI | 2 | **both PASS** — `inc-2` 6m28s (replay 1/1: R1 3/0, R2 5/8, R1b 5/7; capture pause 5 ms; AVML 48.4 s; analysis GT true; contain flip 12 ms; remediate patched/unpatched differential, original untouched, rollback; YARA pre-fix 1 / in-memory 1 / after reboot 1 rule hit, pslist beacon 0; 8-entry ledger verified, tamper + truncation detected); `inc-3` 4m36s (`--replay-runs 2 --no-reboot-proof`: replay 2/2, R1 5/0, R2 10/16, R1b 12/14; contain flip 5 ms; remediate differential; 8-entry ledger verified) | [results/boxd/incident/inc-2/summary.md](results/boxd/incident/inc-2/summary.md), [results/boxd/incident/inc-3/summary.md](results/boxd/incident/inc-3/summary.md) |
| Fresh-host quickstart: wiped `twin-a` → verified incident | 1 | **PASS** — 21m59s from clean host to verified incident (25m32s with standalone `efi-analyze.sh`/`efi-collector.sh` and cleanup); incident 7m18s, capture pause 8 ms, dump 2,109,784,032 B `sha256 1e3cda00…` in==out, AVML 51.6 s, analysis GT true (pslist 110 / bash 8 / sockstat 231 / malfind 0 / YARA 1 rule 160 strings), replay 1/1 (R1 3/0, R2 5/8, R1b 6/7), contain flip 6 ms, remediate differential + original untouched + rollback, 8-entry ledger verified anchored (head `d5edef1b…`, root `301372e6…`), tamper + truncation detected; preflight recorded `scenario_beacon_sha_match=false` for the rebuilt beacon (`fcd55dbe…` vs twin-b `ee17247a…`, non-gating) | [docs/quickstart-validation.md](docs/quickstart-validation.md), [results/boxd/quickstart.log](results/boxd/quickstart.log), [results/boxd/quickstart/](results/boxd/quickstart/) |
| Failure injection (kill -9 fork VMM mid-acquisition → retry succeeds, original untouched) | 1 fault + recovery | SIGKILL fork VMM 1.2 s into AVML → acquire rc=1, no dump copied; original HTTP 200 untouched; re-fork 7,166 ms + retry acquire 50,243 ms, hash + marker OK; 4 mid-capture kill attempts completed capture first | [results/boxd/failure_injection.log](results/boxd/failure_injection.log) |
| CI (fmt, clippy, tests, tamper suite, demo, local bench) | — | **DONE** — first public run green on GitHub Actions: [run 52681455871](https://github.com/Satianurag/virtax-twin/actions/runs/52681455871) (workflow `ci`, job `fmt + clippy + tests + ledger tamper suite`, conclusion success) | [.github/workflows/ci.yml](.github/workflows/ci.yml), [github.com/Satianurag/virtax-twin](https://github.com/Satianurag/virtax-twin) |
| Demo video ≤ 3:00 | 174 s | **DONE** — 1280x720 H.264 High / yuv420p MP4, 174.0 s (2:54, ≤180 s), 10 fps, faststart, 2,192,129 B (2.09 MiB), sha256 `e1eda6f5a7005f3144e3243581a13c584a9963134f54ab79a7155002a2fc93bb`; poster `docs/media/poster.png` (sha256 `411f849e…f5cf7`); claim-checked on-screen text, rendered from real boxd evidence by `make video` | [docs/media/virtax-twin-demo.mp4](docs/media/virtax-twin-demo.mp4), [docs/media/poster.png](docs/media/poster.png), [docs/media/beat-sheet.md](docs/media/beat-sheet.md), [docs/demo-script.md](docs/demo-script.md) |

Program rules, column definitions and artifact paths: [docs/evidence-program.md](docs/evidence-program.md). The complete claim → evidence map (and the never-say list) is [docs/claims.md](docs/claims.md).

## Limits & non-goals (honest)

- **All stages real; packaging still open.** Every stage runs against stock virtax 0.1.26 and `twin incident` runs the loop in one command. Still `TODO(evidence)`: OCI image packaging (acquisition/analyst images are not built as OCI images; tools run in-fork / on the host). Public CI is green on GitHub ([run 52681455871](https://github.com/Satianurag/virtax-twin/actions/runs/52681455871)). The demo video is recorded: [docs/media/virtax-twin-demo.mp4](docs/media/virtax-twin-demo.mp4) (174.0 s, 1280x720, H.264/yuv420p, sha256 `e1eda6f5…2fc93bb`; poster [docs/media/poster.png](docs/media/poster.png); beat sheet [docs/media/beat-sheet.md](docs/media/beat-sheet.md)). The fresh-host quickstart is validated from a wiped boxd machine ([docs/quickstart-validation.md](docs/quickstart-validation.md)). Measured results are controlled-scenario runs: N=100 capture/fork and N=20 acquisition/analysis on `twin-a` OCI; N=20 replay/containment/remediation and N=1–2 incident runs on `twin-b` EFI; one clean-host incident run on `twin-a` EFI.
- **Analysis host and dump image.** Volatility 3 + YARA ran on the boxd host (`twin-a` OCI; `twin-b` EFI), not an isolated analyst OCI machine. The dump is a LiME image of non-zero physical ranges (AVML elides all-zero 16 MiB blocks), not a full RAM image; the point is retained as primary evidence.
- **EFI control channel and scenario deviations (`twin-b`).** EFI machines have no virtax guest channel (`vx machine exec/fs` refuse), so the Guest transport uses host→guest SSH (`~/.ssh/twin_efi`, `twin@<ip>`, `sudo bash -s`); OCI machines use `vx machine exec/fs`. In the twin-b scenario the victim (`p1-victim` `10.64.0.3`) and mock C2 (`p1-c2` `10.64.0.2:4444`) share network `p1-open`, so the captured beacon has one fixed C2 IP reachable from the original and from R2/R1b; R1 is always on a fresh isolated network (recorded in `scenario/ground_truth.json` `profiles.dvwa-beacon`). Victim app is DVWA 2.5 on Debian 13 (no container runtime in the EFI guest; Juice Shop fallback).
- **`linux.sockstat` is timing-sensitive.** On `twin-a` OCI the full ground-truth match was 15/20 (beacon `connect()` cycles SYN_SENT → timeout); on `twin-b` EFI two natural dumps showed 0 TCP rows and `acq3` recovered the `SYN_SENT` row only after `SIGSTOP`-freezing the beacon mid-connect. Failed rows are kept, not hidden.
- **YARA hits on patched memory are recorded as measured, not as a pass gate.** Freed-page/slab copies of the beacon protocol line can survive killing the process, removing the log/binary/files and scrubbing free memory: the P1 patched in-memory proof dump had 1 rule hit / 4 offsets (after reboot 0 hits, N=1); incident runs had 0 rule hits in the patched in-memory dump but 1 rule hit / 1–2 string offsets after a warm reboot (N=2). Remediation passes on the probe differential (patched twin: beacon process/files gone, app 200; unpatched twin: beacon present), original untouched, rollback and pslist beacon 0; `--no-reboot-proof` skips the reboot/YARA step.
- **Point provenance guard (#2966).** Before sealing, a random per-machine memory marker is planted and read back on the original, its occurrences are counted in the acquired dump, and `twin marker-check` refuses a dump lacking it (exit 5). This was checked 1/1 in the controlled P0 run; it is not a general guarantee against #2966 (see N22).
- **OCI Linux primary path.** EFI Linux is P1; Windows Server is not supported or claimed.
- **Single boxd machine, single node, x86-64.** Timings are host-dependent; memory points are CPU-model-sensitive across hosts; no fleet/multi-worker claim.
- **Tamper-evident, not tamper-proof.** The verifier detects edits, reordering, deletion, tail truncation and re-signing with another key when the public key is pinned out-of-band and a checkpoint is supplied. If the signing key itself is compromised and the attacker can also rewrite the checkpoint store, the ledger cannot detect it; periodic checkpoints and out-of-band anchoring bound that window. No HSM, no RFC 3161 timestamp yet.
- **Not court-admissible / not a certified chain of custody.** The ledger is a tamper-evident integrity record that supports chain-of-custody documentation; custody is a process. No ISO 27037 or admissibility claim.
- **Containment is outbound-internet only and per net device.** `vx machine egress <machine> eth0 --none` cuts outbound internet immediately and leaves the machine running; it does **not** isolate the machine from peers on the same network — in 20/20 P1 runs the same-network mock C2 kept ACKing the beacon while the victim was contained. Put twins on a fresh network with no public ports; for lateral isolation use `vx machine unplug` or a network move. `twin contain --restore` (and `twin incident`) restores the original's egress after the checks; `twin contain` without `--restore` leaves it contained.
- **Fork ≠ point.** A fork gets a new address/MAC/hostname and clock, reseeds RNG (see virtax #2980), copies `/etc/machine-id` and SSH host keys, inherits conntrack entries, and can take up to 2× its memory on the worker. The point is retained as primary evidence; the dump is a fork-acquired replica, not a bit-exact image of the original at capture time.
- **No disk export, no RBAC/audit log, no auto-remediation.** Disk copies are internal CoW (`vx disk copy` + `--block`); the ledger is not a platform audit log and implements no RBAC; remediation is proven in a twin only.
- **Controlled scenario only.** The beacon is benign; the mock C2 is local; never real malware, never a real C2, never a third-party target. The P0 run used the documented DVWA fallback (pinned by digest) because the pinned Juice Shop image is shell-less; Juice Shop is not claimed for that run.

## Licence

Virtax Twin is licensed under **Apache-2.0** ([LICENSE](LICENSE)).

It runs on **stock virtax 0.1.26**, which is under **three licences** ([NOTICE](NOTICE)):

- **Edge — Apache-2.0:** the SDKs, `vx` CLI, API/clients, protocol/model crates, program helpers, dashboards (`sdk/`, `cli/`, `control/api/`, `client/`, `cluster/protocol/`, `cluster/proto/`, `machine/`, `fabric/names/`, `program/`, `guest/program/`, `monitoring/`).
- **Core — source-available, PolyForm Noncommercial 1.0.0 with the Virtax Small Company Exception:** everything else (VMM, control plane, cluster, storage, networking, ingress, images, console, installer, release tooling). Free for noncommercial use and for companies with fewer than 25 people and under $10M revenue; commercial licence from $25/worker vCPU/month beyond. A large customer running virtax core commercially needs its own virtax licence; the hackathon entry itself needs none.
- **Kernel — GPL-2.0-only:** host/guest kernel modules, eBPF programs and kernel configs.

No virtax core or kernel source is copied into this repository. Third-party tools keep their own licences: AVML (MIT), Volatility 3 (Volatility Software License 1.0), YARA (BSD-3-Clause), LiME (GPL-2.0), OWASP Juice Shop (MIT, scenario only). Full attribution: [NOTICE](NOTICE).

## Attribution

- virtax / boxd — the platform, its docs and 0.1.26 CLI/API this scaffold targets.
- Volatility 3 (Volatility Foundation), AVML (Microsoft), YARA (VirusTotal), LiME (Joe Sylve) — commodity DFIR tools used inside the planned OCI images, not bundled here.
- Rust crates: `ed25519-dalek`, `curve25519-dalek`, `sha2`, `serde`, `serde_json`, `clap`, `hex`, `rand_core`, `tempfile` and their transitive dependencies (licences in [NOTICE](NOTICE)).

## Repository map

```
src/                 twin CLI + library (canonical JSON, crypto, Merkle, ledger, verifier, vx wrapper, stages capture/fork/acquire/analyze, p1 replay/contain/remediate, guest transport, scenario loader, incident loop, marker guard)
tests/               tamper.rs (21 cases), ledger_roundtrip.rs, merkle_vectors.rs
scripts/             demo.sh, bench.sh, verify_reference.py, p0-quickstart.sh, p0_emit_evidence.py, efi-*.sh, efi-scenario-up.sh, build-efi-seed.sh, setup-efi-tools.sh, p1-*.sh
scenario/            controlled scenario fixtures: benign beacon, mock C2, persistence, YARA rule, ground truth
docs/fresh-host-quickstart.md  from-zero setup: virtax-install, tools, EFI image/seed, scenario, incident
docs/quickstart-validation.md  clean-host validation: commands, timings, deviations fixed, remaining gaps
docs/claims.md       claim matrix + never-say list (read before writing any public sentence)
docs/architecture.md components, mermaid diagram, exact 0.1.26 commands, Gate F plug-in contract
docs/ledger.md       ledger + checkpoint + verifier specification and threat model
docs/isolation.md    network / egress / fork fidelity rules
docs/evidence-program.md  Tier-1 evidence matrix, N≥100 / N≥20, failure injection, bench, CI
docs/demo-script.md  ≤3:00 video script
docs/media/          demo video MP4 (174.0 s, 1280x720 H.264), poster.png, beat-sheet.md
docs/submission.md   hackathon submission sheet (copy-paste form text)
docs/scenario.md     controlled-scenario design (benign only)
results/local/       committed local outputs (tamper suite, demo run, local bench)
results/boxd/        boxd evidence: CSVs/logs (twin-a N=100/N=20 + P0; twin-b EFI N=20 replay/containment/remediation), incident/ case summaries
evidence/p0/         raw P0 run bundle from twin-a (ledger, checkpoints, stage JSONs, verify/tamper, analysis outputs, logs; no keys or dumps)
```

## Docs index

- [docs/claims.md](docs/claims.md) — what may be claimed, with evidence; what must never be said.
- [docs/architecture.md](docs/architecture.md) — how the loop maps to stock virtax 0.1.26; what Gate F must plug in.
- [docs/ledger.md](docs/ledger.md) — canonical JSON, hash chain, Ed25519, Merkle checkpoint, verification algorithm, exit codes, threat model.
- [docs/isolation.md](docs/isolation.md) — fresh network, per-device egress, containment precision, fork deltas.
- [docs/evidence-program.md](docs/evidence-program.md) — the Tier-1 evidence program and current status.
- [docs/submission.md](docs/submission.md) — copy-paste hackathon submission sheet (pitch, what you built, evidence, limits).
- [docs/demo-script.md](docs/demo-script.md) — ≤3:00 demo script.
- [docs/scenario.md](docs/scenario.md) — controlled scenario design.
- [docs/fresh-host-quickstart.md](docs/fresh-host-quickstart.md) — clean boxd machine → verified incident, from zero.
- [docs/quickstart-validation.md](docs/quickstart-validation.md) — fresh-host validation results, timings, deviations fixed, gaps.
- [SECURITY.md](SECURITY.md) — threat model, key custody, dump handling, reporting.

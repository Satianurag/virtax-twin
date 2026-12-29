# Virtax Twin

> "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, acquires and analyses memory inside it, replays the attack on branches, proves the fix in a patched twin, and verifies the evidence offline; as of 2026-12-29 we found no shipping product that does this full loop, though adjacent tools cover parts of it."

**Status: P0 end-to-end on twin-a (2026-12-30).** The Rust `twin` CLI implements real `capture`, `fork`, `acquire`, `analyze` and `marker-check` stages against stock virtax 0.1.26, plus the Ed25519 hash-chained ledger, Merkle checkpoints, offline verifier and 21-case tamper suite. One full P0 run (N=1) completed on boxd machine `twin-a` on 2026-12-29 in the controlled benign scenario: capture → fork `acq-1` on a fresh network with `--egress eth0=none` → in-fork AVML → Volatility 3 + YARA ground-truth match (1/1) → 7-entry ledger verified offline, tamper/truncation refused, 22/22 control checks. `replay`, `contain` and `remediate` remain **CLI stubs that print the planned commands and exit 4**; repeated trials (N≥100 capture/fork, N≥20 acquisition/analysis/replay/containment/remediation) are still `TODO(evidence)`.

## What it does

- **Capture without an agent on the original** — `twin capture` takes a memory + CPU + devices + disks **point** of a live virtax machine (stock virtax 0.1.26). No agent is installed on the original machine.
- **Fork, acquire, analyse, replay, contain, remediate** — the twin is forked from the point onto a **fresh network** with explicit `--egress eth0=none`; memory acquisition runs **inside the disposable fork** (AVML → `/proc/kcore`); Volatility 3 + YARA run against the acquired dump with recorded tool/ISF/rule hashes (in the P0 run, on the boxd host; an isolated analyst OCI machine is planned packaging, `TODO(evidence)`); branching replay compares an isolated twin with a mock-C2-answering control twin; containment cuts the original's outbound internet with `vx machine egress <machine> eth0 --none`; remediation is proven in a patched twin and the original is never auto-patched.
- **Seal and verify offline** — every stage appends a hash-chained Ed25519 entry to a case ledger; signed Merkle checkpoints anchor the head; `twin verify` runs offline against a **pinned** public key and fails at the exact line / seq on tamper, including tail truncation and re-signed-chain attacks.

Wording that must stay attached to "agentless": **agentless on the original; acquisition runs inside the fork.** There is no hypervisor-level memory dump in the 0.1.26 API; the point is the primary evidence and the dump is a fork-acquired replica.

## How to run (60 seconds, real today)

```bash
cargo build --release
./scripts/demo.sh        # clean-shell ledger + tamper demo: 19/19 checks pass
make test                # 56 tests: 28 unit + 5 CLI roundtrip + 2 Merkle vectors + 21 tamper
make bench               # local ledger microbenchmark -> results/local/ledger-bench.txt
./target/release/twin --help
./target/release/twin verify --help
./target/release/twin fork --point p-1 --name acq-1 --network twin-isolated --egress eth0=none
```

On the boxd machine (repo copy with `vx` and the case binaries), `./scripts/p0-quickstart.sh` runs the full P0 loop — build, 60 s steal probe, keygen/ledger init, victim + mock C2 + scenario setup, capture → fork `acq-1` → acquire → analyze, negative-control forks, checkpoint → offline verify → tamper/truncation tests, cleanup, and evidence emission. Raw output from the 2026-12-29 run is in [evidence/p0/](evidence/p0/).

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

`twin verify` exit codes: `0` verified (anchored), `1` verification failed (tamper / truncation / rewrite / bad signature), `2` usage or I/O error, `3` chain intact but unanchored (no checkpoint supplied; tail truncation is not detectable), `4` stub plan printed (`replay`, `contain`, `remediate` not wired yet). Pin the public key **out-of-band** (not from the ledger folder) and store `checkpoint.json` outside the ledger directory; see [docs/ledger.md](docs/ledger.md).

## What is new — built during the hackathon vs pre-existing

**Built during the hackathon (29–30 Dec 2026):** everything in this repository — the Rust `twin` CLI, the evidence-ledger format (TCJ canonical JSON, domain-separated SHA-256 chain, Ed25519 signatures, RFC 6962-style Merkle checkpoints + inclusion proofs), the offline verifier, the independent Python reference verifier, the 21-case tamper suite, the stage plans for the boxd side, the controlled-scenario fixtures, and all docs.

**Pre-existing (not ours):** virtax 0.1.26 and its `vx` CLI/API (boxd), Volatility 3, AVML, YARA, LiME, OWASP Juice Shop and DVWA (scenario apps), and the Rust crates listed in [NOTICE](NOTICE). No code was copied from virtax core or kernel; this repo is Apache-2.0 and builds against virtax's Apache-2.0 SDK/CLI/API edge.

**What is new in the full loop:** an integrated workflow — live point → egress-isolated fork on a fresh network → in-fork acquisition → Volatility 3/YARA → branching replay → containment → remediation proof in a twin → hash-chained Ed25519 ledger with offline verification — which as of 2026-12-29 we did not find in any shipping product (adjacent tools cover parts of it; see [docs/claims.md](docs/claims.md)).

## How it uses virtax under the hood

| Load-bearing primitive | Use in Twin | Negative / control test (measured N=1 on twin-a; repeated trials `TODO(evidence)`) |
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
| Capture/fork pause trials on boxd (N≥100; median/p95/worst; steal + host) | ≥100 | `TODO(evidence)` | `results/boxd/capture_fork.csv` |
| P0 in-fork acquisition on twin-a (single run; AVML 0.21.0) | 1 | 2,147,086,368 B; in-fork == out-of-fork sha256; marker 43 occurrences, other markers 0; **1/1** | [results/boxd/acquisition.csv](results/boxd/acquisition.csv), [evidence/p0/](evidence/p0/) |
| Acquisition + analysis on boxd (N≥20; ground-truth match) | ≥20 | `TODO(evidence)` | `results/boxd/acquisition.csv`, `results/boxd/analysis.csv` |
| P0 Volatility 3 + YARA analysis on twin-a (single run; Vol3 2.28.2 OCI LA57 path, ISF + rules hashes recorded) | 1 | banner/pslist/bash/sockstat/malfind/YARA ground-truth **1/1**; wall 71,122 ms; peak RSS 2,111,404 KiB; analyst host `twin-a` | [results/boxd/analysis.csv](results/boxd/analysis.csv), [evidence/p0/analysis/](evidence/p0/analysis/) |
| EFI stock Volatility 3 path on twin-a (`mem-efi2.lime`, Debian 6.1.0-59 ISF, Vol3 2.28.2) | 1 | banner/bash/malfind/ground-truth **1/1**; wall 37,151 ms; peak RSS 2,073,756 KiB | [evidence/p0/efi-analyze-result.json](evidence/p0/efi-analyze-result.json) |
| P0 ledger + #2966 marker guard on twin-a | 7 entries | offline verify **VERIFIED**; tamper refused at line 4 seq 3 (`payload_hash_mismatch`); tail truncation refused (`tail_truncation`); `marker-check` refused a wrong-machine dump (exit 5) | [evidence/p0/ledger.jsonl](evidence/p0/ledger.jsonl), [evidence/p0/verify-clean.json](evidence/p0/verify-clean.json), [evidence/p0/verify-tamper.json](evidence/p0/verify-tamper.json), [evidence/p0/verify-trunc.json](evidence/p0/verify-trunc.json) |
| P0 negative/control tests on twin-a (egress-none isolation, open control, same-network probe, original untouched, mock C2 log, provenance refusal) | 22 checks | **22/22 PASS** | [results/boxd/controls.log](results/boxd/controls.log) |
| Branching replay differential on boxd (N≥20) | ≥20 | `TODO(evidence)` | `results/boxd/replay.csv` |
| Containment checks on boxd (N≥20) | ≥20 | `TODO(evidence)` | `results/boxd/containment.csv` |
| Remediation proof on boxd (N≥20) | ≥20 | `TODO(evidence)` | `results/boxd/remediation.csv` |
| Failure injection (kill -9 fork VMM mid-acquisition → retry succeeds, original untouched) | ≥1 | `TODO(evidence)` | `results/boxd/failure_injection.log` |
| CI (fmt, clippy, tests, tamper suite, demo, local bench) | — | workflow committed; run URL `TODO(evidence)` until pushed | [.github/workflows/ci.yml](.github/workflows/ci.yml) |
| Demo video ≤ 3:00 | — | script ready; recording `TODO(evidence)` | [docs/demo-script.md](docs/demo-script.md) |

Program rules, column definitions and artifact paths: [docs/evidence-program.md](docs/evidence-program.md). The complete claim → evidence map (and the never-say list) is [docs/claims.md](docs/claims.md).

## Limits & non-goals (honest)

- **P0 stages, not a finished product.** `capture`, `fork`, `acquire`, `analyze` and `marker-check` run against stock virtax 0.1.26; `replay`, `contain` and `remediate` are still plan-only stubs (exit 4). Measured results are N=1 on `twin-a` in the controlled scenario; N≥100 capture/fork and N≥20 acquisition/analysis/replay/containment/remediation are `TODO(evidence)`.
- **Analysis host and dump image.** In the P0 run Volatility 3 + YARA ran on the boxd host (`twin-a`), not an isolated analyst OCI machine. The dump is a LiME image of non-zero physical ranges (AVML elides all-zero 16 MiB blocks), not a full RAM image; the point is retained as primary evidence.
- **Point provenance guard (#2966).** Before sealing, a random per-machine memory marker is planted and read back on the original, its occurrences are counted in the acquired dump, and `twin marker-check` refuses a dump lacking it (exit 5). This was checked 1/1 in the controlled P0 run; it is not a general guarantee against #2966 (see N22).
- **OCI Linux primary path.** EFI Linux is P1; Windows Server is not supported or claimed.
- **Single boxd machine, single node, x86-64.** Timings are host-dependent; memory points are CPU-model-sensitive across hosts; no fleet/multi-worker claim.
- **Tamper-evident, not tamper-proof.** The verifier detects edits, reordering, deletion, tail truncation and re-signing with another key when the public key is pinned out-of-band and a checkpoint is supplied. If the signing key itself is compromised and the attacker can also rewrite the checkpoint store, the ledger cannot detect it; periodic checkpoints and out-of-band anchoring bound that window. No HSM, no RFC 3161 timestamp yet.
- **Not court-admissible / not a certified chain of custody.** The ledger is a tamper-evident integrity record that supports chain-of-custody documentation; custody is a process. No ISO 27037 or admissibility claim.
- **Containment is outbound-internet only and per net device.** `vx machine egress <machine> eth0 --none` cuts outbound internet immediately and leaves the machine running; it does **not** isolate the machine from peers on the same network. Put twins on a fresh network with no public ports; for lateral isolation use `vx machine unplug` or a network move.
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
src/                 twin CLI + library (canonical JSON, crypto, Merkle, ledger, verifier, vx wrapper, real P0 stages, marker guard)
tests/               tamper.rs (21 cases), ledger_roundtrip.rs, merkle_vectors.rs
scripts/             demo.sh, bench.sh, verify_reference.py, p0-quickstart.sh, p0_emit_evidence.py, efi-*.sh
scenario/            controlled scenario fixtures: benign beacon, mock C2, persistence, YARA rule, ground truth
docs/claims.md       claim matrix + never-say list (read before writing any public sentence)
docs/architecture.md components, mermaid diagram, exact 0.1.26 commands, Gate F plug-in contract
docs/ledger.md       ledger + checkpoint + verifier specification and threat model
docs/isolation.md    network / egress / fork fidelity rules
docs/evidence-program.md  Tier-1 evidence matrix, N≥100 / N≥20, failure injection, bench, CI
docs/demo-script.md  ≤3:00 video script
docs/scenario.md     controlled-scenario design (benign only)
results/local/       committed local outputs (tamper suite, demo run, local bench)
results/boxd/        boxd evidence CSVs/logs (twin-a P0 N=1 + twin-b EFI N=1; repeated trials TODO(evidence))
evidence/p0/         raw P0 run bundle from twin-a (ledger, checkpoints, stage JSONs, verify/tamper, analysis outputs, logs; no keys or dumps)
```

## Docs index

- [docs/claims.md](docs/claims.md) — what may be claimed, with evidence; what must never be said.
- [docs/architecture.md](docs/architecture.md) — how the loop maps to stock virtax 0.1.26; what Gate F must plug in.
- [docs/ledger.md](docs/ledger.md) — canonical JSON, hash chain, Ed25519, Merkle checkpoint, verification algorithm, exit codes, threat model.
- [docs/isolation.md](docs/isolation.md) — fresh network, per-device egress, containment precision, fork deltas.
- [docs/evidence-program.md](docs/evidence-program.md) — the Tier-1 evidence program and current status.
- [docs/demo-script.md](docs/demo-script.md) — ≤3:00 demo script.
- [docs/scenario.md](docs/scenario.md) — controlled scenario design.
- [SECURITY.md](SECURITY.md) — threat model, key custody, dump handling, reporting.

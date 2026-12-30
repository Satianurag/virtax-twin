# Claim matrix and never-say list

**Read this before writing any public sentence** (README, docs, video script, submission form, Discord).
Every public claim must map to a row here. A row is claimable in public only when its status is
`PROVEN` with a link, or when the wording carries `TODO(evidence)` — never assert an unmeasured number
as a result.

Sources for the discipline: HOME-122 §8 / `handoffs/HOME-122/mandatory-fixes.md` §4, HOME-117 §5–§6,
HOME-119 §8, HOME-123 §6/§8, HOME-116 `bar.md` §4.

## Status legend

| Status | Meaning |
|---|---|
| `PROVEN IN REPO` | Test or script exists in this repository, run output committed under `results/local/` |
| `TODO(evidence)` | Wording is allowed once the named artifact exists; the number/result is **not measured yet** — write `TODO(evidence)` in its place |
| `PROVEN N=1 (boxd)` | Measured once on the boxd machine (`twin-a`, 2026-12-29, controlled scenario, host + steal recorded); report with N=1 and the artifact link — never as median/p95 or a reliability claim; repeated trials stay `TODO(evidence)` |
| `PROVEN N=100 / N=20 (boxd)` | Repeated trials on the boxd machine (`twin-a`, 2026-12-29/30, controlled scenario, host + steal recorded, `trial_id` prefix `ep-`); report N, median, p95, worst and the real success rate from `results/boxd/summary.md`; do not round a failed trial away |
| `DESIGN` | Documented plan from the virtax 0.1.26 docs/CLI read (HOME-120); not yet run on boxd — do not state as measured |
| `PROVEN N=20 (boxd, twin-b EFI)` | Repeated trials on boxd machine `twin-b` (2026-12-29/30, EFI Debian 13 victim, controlled scenario, host recorded, `results/boxd/{replay,containment,remediation}.csv`); report N, range and the real success rate; never call N=1 a median |

## The exact defensible claim sentence (HOME-117 §6)

Use this sentence (or the shorter variant) as the headline claim. It is scoped and dated.

> **Primary:** "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, acquires
> and analyses memory inside it, replays the attack on branches, proves the fix in a patched twin,
> and verifies the evidence offline; as of 2026-12-29 we found no shipping product that does this
> full loop, though adjacent tools cover parts of it."

> **Shorter variant:** "A live virtax point, forked on an egress-none network, analysed, replayed on
> branches, remediated in a twin, and sealed in an offline-verifiable ledger — a full loop we did not
> find in any shipping product as of 2026-12-29."

**Use only with the qualifier:** "agentless on the original; acquisition runs inside the fork."
**Never use:** "first ever", "only product", "only possible with virtax", "no equivalent anywhere",
"zero competitors", "agentless memory acquisition from the hypervisor".

The date and the scope ("full loop", "shipping product we found") are part of the claim. Do not drop
them. The novelty is the integrated workflow, not the primitives (memory-state snapshots, forks,
VMI and DFIR tools exist; see HOME-117 §2–§4).

## Claim matrix (may claim — after the evidence exists)

| ID | Allowed claim (exact wording) | Status | Evidence link |
|---|---|---|---|
| C1 | **Agentless capture:** a point of a running machine (memory, CPU, devices, disks at one instant) with no agent installed on the original. | `PROVEN N=100 (boxd)` (twin-a, 100/100 captures; capture pause median 5 ms / p95 8 ms / worst 9 ms; point ready median 41 ms / p95 70 ms / worst 596 ms; held guard checked every trial; steal 0.02%) | `results/boxd/capture_fork.csv`, `results/boxd/summary.md`, `results/boxd/hour0.log`, `evidence/p0/` |
| C2 | **In-fork acquisition:** a fork started from the point on a fresh egress-none network runs AVML; the point is retained as primary evidence; a per-machine memory marker is verified before sealing. | `PROVEN N=20 (boxd)` (20/20: AVML 0.21.0, 2,147,086,368 B each, in-fork == out-of-fork sha256, provenance marker ok, other markers 0; AVML wall median 30,666 ms / p95 33,571 ms / worst 33,995 ms; copy-out median 4,648 ms / p95 6,327 ms / worst 8,186 ms) | `results/boxd/acquisition.csv`, `results/boxd/summary.md`, `evidence/p0/`, `results/boxd/controls.log` |
| C3 | **Fork ready on an isolated network in X ms** (p50/p95, N≥100, host + steal stated). | `PROVEN N=100 (boxd)` (twin-a, steal 0.02%: 100/100 forks on fresh networks with `--egress eth0=none`, DNS/TCP FAIL, local HTTP 200 OK; fork start median 98 ms / p95 121 ms / worst 141 ms; boot-disk copy median 8 ms; guest la57 true 100/100) | `results/boxd/capture_fork.csv`, `results/boxd/summary.md`, `results/boxd/hour0.log` |
| C4 | **Volatility 3 + YARA findings match ground truth**; versions / ISF / rule hashes recorded. | `PROVEN N=20 (boxd)` on twin-a OCI — full ground-truth match **15/20** (banner, pslist, bash, malfind-empty, YARA 20/20; `linux.sockstat` SYN_SENT-to-mock-C2 15/20: 2 runs CLOSE, 3 runs no beacon socket at dump time — timing-sensitive expectation, rows kept as failed); Vol3 2.28.2 OCI LA57 via `vol5.py`; ISF + rules sha256 recorded; wall median 70.6 s / p95 84.6 s / worst 85.4 s; peak RSS 2,061.9 MiB; analysis ran on the boxd host, not an isolated analyst machine. **twin-b EFI N=1 dump** (`acq1`, 2,109,784,032 B, `sha256 6566be68…`): banner, pslist (beacon 13859, apache2 ×6, mariadbd), psaux cmdline, bash 4/4 ground-truth lines, malfind 0 rows expected, envars marker, YARA 1 rule hit, provenance marker 15/0 — ground truth true; `linux.sockstat` 0 TCP rows in `acq1`/`acq2` (transient connect socket) and the expected SYN_SENT row in `acq3` after SIGSTOP-freezing the beacon mid-connect | `results/boxd/analysis.csv`, `results/boxd/summary.md`, `results/boxd/p1-analysis-summary.txt`, `results/boxd/p1-acq3-summary.txt`, `evidence/p0/analysis/`, `scenario/ground_truth.json` |
| C5 | **Branching replay:** blocked vs mock-C2-answering branch differential N/N runs; conntrack handled (flushed or waited ≥ 2 min). | `PROVEN N=20 (boxd, twin-b EFI)` — **20/20 differential**: R1 fresh isolated net `eth0=none` 3 attempts/run (60 total) **0 answered**; R2 `p1-open` `eth0=all` 6–7 attempts (123 total) **129 ACK lines**; R1b `p1-open` `eth0=none` 6–7 attempts (122 total) **126 ACK lines** (same-network probe); `conntrack_method=flush` (`sudo conntrack -F`) every run; capture call 6–13 ms, point ready 22–83 ms, fork create 114–258 ms; 20/20 runs left only the 2 base machines | `results/boxd/replay.csv`, `results/boxd/p1-scenario.json`; design `docs/isolation.md`, `docs/scenario.md` |
| C6 | **Containment** flips the original's egress to none via API (`vx machine egress <machine> eth0 --none`); outbound cut verified; original keeps running. Egress rules are per net device and cover outbound internet only — they do **not** block same-network peers; use `vx machine unplug` / a network move for lateral isolation. | `PROVEN N=20 (boxd, twin-b EFI)` — **20/20 pass**: egress `all → none` via API (flip 6–10 ms), `curl` internet `blocked_timeout` 20/20, DNS `nxdomain` 20/20 (after `resolvectl flush-caches`), original HTTP 200 20/20 and running 20/20 (beacon pid alive), same-network peer reachable both directions 20/20, and the same-network mock C2 kept ACKing the beacon during containment (4–5 hits per 6 s trial) — explicitly **outbound-internet only, not lateral isolation**; egress restored after each trial (20/20). Fork-level egress controls N=1 on twin-a in `results/boxd/controls.log` | `docs/isolation.md`; `tests/ledger_roundtrip.rs`; `results/boxd/controls.log`; `results/boxd/containment.csv` |
| C7 | **Remediation proven in a twin:** probe fails on the patched fork, passes on the unpatched fork; the original is untouched. | `PROVEN N=20 (boxd, twin-b EFI)` — **20/20** differential (`beacon_absent_app_200` on the patched proof twin vs `beacon_present_app_200` on the unpatched twin from the pre-fix point), **20/20** original untouched (pid, file hashes, HTTP 200, C2 hits, `vx machine get` unchanged), **20/20** rollback (fork discarded, never patched the original); patch sha `f3a29741…`. YARA is **recorded as measured, not a pass gate**: P1 run pre-fix 1 rule hit; patched in-memory proof dump 1 rule hit / 4 offsets in freed pages (pslist beacon 0); after reboot (16,061 ms) 0 hits. Incident runs (N=2, 2026-12-30, patch removes beacon log/binary/files + zeroes free memory): patched in-memory dump 0 rule hits; after warm reboot a freed-page/slab copy of the beacon protocol line can remain (1 rule hit / 1–2 string offsets) — do not claim YARA is always clean after reboot | `results/boxd/remediation.csv`, `results/boxd/p1-proof-summary.txt`, `results/boxd/p1-rbproof-summary.txt`, `results/boxd/incident/` |
| C8 | **Hash-chained Ed25519 ledger, offline verify, tamper detected at the exact entry including tail truncation** (tamper-evident integrity record supporting chain-of-custody documentation). | **PROVEN IN REPO** (local scope) | `tests/tamper.rs` (21 cases), `results/local/tamper-suite.txt`, `results/local/demo-run.txt`, `scripts/verify_reference.py`, `tests/ledger_roundtrip.rs`, `docs/ledger.md` |
| C9 | **Packaged as OCI images + `twin` CLI + optional host/guest service**; Twin repo is Apache-2.0 on virtax's Apache-2.0 SDK/CLI/API edge; stock virtax 0.1.26; one boxd machine; OCI Linux primary, EFI Linux if tested, Windows not supported. | `PARTIAL`: repo + CLI **PROVEN**; OCI images/service `TODO(evidence)` | `Cargo.toml`, `LICENSE`, `NOTICE`, `tests/ledger_roundtrip.rs`; packaging `docs/architecture.md` |
| C10 | **Complements Volatility 3 / YARA / EDR;** uses commodity tools with attribution; one-box single-node scope. | `DESIGN` | `NOTICE`, `README.md` |
| C11 | **Point provenance checked** with a per-machine memory marker before sealing; capture provenance guarded against #2966. | `PROVEN N=20 (boxd)` (random marker planted + read back on the original every capture, held.json guard checked every capture, target marker present with 0 other markers in 20/20 dumps; `marker-check` refused a mock-C2 dump exit 5 in P0) | `results/boxd/acquisition.csv`, `results/boxd/summary.md`, `results/boxd/controls.log`, `evidence/p0/` |
| C12 | **Tested on one 16 vCPU / 32 GiB boxd machine; x86-64; single node; timings host-dependent.** | `PROVEN N=1 (boxd)` (twin-a: 16 vCPU / 32 GiB, kernel 6.18.0-boxd6, stock virtax 0.1.26, pool 48 GiB, 60 s steal 0.02%) | `results/boxd/environment.txt`, `results/boxd/hour0.log` |
| C13 | **Fork on a fresh network with explicit `--egress eth0=none` and no public ports;** budget up to 2× RAM per fork; capture 2 min after the last failed connection or flush conntrack. | `DESIGN` + CLI guard **PROVEN**; fork isolation controls N=1 on twin-a (see C6); N=20 replay forks on twin-b EFI (R1 fresh net egress none, R2/R1b control net, `conntrack -F` per run; see C5) | `docs/isolation.md`; `src/p1.rs`, `src/guest.rs`, `tests/ledger_roundtrip.rs`, `results/boxd/controls.log`, `results/boxd/replay.csv` |
| C14 | **Case-scoped IR chain of custody** (hash chain + Ed25519 + offline verify), complementary to RBAC and boxd audit logs; implements neither RBAC, node identity, nor a platform audit log. | **PROVEN IN REPO** for the artifact | `docs/ledger.md`, `tests/tamper.rs` |
| C15 | **Tamper-evident, not tamper-proof:** verification requires the public key pinned out-of-band and a checkpoint supplied; key compromise and checkpoint-store compromise are out of scope and documented. | **PROVEN IN REPO** | `docs/ledger.md`, `SECURITY.md`, `tests/tamper.rs` |
| C16 | **Fork fidelity:** a fork gets a new address/MAC/hostname and clock, reseeds RNG (#2980), copies `/etc/machine-id` and SSH host keys, inherits conntrack entries; the dump is a fork-acquired replica, not a bit-exact image of the original at capture time. | `DESIGN`; observed N=1 on twin-a (fork got new address 10.64.0.4 on its fresh network; dump is a LiME image of non-zero physical ranges, zero 16 MiB blocks elided, not full RAM) | `docs/isolation.md`; `results/boxd/capture_fork.csv`, `results/boxd/acquisition.csv` |
| C17 | **Virtax licence facts:** Twin is Apache-2.0; virtax 0.1.26 edge (SDK/CLI/API) is Apache-2.0; core is source-available under PolyForm Noncommercial 1.0.0 + Virtax Small Company Exception; kernel is GPL-2.0-only. | **PROVEN IN REPO** (quoted in NOTICE from 0.1.26 LICENSE read 2026-12-29) | `NOTICE` |
| C18 | **Local ledger microbenchmark:** append median 0.028 ms/entry, verify 0.044 ms/entry for 1000 entries on Apple M1 Pro (macOS arm64) — local microbenchmark only, **not** the boxd Tier-1 evidence. | **PROVEN IN REPO** (local, labelled) | `results/local/ledger-bench.txt`, `scripts/bench.sh` |
| C19 | **Independent reference verifier** (Python 3 stdlib, pure-Python Ed25519) agrees with `twin verify` on clean, edited and truncated ledgers. | **PROVEN IN REPO** | `scripts/verify_reference.py`, `tests/ledger_roundtrip.rs::reference_verifier_accepts_clean_ledger_and_rejects_tamper` |
| C20 | **EFI Linux path:** stock Volatility 3 + distro dbgsym ISF parses the EFI Debian dump (banner, bash history, sockstat, malfind empty, ground-truth match). | `PROVEN N=1 (boxd)` on twin-a (`mem-efi2.lime`, Debian 6.1.0-59 ISF, Vol3 2.28.2, 1/1 ground truth, wall 37,151 ms, peak RSS 2,073,756 KiB) + `PROVEN N=20 (boxd, twin-b EFI)` scenario runs: 20/20 EFI points captured, 3 forks/run forked from the point (60 forks), stock Vol3 2.28.2 + ISF `6.12.122+deb13-cloud-amd64.json` (`a4c9265a…`) on `acq1`/`acq3` (banner, pslist, bash, malfind 0 expected, YARA hit, provenance marker; `acq3` sockstat SYN_SENT row; analyst on twin-b host) | `evidence/p0/efi-analyze-result.json`, `results/boxd/p1-analysis-summary.txt`, `results/boxd/p1-acq3-summary.txt`, `results/boxd/replay.csv` |
| C21 | **One-command incident run:** `twin incident --scenario dvwa-beacon --case <dir>` runs capture → fork → acquire → analyze → replay → contain → remediate → checkpoint → offline verify → tamper/truncation self-checks and writes `summary.json`/`summary.md`. | `PROVEN N=2 (boxd, twin-b EFI)` — **2/2 PASS**: `inc-2` 6m28s (replay 1/1: R1 3/0, R2 5/8, R1b 5/7; contain flip 12 ms; remediate differential, original untouched, rollback; YARA pre-fix 1 / in-memory 1 / after reboot 1 rule hit, pslist beacon 0; 8-entry ledger verified, tamper + truncation detected); `inc-3` 4m36s (`--replay-runs 2 --no-reboot-proof`: replay 2/2: R1 5/0, R2 10/16, R1b 12/14; contain flip 5 ms; remediate differential; 8-entry ledger verified); each cleaned back to 2 base machines / 0 points / 1 network / 6 disks | `src/incident.rs`, `src/scenario.rs`, `scenario/ground_truth.json`, `results/boxd/incident/inc-2/`, `results/boxd/incident/inc-3/` |

## Never-say list (must never claim)

| # | Must never claim / say | Why | Say instead |
|---:|---|---|---|
| N1 | "Agentless memory acquisition", "no code runs in the guest", "hypervisor hardware dump", "hypervisor-level memory dump" | Acquisition runs AVML/LiME/agent **inside the forked guest**; the 0.1.26 API has no hypervisor memory dump. QEMU `dump-guest-memory` / VMware snapshots / EDR live response exist. | "Agentless on the original; acquisition runs inside the disposable fork." |
| N2 | "Bit-exact memory image of the original", "memory at the capture instant" | The dump is taken in the fork, later; fork identity/clock/RNG/conntrack differ; drift exists. | "Point retained as primary evidence; dump is a fork-acquired replica." |
| N3 | "Zero impact", "zero pause", "no overhead" | Capture pauses the machine briefly; a fork can take up to 2× its memory on the worker; disk/pool usage. | "Capture pause median 5 ms / p95 8 ms / worst 9 ms and point ready median 41 ms / p95 70 ms / worst 596 ms on twin-a (N=100, steal 0.02%; `results/boxd/summary.md`)." |
| N4 | "Hardware-level / forensic-grade acquisition immune to rootkits or anti-forensics", "rootkit-proof" | In-guest acquisition can be affected by a kernel rootkit; no such guarantee is tested. | "Guest-level capture of a point-in-time replica; complements Volatility/YARA/EDR." |
| N5 | "Real attacker replay against production", "real C2" | Never use real malware or a real C2; the scenario uses a benign beacon and a local mock C2. | "Branching replay of the controlled-scenario beacon against a mock C2." |
| N6 | "Isolates the machine", "stops lateral movement" (by egress alone) | Egress rules are outbound-internet only and per net device; same-network peers still reach the machine; a net device with egress `none` still resolves names of its own network. | "Cuts outbound internet immediately with `vx machine egress <machine> eth0 --none`; peer isolation requires a separate network or pause/stop/unplug." |
| N7 | "Automatically remediates production" | Remediation is proven in a twin only; the original is never auto-patched. | "Proves the fix in a patched twin; original untouched." |
| N8 | "Court-admissible", "legally admissible", "ISO 27037 compliant", "certified chain of custody", "tamper-proof" | The ledger is a tamper-evident integrity record; custody is a process; no HSM/TSA; key compromise is out of scope. | "Tamper-evident, not tamper-proof: hash-chained Ed25519 ledger + signed Merkle checkpoints + offline verify with a pinned key." |
| N9 | "virtax 0.1.26 is Apache-2.0", "stock virtax 0.1.26, Apache-2.0" | virtax is tri-licensed since 2026-12-14: edge Apache-2.0, core PolyForm Noncommercial 1.0.0 + Small Company Exception, kernel GPL-2.0-only. | "Twin is Apache-2.0; built against virtax's Apache-2.0 SDK/CLI/API edge; virtax core is source-available under PolyForm Noncommercial 1.0.0 + Small Company Exception (kernel GPL-2.0-only)." |
| N10 | "A virtax App manifest/install format", "packaged as a virtax App boxd can ship as-is", "first security App in the catalog", "boxd ships it" | 0.1.26 has no App manifest/install format or catalog; boxd's appetite is unconfirmed. | "Installable app/add-on on documented extension points (OCI images, host/guest services, `cluster.toml`, CLI/SDK), in the direction of the roadmap's virtax Apps line." |
| N11 | "Cloud snapshots are disk-only" (unqualified) | Hyperscaler EBS-style disk snapshots are disk-only, but boxd cloud snapshots/checkpoints are memory+disk dev-workflow features. | "Hyperscaler disk snapshots (EBS-style) are disk-only and EDR needs an in-guest agent; boxd cloud snapshots/checkpoints are dev-workflow features, not an IR acquisition/evidence/replay workflow." |
| N12 | "Disk export", "block mount" as a Twin feature | #2391 is open, no date; `vx disk export` does not exist in 0.1.26; `vx disk copy` + `--block` is internal CoW attach. | "Internal CoW disk copies (`vx disk copy`) attached to an OCI helper with `--block`; nothing leaves the cluster's pool as a disk-export product." |
| N13 | "Evidence ledger = audit log", "replaces RBAC" | Roadmap has RBAC/identity; the ledger is case-scoped and implements neither RBAC nor a platform audit log. | "Case-scoped IR chain of custody, complementary to RBAC and boxd audit logs; implements neither." |
| N14 | "Works on Windows Server" (unless actually built and tested) | No documented Windows guest-services path; roadmap's only Windows line is the already-shipped `vx` CLI. | "OCI Linux primary; EFI Linux P1; Windows not supported or claimed." |
| N15 | "Scales to fleets / multi-worker / any CPU" | Single boxd machine, single node, x86-64; memory points are CPU-model-sensitive across hosts. | "Tested on one 16 vCPU/32 GiB boxd machine; x86-64; single node; timings host-dependent." |
| N16 | "Replaces EDR / Volatility / Velociraptor" | It complements them and uses them as commodity tools. | "Complements Volatility 3, YARA and EDR; uses commodity tools with attribution." |
| N17 | "No equivalent anywhere", "first ever", "only product", "only possible with virtax", "zero competitors", "no software does this anywhere" | Components and partial equivalents exist (VMware vSphere memory snapshots, Hyper-V checkpoints, Firecracker/Cloud Hypervisor snapshot-restore, Darktrace FAI, Wiz Forensics, CrowdStrike, OpenText, Magnet AXIOM Cyber, Cortex, Volexity, LibVMI/DRAKVUF, Vol3/AVML/LiME; in-field adjacents). | Use the HOME-117 §6 sentence: "no shipping product we found does this full loop (checked 2026-12-29), though adjacent tools cover parts of it." |
| N18 | "0 direct entries as proof of novelty" | The field scan is a dated snapshot, not proof; re-scan daily until submission. | "As of 2026-12-29 the hackathon field scan (209+ repos) found no full-product entry doing this loop." |
| N19 | "Free for any company" | virtax core is free under 25 people and $10M revenue; commercial from $25/worker vCPU/month beyond; hackathon entry needs no licence. | "Twin Apache-2.0; virtax core free under 25 people/$10M revenue, commercial licence beyond; the hackathon entry needs no licence." |
| N20 | "Boxd has no snapshots/fork/egress", "boxd cloud customers install virtax Apps today" | boxd cloud has fork, snapshots, checkpoints, disk backups, egress allowlist and isolation; there is no Apps surface in boxd cloud docs. | "Boxd cloud has fork, snapshots, checkpoints, disk backups, egress allowlist and isolation; Twin adds the IR/evidence/replay/remediation workflow on top of virtax." |
| N21 | "Fork is isolated by default" | A net given without `--egress` inherits the source's egress at the point; forks inherit egress unless `--egress eth0=none` is explicit. | "Fork on a fresh network with explicit `--egress eth0=none` and no public ports; budget up to 2× RAM per fork." |
| N22 | "The point is guaranteed to be the right machine's memory" without a marker check | Open virtax #2966: capture after a server restart can freeze/save another machine's memory. | "Point provenance checked with a per-machine memory marker before sealing (#2966 guard)." |
| N23 | "The ledger proves nothing was altered" (unqualified) | Only with a pinned public key and a checkpoint; key compromise and checkpoint-store compromise are out of scope. | "Offline verify with a pinned key and signed checkpoint detects tampering at the exact entry, including tail truncation." |
| N24 | "Unanchored verify passed" | `twin verify` without a checkpoint exits 3 (`UNANCHORED`): chain intact, tail truncation undetectable. | "Verified anchored (checkpoint supplied and valid)." |
| N25 | "Full RAM image", "complete physical memory dump", "all of RAM" | AVML/LiME records non-zero physical ranges; AVML elides all-zero 16 MiB blocks, and the dump is taken in the fork, later than the point. | "LiME image of non-zero physical ranges acquired in the fork; the point is retained as primary evidence." |
| N26 | "N=1 numbers are median/p95 or prove reliability" | A single run on one host is not a median; capture/fork N=100 and acquisition/analysis N=20 are on twin-a, replay/containment/remediation N=20 are on twin-b EFI; incident runs are N=1–2. | "N=1 measured on twin-b (host recorded): <number>; repeated trials N=20 on twin-b EFI in `results/boxd/replay.csv`." |
| N27 | "YARA clean in memory immediately after the patch", "YARA guaranteed clean after reboot", "the patched twin has no beacon strings in memory" | Freed-page/slab copies of the beacon protocol line survive killing the process, removing the log/binary/files and scrubbing free memory: P1 patched in-memory dump had 1 rule hit / 4 offsets (after reboot 0 hits, N=1); incident runs had 0 rule hits in the patched in-memory dump but 1 rule hit / 1–2 string offsets after a warm reboot (N=2). | "Remediation proven in a twin: patch removes the beacon process, files and log; probe fails on the patched proof twin and passes on the unpatched twin; original untouched; YARA hits on patched memory are recorded as measured (residual freed-page copies are possible)." |

## Four wording corrections that must land before the README (HOME-119 §8)

| # | Don't say | Say |
|---:|---|---|
| 1 | "virtax 0.1.26 is Apache-2.0" | "Twin is Apache-2.0; built against virtax's Apache-2.0 SDK/CLI/API edge; virtax core is source-available under PolyForm Noncommercial 1.0.0 + Small Company Exception; kernel GPL-2.0-only." |
| 2 | "agentless memory acquisition" / "hypervisor dump" | "Agentless on the original; capture and fork are hypervisor-level; the collector runs inside the fork (AVML/LiME, or SSH/agent on EFI) — a guest-level capture of a point-in-time replica." |
| 3 | "contain via the egress API" (unqualified) | "Cuts outbound internet immediately with `vx machine egress <machine> eth0 --none` (no restart); egress is per net device and outbound-internet only — peer isolation requires a separate network or pause/stop/unplug." |
| 4 | "cloud snapshots are disk-only" | "Hyperscaler disk snapshots (EBS-style) are disk-only and EDR needs an in-guest agent; boxd cloud snapshots/checkpoints are dev-workflow features, not an IR acquisition/evidence/replay workflow." |

Plus vocabulary rules from HOME-119: no "virtax App manifest / catalog"; no "disk export / block
mount"; no "evidence ledger = audit log / replaces RBAC"; no "Windows guest support"; no "fork is
isolated by default"; no "free for any company"; no "boxd has no snapshots/fork/egress".

## Numbers discipline

- **Vendor figures stay vendor figures.** virtax publishes capture median 0.118 s and start-from-a-point
  0.087 s on its own hardware; cite them as *virtax's published figures*, never as our boxd
  measurements. Measure Twin's own numbers on the boxd machine and state N, median, p95, worst, host
  and CPU steal for each.
- **Never write a number without its evidence link.** Unmeasured values are written `TODO(evidence)`
  in docs and must be filled from `results/boxd/` before the video/submission.
- **Local numbers are labelled local.** `results/local/ledger-bench.txt` is a local microbenchmark
  (`scope: local-microbench:not-tier1-evidence`), not the Tier-1 evidence program.
- **Counts are X/Y.** Report e.g. "21/21 tamper cases passed" and "N/N ground-truth runs", never
  "works reliably". A single boxd run is reported as N=1 (with host and steal), never as a median/p95.

## Automated guard

`python3 scripts/check_claims.py` scans the public docs (README, SECURITY, NOTICE, docs except
`claims.md` and `demo-script.md`) for the forbidden phrases above (allowing explicit negations such as
"not tamper-proof") and verifies that the required sentences/wording are present (HOME-117 §6 claim
sentence, "agentless on the original; acquisition runs inside the fork", tri-licence wording). It runs
in `make claims` and in CI.

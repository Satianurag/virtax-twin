# Hackathon submission sheet — Virtax Twin

Copy-paste text for the submission form. Every number below is measured and linked in
[results/boxd/](../results/boxd/) (controlled benign scenario, 2026-12-29/30 UTC); wording is
guarded by `python3 scripts/check_claims.py` (see [docs/claims.md](claims.md) for the claim matrix
and never-say list).

## Project name

**Virtax Twin**

## One-line pitch (HOME-117 §6 exact sentence + qualifier)

> "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, acquires and analyses memory inside it, replays the attack on branches, proves the fix in a patched twin, and verifies the evidence offline; as of 2026-12-29 we found no shipping product that does this full loop, though adjacent tools cover parts of it."

*agentless on the original; acquisition runs inside the fork.*

## What you built — short (≤400 chars)

<!-- short:start -->
Virtax Twin turns a live virtax point into an egress-isolated forensic fork, analyses memory with Vol3 + YARA, replays the attack, cuts outbound internet, proves the fix in a patched twin, and seals every stage in a hash-chained Ed25519 ledger verified offline. Rust CLI, stock virtax 0.1.26, controlled benign scenario; boxd: N=100 capture/fork, N=20 acquire/analyze, N=20 replay/contain/remediate.
<!-- short:end -->

## What you built — long (≤1500 chars)

<!-- long:start -->
Virtax Twin is a Rust `twin` CLI that runs the full incident-response loop on stock virtax 0.1.26 (single-node boxd, x86-64): capture a live point, fork it onto a fresh network with `--egress eth0=none`, acquire memory inside the disposable fork with AVML, analyse it with Volatility 3 + YARA, replay the controlled-scenario beacon on three branches, contain the original's outbound internet via `vx machine egress <machine> eth0 --none`, prove a patch in a twin (probe fails on the patched proof twin, passes on the unpatched one, original untouched, rollback), and verify the evidence offline with a hash-chained Ed25519 ledger + signed Merkle checkpoints. One command runs the loop: `twin incident --scenario dvwa-beacon --case <dir>`. Measured on boxd in the controlled benign scenario (DVWA + benign beacon + mock C2 + YARA rule): N=100 capture/fork on twin-a OCI (capture pause median 5 ms / p95 8 ms / worst 9 ms; fork 98 / 121 / 141 ms; 100/100), N=20 in-fork acquisition (AVML wall median 30,666 ms; 20/20 hash-match + marker), N=20 analysis (ground truth 15/20; banner/pslist/bash/malfind/YARA 20/20; linux.sockstat 15/20 timing-sensitive), failure injection (SIGKILL fork VMM mid-AVML -> re-fork 7,166 ms + retry acquire 50,243 ms OK, original untouched), N=20 replay/containment/remediation on twin-b EFI (20/20 each), two `twin incident` runs 2/2 PASS, and a wiped-host quickstart to verified incident in 21m59s. Agentless on the original; acquisition runs inside the fork.
<!-- long:end -->

## How it uses virtax primitives

| Virtax primitive | Use in Virtax Twin | Negative / control test |
|---|---|---|
| **Point** (`vx machine capture`, `vx point wait`, `vx point pin`) | Freezes memory + CPU + devices + disks at one instant; the point is retained as primary evidence and pinned on `worker-0` so it stays whole. No agent is installed on the original machine. | Without the point there is no twin to fork; `held.json` guard checked on every capture (100/100 trials, 0 region collisions, `target_unsure=false`); provenance marker planted + read back every trial. |
| **Fork from point + CoW disks** (`vx disk copy`, `vx machine create --point`) | Disposable acquisition, replay and remediation twins; each fork gets a new address/MAC/hostname; boot-disk CoW copy median 8 ms (N=100). | A fork on the original network without `--egress eth0=none` reaches production peers (why every fork uses a fresh network with explicit `eth0=none`). |
| **Fresh network + per-device egress** (`vx network create`, `--net eth0=<fresh>`, `--egress eth0=none`, `vx machine egress`) | Acquisition/replay forks run on fresh networks with `--egress eth0=none`; containment flips the original's `eth0` egress `all → none` via API without restarting it (flip 6–10 ms, N=20). | Negative-control twin R2 (`--egress eth0=all`, own network) reaches the mock C2 (129 ACK lines); same-network probe R1b (`eth0=none` on the C2 network) still reaches it (126 ACK lines) — egress rules are outbound-internet only, so a separate network is the isolation. |
| **Pins + cluster events** (`vx cluster events --json`, `vx point pin`) | Capture event positions anchored in the case ledger; the active point stays whole on the single worker for the whole loop. | Point pin wait median 2,257 ms (N=100); 20/20 replay runs left only the 2 base machines. |
| **Guest transport** (`vx machine exec/fs`; host→guest SSH on EFI) | OCI machines use `vx machine exec/fs` for in-fork acquisition and probes; EFI Linux (P1) uses host→guest SSH because EFI guests have no virtax guest channel. | OCI Linux primary path (twin-a); EFI Linux P1 path (twin-b Debian 13) both ran the full loop. |

No core patches; stock virtax 0.1.26; single boxd machine, single node, x86-64.

## Evidence summary

All runs are the controlled benign scenario (DVWA, benign beacon, benign cron fixture, local mock
C2, YARA rule; never real malware) on boxd 16 vCPU / 32 GiB, fra, 2026-12-29/30 UTC. Raw rows and
logs are in [results/boxd/](../results/boxd/); the generated table is
[results/boxd/summary.md](../results/boxd/summary.md).

| Evidence | N | Result | Artifact |
|---|---:|---|---|
| Capture / fork — twin-a OCI, steal 0.02% | 100 | **100/100** captures, **100/100** forks; capture pause **median 5 ms / p95 8 ms / worst 9 ms**; point ready 41 / 70 / 596 ms; fork → running on fresh network `--egress eth0=none` **median 98 ms / p95 121 ms / worst 141 ms**; fork isolation checks OK 100/100 | [capture_fork.csv](../results/boxd/capture_fork.csv), [summary.md](../results/boxd/summary.md) |
| In-fork acquisition — twin-a OCI, steal 0.02% | 20 | **20/20** hash-match + provenance marker; AVML 0.21.0 inside the fork; dump 2,147,086,368 B (LiME non-zero ranges); AVML wall **median 30,666 ms / p95 33,571 ms / worst 33,995 ms**; copy-out median 4,648 ms | [acquisition.csv](../results/boxd/acquisition.csv), [summary.md](../results/boxd/summary.md) |
| Analysis — Volatility 3 2.28.2 + YARA 4.5.0, twin-a OCI, steal 0.02% | 20 | full ground-truth match **15/20** (banner/pslist/bash/malfind/YARA 20/20; `linux.sockstat` 15/20 timing-sensitive, failed rows kept); wall median 70.6 s / p95 84.6 s / worst 85.4 s; ISF `2cb4b7d0…30d52`; analyst host `twin-a` (boxd host) | [analysis.csv](../results/boxd/analysis.csv), [summary.md](../results/boxd/summary.md) |
| Failure injection — twin-a, steal 0.01% | 1 | SIGKILL fork VMM 1.2 s into AVML → `twin acquire` rc=1, no dump copied; original HTTP 200 untouched; point intact; re-fork **7,166 ms** + retry acquire **50,243 ms** → rc=0, `hash_match=true`, `marker_ok=true`, data loss none; 4 mid-capture kill attempts completed capture before the kill | [failure_injection.log](../results/boxd/failure_injection.log) |
| Branching replay — twin-b EFI Debian 13, steal 0.02% | 20 | **20/20 differential**: R1 fresh net `eth0=none` 60 attempts / **0 answered**; R2 control net `eth0=all` 123 attempts / **129 ACK lines**; R1b same net `eth0=none` 122 / 126; `conntrack -F` every run | [replay.csv](../results/boxd/replay.csv) |
| Containment — twin-b EFI, steal 0.02% | 20 | **20/20 pass**: `vx machine egress <machine> eth0 --none` flip 6–10 ms; curl `blocked_timeout` 20/20; DNS `nxdomain` 20/20; original HTTP 200 + running 20/20; same-network peer reachable both ways 20/20; C2 kept ACKing the beacon 4–5 hits / 6 s; **outbound-internet only, not lateral isolation**; restored 20/20 | [containment.csv](../results/boxd/containment.csv) |
| Remediation proof — twin-b EFI, steal 0.02% | 20 | **20/20** differential (`beacon_absent_app_200` vs `beacon_present_app_200`), **20/20** original untouched, **20/20** rollback; patch sha `f3a29741…`; YARA hits on patched memory recorded as measured, not a pass gate (P1: in-memory 1 rule hit / 4 offsets, after reboot 16,061 ms → 0 hits, N=1; incident runs: in-memory 0, after warm reboot 1 rule hit / 1–2 offsets, N=2) | [remediation.csv](../results/boxd/remediation.csv), [p1-proof-summary.txt](../results/boxd/p1-proof-summary.txt), [p1-rbproof-summary.txt](../results/boxd/p1-rbproof-summary.txt) |
| Fresh-host quickstart — wiped twin-a, 2026-12-30 | 1 | clean host → verified 8-entry `twin incident` PASS in **21m59s** (25m32s incl. standalone checks + cleanup; incident 7m18s); ledger head `d5edef1b…`, root `301372e6…` | [docs/quickstart-validation.md](quickstart-validation.md), [quickstart.log](../results/boxd/quickstart.log), [results/boxd/quickstart/](../results/boxd/quickstart/) |
| One-command `twin incident --scenario dvwa-beacon --case <dir>` — twin-b EFI, 2026-12-30, steal 0.02% | 2 | **2/2 PASS**: `inc-2` 6m28s (replay 1/1, contain flip 12 ms, remediate differential, YARA pre-fix 1 / in-memory 1 / after reboot 1 measured); `inc-3` 4m36s (replay 2/2, contain flip 5 ms, `--no-reboot-proof`); 8-entry ledger verified offline anchored, tamper line 2 `payload_hash_mismatch`, truncation `tail_truncation` in both; cleanup back to 2 machines / 0 points / 1 network / 6 disks | [inc-2/summary.md](../results/boxd/incident/inc-2/summary.md), [inc-3/summary.md](../results/boxd/incident/inc-3/summary.md) |
| Ledger verify + tamper (local + boxd cases) | 21 tamper cases + 19 demo checks + incident ledgers | `twin verify` anchored **VERIFIED** on the 8-entry `inc-2` ledger (head `9b1c05f7…707d58`, root `e6ab5ade…556953`, key fp `ec397a6b30e4c65f`); edit one payload byte → `FAIL line=2 seq=1 code=payload_hash_mismatch`; truncate tail → `FAIL seq=7 code=tail_truncation` (missing seq 7..7); wrong key → `FAIL line=1 seq=0 code=key_mismatch`; P0 7-entry ledger tamper line 4 seq 3, truncation seq 6..6; tamper suite 21/21, clean-shell demo 19/19 (local Apple M1 Pro, labelled local) | [tests/tamper.rs](../tests/tamper.rs), [results/local/](../results/local/), [inc-2/verify.json](../results/boxd/incident/inc-2/verify.json) |

## Links

- **Repository URL:** [https://github.com/Satianurag/virtax-twin](https://github.com/Satianurag/virtax-twin) — public, branch `main`.
- **Video URL:** [https://github.com/Satianurag/virtax-twin/blob/main/docs/media/virtax-twin-demo.mp4](https://github.com/Satianurag/virtax-twin/blob/main/docs/media/virtax-twin-demo.mp4) — raw download: [https://raw.githubusercontent.com/Satianurag/virtax-twin/main/docs/media/virtax-twin-demo.mp4](https://raw.githubusercontent.com/Satianurag/virtax-twin/main/docs/media/virtax-twin-demo.mp4).
- **Public CI run:** [https://github.com/Satianurag/virtax-twin/actions/runs/52681455871](https://github.com/Satianurag/virtax-twin/actions/runs/52681455871) — workflow `ci`, job `fmt + clippy + tests + ledger tamper suite`, conclusion success.
- **Video file (in repo):** [docs/media/virtax-twin-demo.mp4](media/virtax-twin-demo.mp4) —
  **174.0 s (2:54, ≤180 s)**, **1280x720**, H.264 High / yuv420p, 10 fps, faststart,
  2,192,129 B (2.09 MiB), sha256 `e1eda6f5a7005f3144e3243581a13c584a9963134f54ab79a7155002a2fc93bb`.
  No narration audio track; all wording is on screen and claim-checked.
- **Poster:** [docs/media/poster.png](media/poster.png) — 1280x720, sha256
  `411f849ede2c51dd07bd3c348be4fbacd62a4609e0a7c5bca26b5a01576f5cf7`.
- **Beat sheet:** [docs/media/beat-sheet.md](media/beat-sheet.md); regenerate with
  `make video` (`scripts/make-video.py` + `scripts/video_content.py`; `scripts/check_claims.py`
  scans all 317 on-screen strings).
- **Commit hash:** `40a73ff` (demo video, poster, beat sheet, generator), `681b7dd` (executable
  bit), `9a0aa85` (README/E15 links + this submission sheet), plus the links/CI update commit on
  `main`; evidence baseline `e92a28c` (shown on screen).

## Licence

Virtax Twin is licensed under **Apache-2.0** ([LICENSE](../LICENSE)).

It runs on **stock virtax 0.1.26**, which is under **three licences** ([NOTICE](../NOTICE)):

- **Edge — Apache-2.0:** SDKs, `vx` CLI, API/clients, protocol/model crates, program helpers, dashboards.
- **Core — source-available, PolyForm Noncommercial 1.0.0 with the Virtax Small Company Exception:**
  free for noncommercial use and for companies with fewer than 25 people and under $10M revenue;
  commercial licence from $25/worker vCPU/month beyond. The hackathon entry needs no licence.
- **Kernel — GPL-2.0-only:** host/guest kernel modules, eBPF programs and kernel configs.

Twin is Apache-2.0; built against virtax's Apache-2.0 SDK/CLI/API edge. Third-party tools keep their
own licences: AVML (MIT), Volatility 3 (Volatility Software License 1.0), YARA (BSD-3-Clause),
LiME (GPL-2.0), OWASP Juice Shop (MIT, scenario only); full attribution in [NOTICE](../NOTICE).

## Team

**Anurag Sati** (git author / entrant — add teammates on the form if any).

## Built during the hackathon (29–30 Dec 2026)

Everything in this repository was built during the hackathon (29–30 Dec 2026): the Rust `twin` CLI,
the evidence-ledger format (TCJ canonical JSON, domain-separated SHA-256 chain, Ed25519 signatures,
RFC 6962-style Merkle checkpoints + inclusion proofs), the offline verifier, the independent Python
reference verifier, the 21-case tamper suite, the scenario fixtures, the evidence-program scripts,
the demo video generator, and all docs.

Pre-existing (not ours): virtax 0.1.26 and its `vx` CLI/API, Volatility 3, AVML, YARA, LiME, OWASP
Juice Shop and DVWA (scenario apps), and the Rust crates listed in [NOTICE](../NOTICE).

**What is new:** an integrated workflow — live point → egress-isolated fork on a fresh network →
in-fork acquisition → Volatility 3/YARA → branching replay → containment → remediation proof in a
twin → hash-chained Ed25519 ledger with offline verification — which as of 2026-12-29 we did not
find in any shipping product (adjacent tools cover parts of it; see [docs/claims.md](claims.md)).
The novelty is the integrated loop, not the primitives.

## Honest limits

Measured on one boxd machine at a time (16 vCPU / 32 GiB, fra), single node, x86-64; timings are
host-dependent and memory points are CPU-model-sensitive across hosts. OCI Linux is the primary
path; EFI Linux is P1; Windows is not supported or claimed. All runs use a controlled benign
scenario (DVWA, a benign beacon, a benign cron fixture, a local mock C2, a YARA rule) — never real
malware, never a real C2, never a third-party target. Volatility 3 + YARA ran on the boxd host, not
an isolated analyst machine. The acquired dump is a LiME image of non-zero physical ranges taken
inside the fork after the point, not a bit-exact image of the original at capture time; the point
is retained as primary evidence and the dump is a fork-acquired replica. `linux.sockstat` is
timing-sensitive (15/20 on twin-a; the beacon's `connect()` cycles `SYN_SENT` → close); failed rows
are kept, not hidden. YARA hits on patched memory are recorded as measured, not a pass gate:
freed-page/slab copies of the beacon protocol line can survive a warm reboot (P1: 1 rule hit in
memory / 4 offsets, 0 hits after reboot, N=1; incident runs: 0 in memory, 1 rule hit after warm
reboot, N=2), so YARA is not guaranteed clean after warm reboot. Containment (`vx machine egress
<machine> eth0 --none`) cuts outbound internet only, per net device, without restarting the
machine; it does not isolate the machine from same-network peers (the same-network mock C2 kept
ACKing the beacon in 20/20 trials) — peer isolation needs a separate network or unplug/network
move. The ledger is tamper-evident, not tamper-proof: offline verification requires the public key
pinned out-of-band and a signed checkpoint supplied; key compromise and checkpoint-store
compromise are out of scope; no HSM, no RFC 3161 timestamp, no admissibility or ISO 27037 claim;
the ledger is a case-scoped integrity record complementary to RBAC and boxd audit logs and
implements neither. There is no disk export, no auto-remediation (the fix is proven in a twin only;
the original is never patched), and no fleet/multi-worker claim. A fork can take up to 2× its
memory on the worker; capture pauses the machine briefly (5 ms median on twin-a, N=100). OCI image
packaging remains `TODO(evidence)`; the fresh-host quickstart is validated
from a wiped `twin-a` (21m59s). The demo video is rendered from the recorded evidence, not a live
re-recording of the run; raw logs are committed under [results/boxd/](../results/boxd/).

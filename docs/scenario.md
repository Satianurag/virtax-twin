# Controlled scenario design (benign only — never real malware)

A deterministic, safe compromise scenario for the Virtax Twin demo and ground-truth tests: a
deliberately vulnerable open-source web app, a compiled **benign** beacon, a benign persistence
fixture, a local mock C2, a YARA rule, and a ground-truth table. Fixtures live in `scenario/`.

Safety rules: no real malware, no exploit payloads shipped in this repo, no real C2, no third-party
targets, no public ports on twins, memory dumps never committed, dumps encrypted at rest and deleted
after retention. The scenario runs only inside the isolated lab network on the boxd machine.

## 1. Components

| Component | File | Status |
|---|---|---|
| Vulnerable OSS app — DVWA (`vulnerables/web-dvwa`, deliberately vulnerable OSS app), pinned by digest `sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | `scenario/vuln_app/README.md`, `scenario/ground_truth.json` | **pinned + used in the 2026-12-29 P0 run** (documented fallback: the pinned Juice Shop image is shell-less, no `/bin/sh`; do not claim Juice Shop for this run) |
| Benign beacon (C, POSIX sockets) | `scenario/beacon/beacon.c`, `Makefile`, `Dockerfile` | **real**; static x86-64 build (`gcc -static`), sha256 `aefdf83c77c34a1ea43f5f24cd23802e1f39059119268278716d8979a4252f03`, 985,232 B; `--loop --delay 0` keeps a SYN_SENT socket for `linux.sockstat` |
| Mock C2 listener (Python stdlib TCP) | `scenario/mock_c2/mock_c2.py` | **real**; logs JSONL, replies `ACK TWIN-BENIGN-C2`; smoke-tested locally |
| Persistence fixture (cron file + installer) | `scenario/persistence/twin-beacon.cron`, `persistence.sh` | **real** benign fixture |
| Controlled compromise harness | `scenario/harness/compromise.sh` | **real** benign script run inside the victim |
| YARA rule | `scenario/rules/twin_beacon.yar` | **real**; matches marker + protocol strings; rules sha256 `76aa63d9cffaaf09781155c37142808b3a10006d69b3d828850dcaef36f8e8d0` |
| Ground truth | `scenario/ground_truth.json` | **real** expectations; runtime hashes/values recorded from the 2026-12-29 twin-a run |

## 2. Topology

- **Victim** — OCI machine, 2 vCPU / 2 GiB, on the `victim-app` network with egress allowed: the
  pinned DVWA image (Juice Shop fallback) on port 80 + the benign beacon `/opt/beacon/beacon` +
  cron fixture `/etc/cron.d/twin-beacon` + bash-history ground truth.
- **Mock C2** — a small OCI machine on the `replay-open` network; never on the `twin-isolated`
  network; no public port. In the 2026-12-29 run it was OCI machine `mch_27781eb01ac85d6f7420` at
  `10.64.0.2:4444` on network `p0-open-1229215503-279870`.
- **Twins** — forked from the incident point:
  - `acq-1` on fresh `twin-isolated`, `--egress eth0=none` (acquisition);
  - `twin-r1` on `twin-isolated`, `--egress eth0=none` (isolated replay);
  - `twin-r2` on `replay-open` (same network as mock C2), `--egress eth0=all` (negative control);
  - `twin-r1b` on `replay-open`, `--egress eth0=none` (same-network probe);
  - `twin-fix` + `proof` on `twin-isolated`, `--egress eth0=none` (remediation).
- **Analyst** — planned as an OCI machine (2 vCPU / 6 GiB, `--egress eth0=none`) with Volatility 3 +
  YARA + ISF. In the 2026-12-29 P0 run `twin analyze` ran on the boxd host (`twin-a`), recorded as
  `analyst_machine_id=twin-a`; an isolated analyst OCI machine remains `TODO(evidence)`.

## 3. Compromise narrative (benign, deterministic)

1. Victim starts from the pinned DVWA image (vulnerable OSS app, documented vulnerabilities; the
   Juice Shop image was swapped out as documented in `scenario/ground_truth.json`). DVWA's own
   apache start silently fails without `/run/lock/apache2` in the vx OCI guest, so
   `scenario/harness/p0_victim_boot_fix.sh` creates the lock dir and starts apache2.
2. The operator runs the P0 scenario harness inside the victim (via `vx machine exec` — this is a
   controlled lab simulation, not an exploit against a third party):
   - copies `/tmp/beacon` → `/opt/beacon/beacon`, installs `/etc/cron.d/twin-beacon`;
   - writes attacker-style commands to `/root/.bash_history` and keeps an interactive bash on a pty
     whose in-memory history carries the same lines (ground truth for `linux.bash`);
   - starts `/opt/beacon/beacon --host <mock_c2> --port 4444 --loop --delay 1` (benign outbound
     connection attempts to the mock C2; `--delay 0` is used in the history line so the loop keeps a
     SYN_SENT socket for `linux.sockstat`).
3. The scenario is now "compromised": a real userland process with a marker, a persistence file, a
   socket attempt and shell history. No shellcode, no evasion, no privilege escalation, no real C2.

## 4. Ground truth (artifact → expected finding)

| Artifact | Expected finding | Found by | Match rule |
|---|---|---|---|
| Beacon process `/opt/beacon/beacon` | process in pslist/pstree, cmdline with `--host <c2>` | `linux.pslist`, `linux.pstree`, `linux.cmdline` | process name/cmdline present |
| Beacon marker string `TWIN_BENIGN_BEACON_MARKER_7f3a9c` + protocol `TWIN-BENIGN-BEACON v1` | YARA hit in `Twin_Benign_Beacon_Strings` | YARA on memory image | ≥ 1 hit, rule hash recorded |
| Persistence `/etc/cron.d/twin-beacon` | file content / path in mountinfo/disk copy; line in bash history | `linux.bash` (P0 run); `linux.mountinfo` + disk planned | bash line present (matched 7 bash rows incl. wget/persistence/beacon) |
| Bash history lines | `wget … /tmp/beacon`, `bash /tmp/persistence.sh`, `/opt/beacon/beacon --host …` | `linux.bash` | all three lines present |
| Beacon socket to mock C2 `<c2>:4444` | TCP connection attempt in `linux.sockstat`/`netsockstat` | `linux.sockstat` | socket to `<c2>:4444` present (P0: SYN_SENT to 10.64.0.2:4444, 99 sockstat rows) |
| Injected code | none expected (userland process) | `linux.malfind` | recorded empty — do not fabricate a hit |
| Kernel banner | `Linux version 6.18.66 (virtax@virtax) …` | `vol … banners` | matches the rebuilt ISF |

Runtime values recorded from the 2026-12-29 twin-a P0 run (`scenario/ground_truth.json`, `evidence/p0/`):
DVWA digest `dae203fe…37daa7`, beacon sha256 `aefdf83c…52f03` / 985,232 B, persistence content sha256
`b0372fd6…2f235` and installer sha256 `36873b5a…8e4d7`, OCI ISF sha256 `2cb4b7d0…30d52`, YARA rules
sha256 `76aa63d9…e8d0`, mock C2 `10.64.0.2:4444`, ground-truth match **1/1** (N=1; N≥20 runs remain
`TODO(evidence)`).

## 5. Replay branches

| Twin | Network | Egress | Expected |
|---|---|---|---|
| R1 (`twin-r1`) | `twin-isolated` | `eth0=none` | beacon attempts to mock C2 fail (timeout): 0 answered |
| R2 (`twin-r2`) | `replay-open` (mock C2 here) | `eth0=all` | beacon attempts answered: ≥ 1 ACK logged by mock C2 |
| R1b (`twin-r1b`) | `replay-open` (mock C2 here) | `eth0=none` | attempts **still answered** — egress none does not block same-network peers |

- Conntrack: flush inherited entries (`conntrack -D -p tcp --state SYN_SENT`) or wait ≥ 2 min after
  the last failed connection; record which method was used. (Not exercised in the 2026-12-29 P0 run;
  the replay stage is still plan-only.)
- In the 2026-12-29 P0 run, the control forks confirmed the network/egress behaviour (N=1): `acq-1`
  on a fresh network with `--egress eth0=none` failed DNS/TCP and cross-network peers; `open-1` on the
  mock-C2 network with `--egress eth0=all` reached internet and mock C2; `r1b` on the mock-C2 network
  with `--egress eth0=none` still reached mock C2. See `results/boxd/controls.log`.
- Full replay differential recorded over N ≥ 20 runs in `results/boxd/replay.csv` (`TODO(evidence)`;
  `twin replay` is still a plan-only stub).
- Honest framing: R1 is isolated because it is on a **different network** with egress none; R1b
  proves egress rules alone are outbound-internet only. Do not claim "egress none blocked the C2"
  when the C2 was on another network.

## 6. Containment and remediation

- **Containment** on the original: `vx machine egress victim eth0 --none`; verify outbound curl fails
  and external DNS returns NXDOMAIN; original still serves HTTP 200; show that a same-network peer
  can still reach it (why lateral isolation needs unplug/network move).
- **Remediation proof** in a twin: fork `twin-fix` from the incident point; remove
  `/opt/beacon/beacon` and `/etc/cron.d/twin-beacon`, stop the beacon; capture a remediated point;
  fork `proof`; the probe (beacon process/file absent) fails on `proof` and passes on the unpatched
  twin; the original remains compromised and untouched (API/events + probe).

## 7. Build and run on the boxd machine (P0 run 2026-12-29, N=1)

```bash
# On the boxd machine repo copy (twin-a), one command runs the whole P0 loop:
./scripts/p0-quickstart.sh
#   build beacon (static) -> 60 s steal probe -> keygen/ledger init -> networks -> mock C2
#   -> DVWA victim pinned by digest + p0_victim_boot_fix.sh + p0_victim_setup.sh (benign)
#   -> capture -> fork acq-1 (fresh network, --egress eth0=none) -> acquire (AVML in fork)
#   -> analyze (Vol3 + YARA on boxd host) -> control forks open-1 / r1b + mock-C2 dump marker-check
#   -> checkpoint -> offline verify -> tamper/truncation tests -> cleanup -> emit evidence
```

Manual pieces:

```bash
# 1. Build the benign Linux beacon (static x86-64; runs on DVWA Debian 9 glibc 2.24)
make -C scenario/beacon static      # or: gcc -static -O2 -o bin/beacon scenario/beacon/beacon.c
sha256sum bin/beacon                # aefdf83c...52f03, 985,232 B (recorded in ground_truth.json)

# 2. Pin the vulnerable app image (Juice Shop latest is shell-less -> documented DVWA fallback)
docker pull vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7

# 3. Victim + networks on stock virtax 0.1.26 (exact flags in docs/architecture.md §3 and scripts/p0-quickstart.sh)
#    victim on victim-app network with egress allowed; mock C2 on mock-C2 network; twins on fresh networks

# 4. Inside the victim: p0_victim_boot_fix.sh (DVWA apache /run/lock) + p0_victim_setup.sh (benign)
# 5. twin capture -> twin fork --egress eth0=none -> twin acquire -> twin analyze -> controls -> ledger
```

The exact `vx` flags are in `docs/architecture.md` §3 and `scripts/p0-quickstart.sh`. The 2026-12-29
run passed capture/fork/acquire/analyze + controls + ledger verify/tamper (see `results/boxd/` and
`evidence/p0/`); `replay`, `contain` and `remediate` are still plan-only stubs and repeated trials
(N≥100 / N≥20) are `TODO(evidence)`.

## 8. Deliberately not included

- No exploit payload for Juice Shop (the compromise is the benign harness); if an exploit is
  demonstrated later, keep it a documented, harmless, local-only proof and never ship a weaponized
  payload.
- No real C2 protocol, no stage-2 code execution, no persistence beyond a benign cron line.
- No anti-forensics, no evasion, no credential theft, no data exfiltration.
- No real incident data, no third-party systems.

## 9. Risks and honest notes

- Juice Shop is Node.js and may need > 2 GiB or a large image; the pinned Juice Shop image turned out
  to be shell-less (no `/bin/sh`), so the documented fallback to DVWA (`vulnerables/web-dvwa`, pinned
  digest) was taken and recorded in `scenario/ground_truth.json` — Juice Shop is not claimed for the
  2026-12-29 run.
- Cron may not run in a slim container; the persistence artifact that matters for analysis is the
  file `/etc/cron.d/twin-beacon` and the bash history, not a live cron daemon.
- `malfind` is expected to be empty for a userland beacon; record that honestly instead of forcing a
  hit. The YARA rule and `pslist`/`bash`/`sockstat` are the ground-truth signals (P0 run: malfind 0
  rows expected, YARA 1 rule hit / 137 string hits, pslist 79 rows, bash 7 rows, sockstat 99 rows).
- The P0 run analysed on the boxd host (`twin-a`), not an isolated analyst OCI machine, and the
  acquired dump is a LiME image of non-zero physical ranges (AVML elides all-zero 16 MiB blocks),
  not a full RAM image; both are recorded in `results/boxd/analysis.csv` and `acquisition.csv`.
- The beacon's marker strings are intentional and public — this is a controlled scenario, not a
  detection benchmark. Do not present it as malware detection.

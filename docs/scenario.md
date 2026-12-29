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
| Vulnerable OSS app — OWASP Juice Shop (MIT), pinned by digest | `scenario/vuln_app/README.md` | choice + pinning procedure; digest `TODO(evidence)` at Gate F |
| Benign beacon (C, POSIX sockets) | `scenario/beacon/beacon.c`, `Makefile`, `Dockerfile` | **real**; compiles clean with `-Wall -Wextra -Werror`; smoke-tested locally against the mock C2 |
| Mock C2 listener (Python stdlib TCP) | `scenario/mock_c2/mock_c2.py` | **real**; logs JSONL, replies `ACK TWIN-BENIGN-C2`; smoke-tested locally |
| Persistence fixture (cron file + installer) | `scenario/persistence/twin-beacon.cron`, `persistence.sh` | **real** benign fixture |
| Controlled compromise harness | `scenario/harness/compromise.sh` | **real** benign script run inside the victim |
| YARA rule | `scenario/rules/twin_beacon.yar` | **real**; matches marker + protocol strings |
| Ground truth | `scenario/ground_truth.json` | **real** expectations; runtime hashes/values `TODO(evidence)` |

## 2. Topology

- **Victim** — OCI machine, 2 vCPU / 2 GiB, on the `victim-app` network with egress allowed: the
  pinned Juice Shop image on port 3000 + the benign beacon `/opt/beacon/beacon` + cron fixture
  `/etc/cron.d/twin-beacon` + bash-history ground truth.
- **Mock C2** — a small OCI machine (or the boxd host bound to the `replay-open` network address) on
  the `replay-open` network; never on the `twin-isolated` network; no public port.
- **Twins** — forked from the incident point:
  - `acq-1` on fresh `twin-isolated`, `--egress eth0=none` (acquisition);
  - `twin-r1` on `twin-isolated`, `--egress eth0=none` (isolated replay);
  - `twin-r2` on `replay-open` (same network as mock C2), `--egress eth0=all` (negative control);
  - `twin-r1b` on `replay-open`, `--egress eth0=none` (same-network probe);
  - `twin-fix` + `proof` on `twin-isolated`, `--egress eth0=none` (remediation).
- **Analyst** — OCI machine, 2 vCPU / 6 GiB, `--egress eth0=none`, Volatility 3 + YARA + ISF.

## 3. Compromise narrative (benign, deterministic)

1. Victim starts from the pinned Juice Shop image (vulnerable OSS app, documented vulnerabilities).
2. The operator runs the scenario harness inside the victim (via `vx machine exec` — this is a
   controlled lab simulation, not an exploit against a third party):
   - copies `/tmp/beacon` → `/opt/beacon/beacon`, installs `/etc/cron.d/twin-beacon`;
   - appends attacker-style commands to `/root/.bash_history` (ground truth for `linux.bash`);
   - starts `/opt/beacon/beacon --host <mock_c2> --port 4444 --attempts 3` (benign outbound connection
     attempts to the mock C2).
3. The scenario is now "compromised": a real userland process with a marker, a persistence file, a
   socket attempt and shell history. No shellcode, no evasion, no privilege escalation, no real C2.

## 4. Ground truth (artifact → expected finding)

| Artifact | Expected finding | Found by | Match rule |
|---|---|---|---|
| Beacon process `/opt/beacon/beacon` | process in pslist/pstree, cmdline with `--host <c2>` | `linux.pslist`, `linux.pstree`, `linux.cmdline` | process name/cmdline present |
| Beacon marker string `TWIN_BENIGN_BEACON_MARKER_7f3a9c` + protocol `TWIN-BENIGN-BEACON v1` | YARA hit in `Twin_Benign_Beacon_Strings` | YARA on memory image | ≥ 1 hit, rule hash recorded |
| Persistence `/etc/cron.d/twin-beacon` | file content / path in mountinfo/disk copy; line in bash history | `linux.mountinfo` + disk; `linux.bash` | path present; bash line present |
| Bash history lines | `wget … /tmp/beacon`, `bash /tmp/persistence.sh`, `/opt/beacon/beacon --host …` | `linux.bash` | all three lines present |
| Beacon socket to mock C2 `<c2>:4444` | TCP connection attempt in `linux.sockstat`/`netsockstat` | `linux.sockstat` | socket to `<c2>:4444` present |
| Injected code | none expected (userland process) | `linux.malfind` | recorded empty — do not fabricate a hit |
| Kernel banner | `Linux version 6.18.66 (virtax@virtax) …` | `vol … banners` | matches the rebuilt ISF |

Runtime values that must be filled at Gate F (`TODO(evidence)`): Juice Shop tag+digest, built beacon
sha256/size, persistence file sha256, ISF sha256, YARA rules sha256, exact mock C2 IP, `X/Y` ground
truth match counts. Update `scenario/ground_truth.json` and record the hashes in the ledger.

## 5. Replay branches

| Twin | Network | Egress | Expected |
|---|---|---|---|
| R1 (`twin-r1`) | `twin-isolated` | `eth0=none` | beacon attempts to mock C2 fail (timeout): 0 answered |
| R2 (`twin-r2`) | `replay-open` (mock C2 here) | `eth0=all` | beacon attempts answered: ≥ 1 ACK logged by mock C2 |
| R1b (`twin-r1b`) | `replay-open` (mock C2 here) | `eth0=none` | attempts **still answered** — egress none does not block same-network peers |

- Conntrack: flush inherited entries (`conntrack -D -p tcp --state SYN_SENT`) or wait ≥ 2 min after
  the last failed connection; record which method was used.
- Differential recorded over N ≥ 20 runs in `results/boxd/replay.csv`.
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

## 7. Build and run on the boxd machine (`TODO(evidence)` until Gate F)

```bash
# 1. Build the benign Linux beacon (static-ish) from scenario/beacon
docker build -t twin-beacon:local scenario/beacon
docker create --name twin-beacon-extract twin-beacon:local
docker cp twin-beacon-extract:/beacon ./bin/avml-beacon && docker rm twin-beacon-extract
sha256sum ./bin/avml-beacon        # record in ground_truth.json + ledger

# 2. Pin the vulnerable app image
docker pull bkimminich/juice-shop:<pinned-tag>
docker inspect --format='{{index .RepoDigests 0}}' bkimminich/juice-shop:<pinned-tag>

# 3. Create the victim + networks on stock virtax 0.1.26 (exact flags from docs/architecture.md)
#    victim on victim-app network with egress allowed; mock C2 on replay-open; twins on twin-isolated

# 4. Inside the victim: run scenario/harness/compromise.sh (benign)
# 5. Capture the incident point, fork on twin-isolated with --egress eth0=none, acquire, analyse
```

The exact `vx` flags are in `docs/architecture.md` §3 and `src/stubs.rs` plans. Do not start the
demo until T-F1a/T-F1b, T-F2 and T-F9 pass (Gate F).

## 8. Deliberately not included

- No exploit payload for Juice Shop (the compromise is the benign harness); if an exploit is
  demonstrated later, keep it a documented, harmless, local-only proof and never ship a weaponized
  payload.
- No real C2 protocol, no stage-2 code execution, no persistence beyond a benign cron line.
- No anti-forensics, no evasion, no credential theft, no data exfiltration.
- No real incident data, no third-party systems.

## 9. Risks and honest notes

- Juice Shop is Node.js and may need > 2 GiB or a large image; if it does not fit, fall back to DVWA
  (`vulnerables/web-dvwa`, pinned digest) and record the swap — do not claim Juice Shop if swapped.
- Cron may not run in a slim container; the persistence artifact that matters for analysis is the
  file `/etc/cron.d/twin-beacon` and the bash history, not a live cron daemon.
- `malfind` is expected to be empty for a userland beacon; record that honestly instead of forcing a
  hit. The YARA rule and `pslist`/`bash`/`sockstat` are the ground-truth signals.
- The beacon's marker strings are intentional and public — this is a controlled scenario, not a
  detection benchmark. Do not present it as malware detection.

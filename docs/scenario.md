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
| YARA rule | `scenario/rules/twin_beacon.yar` | **real**; matches marker + protocol strings; repo rules sha256 `76aa63d9cffaaf09781155c37142808b3a10006d69b3d828850dcaef36f8e8d0` (twin-b EFI copy `6dabc219…`); scanned with **YARA 4.6.0 + YARA-X 1.25.0** (dual-engine agreement required) |
| Ground truth | `scenario/ground_truth.json` | **real** expectations; P0 OCI runtime values (2026-12-29 twin-a) at top level, plus the **EFI `dvwa-beacon` profile** under `profiles.dvwa-beacon` (folded from `results/boxd/p1-scenario.json`): victim `p1-victim` `10.64.0.3`, mock C2 `p1-c2` `10.64.0.2:4444`, network `p1-open`, beacon `sha256 ee17247a…` pid 13859, cron `c5cc2d3c…`, 4 bash-history lines, YARA rules `6dabc219…` (+ repo `76aa63d9…`), expected banner `Linux version 6.12.122+deb13-cloud-amd64`, expected pslist `[beacon, apache2, mariadbd]`, malfind empty, replay/containment/remediation specs and `p1_measured` |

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
  YARA 4.6.0 + YARA-X 1.25.0 + ISF. In the P0 and hardening runs `twin analyze` ran on the boxd host
  (`twin-a` / `twin-b`), recorded as `analyst_machine_id`; an isolated analyst OCI machine remains
  `TODO(evidence)`.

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
sha256 `76aa63d9…e8d0`, mock C2 `10.64.0.2:4444`, ground-truth match **1/1** (N=1). Repeated analysis
on twin-a OCI: N=20, ground-truth match **15/20** (banner/pslist/bash/malfind/YARA 20/20; `linux.sockstat`
15/20 — timing-sensitive, see `docs/evidence-program.md`). Dual-engine regression (2026-12-30):
OCI full-zero positive dump `88cb0631…` (2,147,085,408 B) → YARA 4.6.0 and YARA-X 1.25.0 both
**1 rule hit / 208 string hits** (104 marker + 104 proto; YARA 2.49 s / RSS 2,110,804 KB, YARA-X
0.24 s / RSS 2,114,068 KB); OCI trial-20 dump `c8962d37…` → both 0 hits; EFI incident pre-fix dump →
both **1 rule hit / 10,816 string hits** on `inc-4` and **10,623** on `inc-5`, `agreement=true`; EFI cold-boot dumps → both 0 hits 20/20
(`results/boxd/hardening/analysis-regression/`, `results/boxd/hardening/cold_boot/`).

**EFI `dvwa-beacon` profile (twin-b, 2026-12-29/30):** the EFI Debian 13 guest (kernel
`6.12.122+deb13-cloud-amd64`, `no5lvl`, `la57` absent) has no container runtime, so the scenario runs
on the VM directly: DVWA 2.5 source tarball (`sha256 83a79f2e…`, 857,252 B) on Apache 2.4.72 + PHP
8.4.29 + MariaDB 11.8.10, port 8080, `login.php` → 200; benign beacon `/opt/beacon/beacon`
`sha256 ee17247a…` (1,057,256 B, static) running pid 13859 `--loop --delay 2 --log /var/log/twin-beacon.log`;
persistence `/etc/cron.d/twin-beacon` `sha256 c5cc2d3c…`; 4 attacker-style bash-history lines; mock C2
`p1-c2` `10.64.0.2:4444` (`scenario/mock_c2/mock_c2.py` `sha256 1c2260bb…`, JSONL log
`/var/log/mock_c2.jsonl`); YARA `scenario/rules/twin_beacon.yar` `sha256 6dabc219…`; provenance markers
`p1-victim-9c3f1a` / `p1-c2-4b7e2d` (victim dump: 15 victim-marker occurrences, 0 C2-marker). Expected
analysis values: banner `Linux version 6.12.122+deb13-cloud-amd64`, pslist beacon/apache2/mariadbd,
bash 4/4 ground-truth lines, malfind empty, YARA ≥ 1 hit; ISF `6.12.122+deb13-cloud-amd64.json`
`sha256 a4c9265a…`, Vol3 2.28.2, analyst on the twin-b host. Measured on `acq1` (dump 2,109,784,032 B,
`sha256 6566be68…`, AVML 47.017 s, copy-out 8.878 s at 226.6 MiB/s): banner, pslist, psaux, bash 4/4,
malfind 0, envars marker, YARA 1 rule hit, provenance marker ok — ground truth true; `linux.sockstat`
had 0 TCP rows in `acq1`/`acq2` (the beacon's connect socket is transient) and the expected
`SYN_SENT` row to `10.64.0.2:4444` in `acq3` after `SIGSTOP`-freezing the beacon mid-connect
(`results/boxd/p1-analysis-summary.txt`, `results/boxd/p1-acq3-summary.txt`). `twin incident` records
the same profile from `scenario/ground_truth.json` (`profiles.dvwa-beacon`).

## 5. Replay branches

| Twin | Network | Egress | Expected |
|---|---|---|---|
| R1 (`twin-r1`) | `twin-isolated` | `eth0=none` | beacon attempts to mock C2 fail (timeout): 0 answered |
| R2 (`twin-r2`) | `replay-open` (mock C2 here) | `eth0=all` | beacon attempts answered: ≥ 1 ACK logged by mock C2 |
| R1b (`twin-r1b`) | `replay-open` (mock C2 here) | `eth0=none` | attempts **still answered** — egress none does not block same-network peers |

- Conntrack: flush inherited entries (`sudo conntrack -F`) or wait ≥ 2 min after the last failed
  connection; record which method was used. On the single-node cluster the host conntrack table does
  not show guest→guest traffic (`conntrack -L`/`-D` filters fail on conntrack-tools 1.4.8; `-F` works);
  the forks visibly inherit the original's `TIME_WAIT` sockets in `ss`. `twin replay` runs
  `conntrack -F` before each branch and records `conntrack_handled=flush`.
- In the 2026-12-29 P0 run, the control forks confirmed the network/egress behaviour (N=1): `acq-1`
  on a fresh network with `--egress eth0=none` failed DNS/TCP and cross-network peers; `open-1` on the
  mock-C2 network with `--egress eth0=all` reached internet and mock C2; `r1b` on the mock-C2 network
  with `--egress eth0=none` still reached mock C2. See `results/boxd/controls.log`.
- **Measured N=20 on twin-b EFI (`results/boxd/replay.csv`): 20/20 differential** — R1 fresh isolated
  net `eth0=none`: 3 attempts/run (60 total), **0 answered**; R2 `p1-open` `eth0=all`: 6–7 attempts
  (123 total), **129 ACK lines**; R1b `p1-open` `eth0=none`: 6–7 attempts (122 total), **126 ACK
  lines**; `conntrack_method=flush` every run; capture call 6–13 ms, point ready 22–83 ms, fork
  create 114–258 ms. `twin replay` reproduces this from the CLI (R1 fresh net, R2/R1b on
  `--control-network`; R2 `eth0=all` requires `--allow-non-none`; `--runs N`).
- Honest framing: R1 is isolated because it is on a **different network** with egress none; R1b
  proves egress rules alone are outbound-internet only. Do not claim "egress none blocked the C2"
  when the C2 was on another network.

## 6. Containment and remediation

- **Containment** on the original: `vx machine egress victim eth0 --none`; verify outbound curl fails
  and external DNS returns NXDOMAIN (after `resolvectl flush-caches`); original still serves HTTP 200;
  show that a same-network peer can still reach it (why lateral isolation needs unplug/network move).
  **Measured N=20 on twin-b EFI (`results/boxd/containment.csv`): 20/20 pass** — flip 6–10 ms, curl
  `blocked_timeout` 20/20, DNS `nxdomain` 20/20, HTTP 200 20/20, original running 20/20, same-network
  peer reachable both directions 20/20, same-network mock C2 kept ACKing the beacon while contained
  (4–5 hits per 6 s trial); egress restored after each trial 20/20. `twin contain --machine <id>
  --net eth0` does the same from the CLI (add `--restore` to put egress back; `--peer-ip` /
  `--peer-port` for the same-network peer check). **`twin contain --isolate` (alias `--unplug`) N=20
  on twin-a OCI (2026-12-30): 20/20 pass** — flip 4–7 ms, `vx machine unplug eth0` 4–8 ms; egress-none
  phase `blocked_timeout`/`nxdomain`/health 200/running/same-network peer reachable both ways (C2
  hits 7–11); unplug phase running, `net_devices_after_unplug=0`, local health 200 via `vx exec`,
  external blocked, DNS nxdomain, peers fail both directions; `--restore` plugs a fresh network (20
  distinct ids, egress all, curl allowed, DNS resolved, health 200) 20/20; beacon file hash and PIDs
  unchanged 20/20 (`results/boxd/hardening/containment/`).
- **Remediation proof** in a twin: fork `twin-fix` from the incident point; remove
  `/opt/beacon/beacon`, `/etc/cron.d/twin-beacon` and `/var/log/twin-beacon.log`, stop the beacon;
  capture a remediated point; fork `proof`; the probe (beacon process/file absent, app 200) fails on
  `proof` and passes on the unpatched twin; the original remains compromised and untouched (API/events
  + probe). **Measured N=20 on twin-b EFI (`results/boxd/remediation.csv`): 20/20 differential**
  (`beacon_absent_app_200` vs `beacon_present_app_200`), **20/20 original untouched**, **20/20
  rollback**; historical N=20 remediation patch sha `f3a29741…` / cold-boot N=20 `dc0ebe46…` (2026-12-30) / incident runs `996fb589…`. **Cold-boot clean-memory
  proof (default, 2026-12-30, `results/boxd/hardening/cold_boot/`): N=20 on twin-b EFI, 20/20 pass** —
  the patch script stops the beacon, zeros/removes the beacon files and logs, removes journal files
  containing beacon strings, restarts journald and drops caches; a random `TWIN_COLD_MARKER_<32hex>`
  is planted in the fix fork's memory only and verified present; the fix fork is stopped, its patched
  disks copied, and a **cold twin created without `--point`** on a fresh network (members 1, public
  ports 0, fresh anonymous zero-filled RAM); probe returns `pid=none bin=no cron=no app=200`; AVML
  0.22.0 dump 885,044,928–1,103,149,152 B (median 1,002,485,664); YARA 4.6.0 0 hits 20/20 (median
  1,176.5 ms), YARA-X 1.25.0 0 hits 20/20 (median 145 ms), Vol3 pslist beacon 0 20/20 (pslist rows
  100–109), marker occurrences 0 and prefix 0 20/20, hash in==out 20/20, boot_id changed 20/20;
  trial duration 105–117 s (median 112 s). Warm reboot is an **opt-in diagnostic**
  (`--warm-reboot-diagnostic`), never a pass gate: freed-page/slab copies of the beacon protocol line
  can survive a warm reboot (P1 patched in-memory proof 1 rule hit / 4 offsets then 0 after
  reboot 16,061 ms, N=1; incident runs with YARA proof: inc-2 1 rule hit / 12 string hits in patched
  memory and 1 rule hit / 24 string hits after warm reboot 14,817 ms; quickstart inc-1 0/0 and
  1 rule hit / 1 string hit after warm reboot 16,562 ms; inc-3 ran `--no-reboot-proof`, no YARA
  proof; 2026-12-30 inc-4/inc-5 use the cold-boot gate: pre-fix 1 rule hit / 10,816 and 1 / 10,623
  string hits, cold-boot dump 0 hits on YARA 4.6.0 and YARA-X 1.25.0, marker 0,
  `warm_reboot_diagnostic=null`). `twin remediate --yara-proof` runs the cold-boot proof by
  default (`--no-reboot-proof` skips it); pass = probe differential + original untouched + rollback +
  cold-boot proof (probe patched, hash match, YARA 4.6.0 + YARA-X 1.25.0 clean, pslist beacon 0,
  marker zero, boot_id changed) (`results/boxd/p1-proof-summary.txt`, `results/boxd/p1-rbproof-summary.txt`).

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
make -C scenario/beacon             # Makefile defaults to -static -O2; output scenario/beacon/beacon
sha256sum scenario/beacon/beacon    # EFI scenario: ee17247a...; P0 OCI beacon: aefdf83c...52f03
#   (copy it to ~/p1/bin/beacon for the EFI scenario; see docs/fresh-host-quickstart.md)

# 2. Pin the vulnerable app image (Juice Shop latest is shell-less -> documented DVWA fallback)
docker pull vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7

# 3. Victim + networks on stock virtax 0.1.26 (exact flags in docs/architecture.md §3 and scripts/p0-quickstart.sh)
#    victim on victim-app network with egress allowed; mock C2 on mock-C2 network; twins on fresh networks

# 4. Inside the victim: p0_victim_boot_fix.sh (DVWA apache /run/lock) + p0_victim_setup.sh (benign)
# 5. twin capture -> twin fork --egress eth0=none -> twin acquire -> twin analyze -> controls -> ledger
```

The exact `vx` flags are in `docs/architecture.md` §3 and `scripts/p0-quickstart.sh`. The 2026-12-29
run passed capture/fork/acquire/analyze + controls + ledger verify/tamper (see `results/boxd/` and
`evidence/p0/`).

### One-command incident run (`twin incident`, EFI)

On the boxd host with the EFI scenario up (victim `p1-victim`, mock C2 `p1-c2`, network `p1-open`,
tools `avml` / `vol` / ISF / `yara`, SSH key `~/.ssh/twin_efi`; bring-up scripts
`scripts/efi-scenario-up.sh` + `scripts/p1-setup-scenario.sh`; from-zero setup in
[docs/fresh-host-quickstart.md](fresh-host-quickstart.md)), the whole loop is one command:

```bash
twin incident --scenario dvwa-beacon --case ~/cases/inc-4 --replay-runs 1
# preflight -> keygen/ledger init -> capture -> fork acq (fresh network, members 1, no public ports)
# -> acquire (twin-memcap full-zero default; coverage manifest + coverage_sha256 in ledger)
# -> analyze (Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0, agreement required)
# -> teardown acq -> replay (R1/R2/R1b x N) -> contain (--restore)
# -> remediate (patch + proof + unpatched rollback + original untouched + cold-boot clean-memory proof)
# -> cleanup point -> checkpoint -> RFC 3161 anchor (fail closed) -> offline verify (--require-anchor)
# -> tamper/truncation self-checks -> summary.json + summary.md
```

`--scenario` loads `profiles.<name>` from `scenario/ground_truth.json` (victim/mock-C2/network names
or ids, beacon pid, expected banner/pslist/bash lines, replay/containment/remediation specs). Flags:
`--replay-runs N` (default 1), `--no-reboot-proof` (skip the cold-boot YARA/YARA-X proof),
`--yara-x <yr>`, `--memcap <bin>`, `--case <dir>` (case key `case.key` 0600 stays in that dir, never
committed). The case evidence written to `<case>/`: `ledger.jsonl`, `checkpoint.json`,
`checkpoint.tsr`, `checkpoint.anchor.json`, `verify.json`, `tamper/`, `summary.json`, `summary.md`,
`case.pub`, stage JSONs. Measured runs on twin-b EFI are in `results/boxd/incident/` and
`docs/evidence-program.md`.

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
- Analysis ran on the boxd host (`twin-a` / `twin-b`), not an isolated analyst OCI machine. Default
  acquisition is `twin-memcap` 1.0.0 full-zero: every byte of every System RAM range including zero
  pages (2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes on OCI, 3 records, omitted 0;
  no MMIO holes). AVML 0.22.0 is used for cold-boot proof dumps and `--tool avml` coverage mode:
  it elides all-zero 16 MiB blocks and its check-zero code path fails closed if an elided System
  RAM chunk is non-zero (code path in `src/coverage.rs`; not claimed as a measured run; the 3,072 B
  low-memory kcore gap `0x9f000–0x9fbff` is emitted as a LiME record by `twin-memcap` full-zero,
  not measured via `/dev/mem`). The point remains primary evidence.
- The beacon's marker strings are intentional and public — this is a controlled scenario, not a
  detection benchmark. Do not present it as malware detection.
- **EFI scenario (twin-b) deviations, recorded honestly:** victim and mock C2 share network
  `p1-open` (so the captured beacon has one fixed C2 IP `10.64.0.2` reachable from the original and
  from R2/R1b); the victim app is DVWA 2.5 from the source tarball (no container runtime in the EFI
  Debian guest, 2 GiB RAM); EFI machines have no virtax guest channel, so the `twin` Guest transport
  uses host→guest SSH (`~/.ssh/twin_efi`, user `twin`, `sudo bash -s`) for in-guest commands and
  file transfer; analysis runs on the twin-b host, not a separate isolated analyst machine.
- **sockstat is timing-sensitive on EFI:** the beacon's `connect()` socket is transient (2 s of a 4 s
  cycle), so natural dumps can show 0 TCP rows in `linux.sockstat`; `acq3` recovered the expected
  `SYN_SENT` row only after `SIGSTOP`-freezing the beacon mid-connect. `twin analyze` records the
  sockstat finding as measured and does not weaken the ground-truth predicate.
- **Warm reboot is a diagnostic; the gate is a cold boot:** the beacon's protocol line survives in
  freed-page/slab copies after the process is killed and files removed; P1 saw 1 rule hit / 4 offsets
  in-memory and 0 after reboot (N=1); incident runs with YARA proof: inc-2 1 rule hit / 12 string hits
  in patched memory and 1 rule hit / 24 string hits after warm reboot (14,817 ms); quickstart inc-1
  0/0 in patched memory and 1 rule hit / 1 string hit after warm reboot (16,562 ms); inc-3 ran
  `--no-reboot-proof` (no YARA proof); 2026-12-30 inc-4/inc-5 use the cold-boot gate (pre-fix
  1 rule hit / 10,816 and 1 / 10,623 string hits; cold-boot dump 0 hits on YARA 4.6.0 and YARA-X
  1.25.0, marker 0, `warm_reboot_diagnostic=null`). The cold-boot clean-memory proof (patched disk booted without a point on a
  fresh network, fresh anonymous memory) shows 0 YARA 4.6.0 hits, 0 YARA-X 1.25.0 hits, pslist beacon
  0 and marker 0 in 20/20 runs on twin-b EFI; remediation passes on the probe differential, original
  untouched, rollback and cold-boot proof.
- **`twin incident` restores the victim's egress after containment checks** (`egress_restored=true`)
  so runs are repeatable; `twin contain` without `--restore` leaves the machine contained.

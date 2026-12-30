# Network isolation, egress rules, containment and fork fidelity

How Virtax Twin keeps a twin away from production and from the internet on stock virtax 0.1.26, what
egress rules actually cover, and what a fork does **not** copy from the original. Fork isolation
controls ran on `twin-a` on 2026-12-29 (N=1, 22/22 PASS in `results/boxd/controls.log`); repeated
trials ran on `twin-b` (EFI Debian 13 victim, 2026-12-29/30): **N=20 replay differential 20/20**
(`results/boxd/replay.csv`), **N=20 containment 20/20** (`results/boxd/containment.csv`) and
**N=20 remediation proof 20/20** (`results/boxd/remediation.csv`). Hardening runs on 2026-12-30:
**N=20 dedicated-network isolation 20/20** plus **3×3 controls** on `twin-a` OCI
(`results/boxd/hardening/isolation/`), **N=20 `twin contain --isolate` unplug + restore 20/20** on
`twin-a` OCI (`results/boxd/hardening/containment/`) and **N=20 cold-boot clean-memory proofs 20/20**
on `twin-b` EFI (`results/boxd/hardening/cold_boot/`).

Sources: virtax 0.1.26 docs `build/fork`, `build/isolate`, `concepts/networks`, `concepts/points`,
`internals/machine-network`, `internals/node-guard` and the CLI read in HOME-120; corrections in
HOME-119 §8 and HOME-122 §8.

## 1. The three rules

1. **A fresh network per case.** `vx network create --name twin-isolated --json`. Machines on one
   network can reach each other and nothing on another network. A twin forked onto production's
   network can reach production peers no matter what its egress rule is.
2. **Explicit `--egress eth0=none` on every twin.** From 0.1.22 a net given without `--egress`
   **inherits the egress the source's net of the same name had at the point**. `twin fork` refuses
   any egress value other than `eth0=none` unless `--allow-non-none` is passed for a labelled
   negative-control twin.
3. **No public ports on twin machines.** Do not allocate or route a public port to a twin; the
   analyst machine and all replay/remediation twins sit on twin networks with egress none.

```bash
NET_TWIN=$(vx network create --name twin-isolated --json | jq -r .id)
COPY=$(vx disk copy "$BOOT_DISK" --name acq-boot --json | jq -r .id); vx disk wait "$COPY"
ACQ=$(vx machine create "$COPY" --point "$POINT" --name acq-1 \
        --net "eth0=$NET_TWIN" --egress eth0=none --wait --json | jq -r .id)
vx machine get "$ACQ"      # expect: eth0 net net_... 10.64.x.y  out: nothing
```

Egress is a property of **each net device** (`NetDevice.egress`), not of the network: a network has
no egress field. A machine with several net devices can have a different rule on each.

## 2. What egress rules do and do not cover

- Egress rules judge **outbound internet traffic only**, per net device.
- `none` blocks outbound internet and makes external DNS return `NXDOMAIN` over UDP and TCP ("no data
  leaves the machine inside a DNS query"). **Names of its own network still resolve.**
- **Same-network peers remain reachable.** Egress rules cannot separate two machines on the same
  network; a destination on another network is dropped by network isolation, not by egress rules.
- Machines cannot open connections to cluster nodes (workers, ingress, control), **but** they do reach
  host services at their address (egress rules never stand in the way of a host service) and the
  cluster's public ports like anyone outside. P0 keeps the cluster free of host services and gives
  twins no public ports; the optional host-service collector (P1) is bound only during acquisition.
- Rules not yet at the worker, or a worker that cannot apply them, let nothing out (fail-closed).

**Wording:** "cuts outbound internet immediately; peer isolation requires a separate network or
pause/stop/unplug." Never "isolates the machine" or "stops lateral movement".

## 3. Proof that a twin has no egress (5 checks + negative control; N=1 on twin-a)

1. **Control-plane state:** `vx machine get $TWIN` shows `eth0 net ... out: nothing`.
2. **Inside the twin** (`vx machine exec`, control path not network): `getent hosts example.com`
   fails / `NXDOMAIN`; `curl -m 3 -sS http://1.1.1.1/` times out; `ip route` shows only the /32 and
   default via 10.64.0.1; the carried-over service still answers on `127.0.0.1` (memory continued).
3. **Negative control:** a twin forked from the *same point* on the mock-C2 network with
   `--egress eth0=all` reaches the internet (e.g. `curl -sS -m 5 https://example.com` → HTTP 200) —
   proving the failure in (2) is the egress policy, not a dead uplink. If boxd has no outbound
   internet, use a local canary on the control network.
4. **Cross-network isolation:** a machine on another network fails
   `nc -zv -w2 <twin-ip> <port>` in both directions.
5. **Original unaffected:** the original still serves its HTTP endpoint (200) and keeps its own
   egress; the fork has a new address and MAC on its fresh network (hostname and
   `/etc/machine-id` are copied from the source disk; see §6); `vx machine get $ORIG` is
   unchanged.
6. Optional worker-side evidence: `sudo conntrack -L` on the boxd host shows no new NAT entries for
   the twin during its outbound attempts.

**Measured N=1 on twin-a (2026-12-29, `results/boxd/controls.log`):** `acq-1` on its fresh network
with `--egress eth0=none` failed external DNS and TCP 1.1.1.1:80/443 and could not reach cross-network
peers, while the carried-over DVWA service still answered locally (HTTP 200); `open-1` on the mock-C2
network with `--egress eth0=all` reached DNS, 1.1.1.1:80/443 and mock C2 `10.64.0.2:4444`; `r1b` on
the mock-C2 network with `--egress eth0=none` still reached mock C2 (same-network probe); the original
victim stayed untouched (HTTP 200, marker file present, `vx machine get` unchanged).

**Measured N=20 on twin-b (EFI Debian 13 victim, 2026-12-29/30, controlled scenario):** each replay
run captured a fresh point of the EFI victim (capture call 6–13 ms, point ready 22–83 ms) and forked
three twins from it (create 114–258 ms): R1 on a fresh `p1-iso-<r>` network with `--egress eth0=none`
(3 attempts/run, 60 total, **0 answered**), R2 on `p1-open` with `--egress eth0=all` (6–7 attempts,
123 total, **129 ACK lines** from the fork IP), R1b on `p1-open` with `--egress eth0=none` (6–7
attempts, 122 total, **126 ACK lines**) — **20/20 differential**, `conntrack_method=flush`
(`sudo conntrack -F`) every run; each run captured a point and forked three twins (R1/R2/R1b ids in `results/boxd/replay.csv`). On this cluster host
conntrack does not see guest→guest traffic (`conntrack -L`/`-D` filters fail on conntrack-tools
1.4.8; `-F` works); the forks visibly inherit the original's `TIME_WAIT` sockets in `ss`. Details:
`results/boxd/replay.csv`, `results/boxd/p1-scenario.json`.

### 3.1 Hardening: per-fork dedicated network assertions (N=20 + 3×3 controls, twin-a OCI, 2026-12-30)

`twin fork` now asserts and records on every fresh fork network: `network_fresh=true`,
`network_members=1` (only the fork), `public_port_count=0` (no public port routed to the fork),
`egress=eth0=none`, `control_plane_eth0_egress` none, and probe results for DNS, TCP
`1.1.1.1:80/443`, the gateway `10.64.0.1` (ping and TCP 22/80/443 parsed from `/proc/net/route`;
recorded for diagnostics but **non-discriminating**: all four gateway probes FAIL in 9/9 control
rows, including R2 and fresh-all where DNS and TCP `1.1.1.1:80/443` succeed, so gateway FAIL carries
no signal and is not counted as isolation evidence), the carried-over local service, and each
`--check-peer`. On a reused control network the fork must be a member (`network_fresh=false`,
`network_members=3`) and the check records that instead of failing.

**Measured N=20 on twin-a OCI (`results/boxd/hardening/isolation/isolation_matrix.csv`):** 20/20
forks rc=0, duration 18,612 / 18,638 / 19,073 / 21,511 ms (min/median/p95/max); every trial:
`network_fresh=true`, `network_members=1`, `public_port_count=0`, address `10.64.0.4`,
`control_plane_eth0_egress=false`; DNS `FAIL`; TCP `1.1.1.1:80` and `:443` `FAIL`; local
carried-over service `OK HTTP/1.0 200 OK`; peer C2 `10.64.0.2:4444` `FAIL`; peer victim
`10.64.0.3:8080` `FAIL`; reverse probes from victim and C2 to the fork IP `fail` in both
directions. Gateway `10.64.0.1` ping/TCP 22/80/443 are `FAIL` 20/20 too, but they are also `FAIL` in
all 9/9 control rows where internet works (R2, fresh-all), so they are non-discriminating and
excluded from the isolation evidence; the discriminating probes are DNS, TCP `1.1.1.1:80/443`, peer
and reverse probes.

**Controls (3 runs each, `results/boxd/hardening/isolation/controls.csv`):**

| Control | Network | Members | Egress | DNS / TCP | Same-network peers (C2, victim) | Reverse probes | Result |
|---|---|---:|---|---|---|---|---|
| R1b | reused `twin-open` | 3 | `eth0=none` | FAIL / FAIL | OK / OK | ok / ok | egress none alone does **not** block same-network peers |
| R2 | reused `twin-open` | 3 | `eth0=all` | OK / OK | OK / OK | ok / ok | control: uplink and peers work with egress all |
| fresh-all | fresh network | 1 | `eth0=all` | OK / OK | FAIL / FAIL | fail / fail | a fresh network blocks peers even with egress all |

Gateway probes (`gateway_ping`, `gateway_tcp_22/80/443`) are `FAIL` in all 9/9 control rows including
R2 and fresh-all, so they are non-discriminating and not used as isolation evidence.

## 4. Replay design: three twins, one variable at a time

| Twin | Network | Egress | Purpose |
|---|---|---|---|
| **R1** | fresh `twin-isolated` | `eth0=none` | isolated twin: mock C2 is on another network, attempts fail |
| **R2** | `replay-open` (mock C2 on the same network) | `eth0=all` | negative control: attempts answered, ACK logged by mock C2 |
| **R1b** | `replay-open` (same network as mock C2) | `eth0=none` | proves egress none does **not** block same-network peers — why the twin must be on a separate network |

- R1 vs R2 gives the blocked-vs-answering differential (N≥20 runs, `results/boxd/replay.csv`).
- R1b is the honest control for the isolation claim: if the mock C2 were reachable from R1, the twin
  was on the wrong network, not merely "blocked by egress".
- **Conntrack:** forks inherit the point's conntrack entries (#2824). Flush
  (`conntrack -D -p tcp --state SYN_SENT`) or wait ≥ 2 min after the last failed connection before
  recording attempts; record which was used.
- Record twin ids, networks, egress rules, attempt-log hashes and fork latency in the ledger
  (`replay` entry).

## 5. Containment precision

```bash
vx machine egress <original> eth0 --none
vx machine get <original>        # out: nothing
vx machine exec <original> -- sh -c 'curl -m 3 -sS http://1.1.1.1/ || echo BLOCKED; getent hosts example.com || echo NXDOMAIN'
vx machine exec <original> -- sh -c 'curl -sS -m 3 http://127.0.0.1:8080/health || true'
```

- Takes effect without a restart; connections no longer allowed are cut; the next DNS lookup uses the
  new rules. The original keeps running with its memory intact.
- **It cuts outbound internet only.** A peer on the same network can still reach the original (and
  the original can reach that peer). For lateral isolation use `vx machine unplug` or move the machine
  to its own network; optionally cut inbound public routing (`vx port route <PORT>` with no `--to`).
- Record before/after egress state, the curl/DNS results, same-network peer reachability (shown
  explicitly), and the cluster event anchor in the `containment` ledger entry.
- **DNS probe:** `systemd-resolved` may answer a cached name after the egress flip; flush caches
  (`resolvectl flush-caches`) or query a valid name never queried before. Random nonexistent names
  return NXDOMAIN even with internet and prove nothing.

**Measured N=20 on twin-b (EFI Debian 13 victim, 2026-12-29/30, `results/boxd/containment.csv`):**
**20/20 pass** — `vx machine egress <victim> eth0 --none` (flip 6–10 ms), `curl` internet
`blocked_timeout` 20/20, DNS `nxdomain` 20/20 (after `resolvectl flush-caches`), original HTTP 200
20/20 and still running 20/20 (beacon pid alive), same-network peer reachable both directions 20/20
(victim → mock C2 `:4444` and C2 → victim `:8080`), and the same-network mock C2 kept ACKing the
beacon **while contained** (4–5 C2 hits per 6 s trial) — the explicit demonstration that egress none
cuts outbound internet only and is **not** lateral isolation. `twin contain --restore` (and
`twin incident`) restores the original's egress after the checks (`restored` 20/20 in P1;
`egress_restored=true` in incident runs); `twin contain` without `--restore` leaves it contained.

### 5.1 `twin contain --isolate` (alias `--unplug`) — full network isolation while running (N=20, twin-a OCI, 2026-12-30)

`twin contain --isolate` runs the egress flip and checks above, then additionally runs
`vx machine unplug <machine> eth0` and verifies the machine keeps running, its local service still
answers 200, no net device remains, external HTTP/DNS fail, and same-network peers fail in both
directions. With `--restore` it plugs a **fresh network** (new network id, new address; egress all)
and verifies external HTTP, DNS and local health recover. Guest HTTP probes use `curl` when present
and fall back to `python3` `urllib` (the OCI guest has no `curl`; `twin` records the raw probe
output).

**Measured N=20 on twin-a OCI (`results/boxd/hardening/containment/containment_matrix.csv`):**
**20/20 pass**, duration 9,338 / 10,426 / 10,517 / 10,608 ms (min/median/p95/max), egress flip
4–7 ms (median 5 ms), unplug 4–8 ms (median 5 ms). `isolate_ok` requires at least one net device
before unplug (`net_devices_before_unplug`, recorded before `vx machine unplug`) and 0 after; the
net-device count fails closed if `shape.devices` is missing. Pre-checks 20/20: egress all, external HTTP
`allowed` (HTTP 403 from 1.1.1.1 counts as allowed), DNS `resolved`, local health `allowed_http_200`,
victim→C2 `ok`, C2→victim HTTP `200`. Egress-none phase 20/20: `blocked_timeout`, DNS `nxdomain`,
local HTTP 200, running, same-network peer reachable both directions (C2 hits during the phase 7–11,
median 10) — the explicit outbound-only demonstration. Unplug phase 20/20: phase `running`,
`net_devices_after_unplug=0`, local health `200` (via `vx exec`), external `blocked`, DNS
`nxdomain`, victim→C2 `fail`, C2→victim HTTP `000` (both directions fail). Restore phase 20/20:
fresh network id (20 distinct), egress `all`, external `allowed`, DNS `resolved`, local health `200`,
`restore_ok=true`; the harness moved the victim back to the original network after each trial
(`move_back_ok=true` 20/20). Invariants 20/20: beacon file hash unchanged, beacon PIDs unchanged
(`pid_unchanged=true`), `outbound_only=true`, `lateral_isolation=true`.

**EFI control channel and topology (twin-b P1 / incident runs):** EFI machines have no virtax guest
channel (`vx machine exec/fs` refuse), so the `twin` Guest transport uses host→guest SSH
(`ssh -i ~/.ssh/twin_efi twin@<guest-ip>`, `sudo bash -s`) for in-guest checks, AVML runs and patch
application; OCI machines use `vx machine exec/fs`. In the twin-b scenario the victim and the mock C2
share network `p1-open` (so the captured beacon has one fixed C2 IP `10.64.0.2` reachable from the
original and from R2/R1b); R1 is always on a fresh isolated network. This deviates from the
separate `victim-app` network in §1 and is recorded in `results/boxd/p1-scenario.json` and
`scenario/ground_truth.json` (`profiles.dvwa-beacon.topology_note`).

## 6. Fork fidelity — the fork is not the point

A fork is a disposable replica started from the point; the point stays as primary evidence.

| Property | Point | Fork |
|---|---|---|
| Memory/CPU/devices/disks at one instant | frozen exact instant | starts from that state, then runs and drifts |
| Address / MAC / generation id | original values | **new** values on a fresh network (measured on twin-b EFI: addresses distinct 10/10, MACs distinct 10/10, per-fork `02:00:0a:40:00:0N`) |
| `/etc/hostname` | original | **copied unchanged** (`twin-efi` in every fork; measured 0/10 distinct on twin-b EFI) |
| Clock | original | **set by init** |
| RNG | original state | **not reseeded in EFI Debian guests**; the #2980 RNG reseed at carry applies to the virtax guest kernel module only, and userspace RNG duplication persists in stock 0.1.26 (PR #2995 fixed #2980 after v0.1.26) |
| `/etc/machine-id`, SSH host keys | original | **copied unchanged** (identity collision with the original; machine-id measured 0/10 distinct, `f5f07e6ff62985058167d3a42b7511f2`, on twin-b EFI) |
| Conntrack | original | **inherited** from the point (#2824) |
| Worker memory | point memory counted once | fork can take up to **2×** its memory on the worker |
| Cross-host portability | — | arm64 only on the same CPU model; x86-64 single-box demo avoids the question |

Consequences for claims and ledger entries:

- The dump is a **fork-acquired replica**, not a bit-exact image of the original at capture time.
- **Cold-boot clean-memory proof (remediation):** a patched disk can also be booted as a *cold twin*
  with **no point** (`vx machine create` without `--point`), so guest RAM is fresh anonymous
  zero-filled memory rather than a fork of the original's memory. `twin remediate --yara-proof`
  plants a random `TWIN_COLD_MARKER_<32hex>` in the fix fork's memory only, stops the fix fork, copies
  its patched disks, creates the cold twin on a fresh network, dumps it with AVML 0.22.0, and
  requires 0 YARA 4.6.0 hits, 0 YARA-X 1.25.0 hits, Vol3 pslist beacon 0, marker occurrences 0,
  hash in==out and a changed boot_id. The summary derives `created_with_point`, `boot_kind`,
  `memory_backing` and `egress` from the recorded `vx machine create` request (`create_request`),
  and labels `boot_id_changed` as supporting evidence only because a warm reboot also changes
  `boot_id`. **Measured N=20 on twin-b EFI: 20/20 pass** — see
  `results/boxd/hardening/cold_boot/cold_boot.csv` and `summary.json` (warm reboot is an opt-in
  diagnostic only, never a pass gate).
- **Cold restore is not from a point's frozen disk.** On the twin-b EFI lab, a machine created
  without `--point` from a copy of a point's frozen disk did not boot (phase `running`, SSH
  `Connection refused` for 13+ min); cold boot worked from copies of the machine's **live**
  boot+seed disks (10/10, 11.7–12.8 s, median 12.2 s, fresh `boot_id`) — see
  `docs/design/fixtures-lab-results.md` and `results/boxd/fixtures/efix2/`. This is an
  implementation constraint, not a virtax guarantee.
- Record fork identity (twin id, network, egress, start time) alongside the dump hash; note the
  point id as the primary evidence.
- Record conntrack handling for replay; record the RNG caveat in `docs/claims.md` C16.
- For point provenance, verify a per-machine memory marker before sealing (open bug #2966: capture
  after a server restart can freeze/save another machine's memory). If #2966 reproduces, capture one
  machine per worker, file an upstream repro, and never seal an unverified point (T-F9).

## 7. Capacity rules tied to isolation

- One boxd machine: 16 vCPU / 32 GiB / 100 GB disk, file pool **48 GiB** (not 64), no `put_away`,
  overcommit 1, 2 GiB demo machine, ≤ 4 forks, 6 GiB analyst machine, dumps off the pool.
- Keep ≥ 10 GiB filesystem headroom after pool + 20 GiB local reserve; delete per-run forks, disk
  copies and dumps after hashing/encryption; keep only the retained point + final evidence bundle.
- Measured `df -h /`, `vx cluster pool`, `vx node get` and RAM headroom: N=1 on twin-a in
  `evidence/p0/logs/pool-after-cleanup.txt` (48 GiB free after cleanup) and `results/boxd/hour0.log`;
  twin-b EFI P1 runs kept ≤ 4 EFI machines of 2 GiB at a time (victim + mock C2 + ≤ 3 forks; peak
  ~12 GiB of 31 GiB), and after cleanup `results/boxd/p1-cleanup.txt` records final state 0
  machines / 0 points / 0 disks / 0 networks, pool 48 GiB free; repeated-trial headroom measurements
  beyond that remain `TODO(evidence)` (T-F7).

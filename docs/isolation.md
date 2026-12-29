# Network isolation, egress rules, containment and fork fidelity

How Virtax Twin keeps a twin away from production and from the internet on stock virtax 0.1.26, what
egress rules actually cover, and what a fork does **not** copy from the original. Fork isolation
controls ran on `twin-a` on 2026-12-29 (N=1, 22/22 PASS in `results/boxd/controls.log`); repeated
trials, replay differential and containment checks remain `TODO(evidence)`.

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
3. **Negative control:** a twin forked from the *same point* on its own network with
   `--egress eth0=all` reaches the internet (e.g. `curl -sS -m 5 https://example.com` → HTTP 200) —
   proving the failure in (2) is the egress policy, not a dead uplink. If boxd has no outbound
   internet, use a local canary on the control network.
4. **Cross-network isolation:** a machine on another network fails
   `nc -zv -w2 <twin-ip> <port>` in both directions.
5. **Original unaffected:** the original still serves its HTTP endpoint (200) and keeps its own
   egress; the fork has a new address/MAC/hostname; `vx machine get $ORIG` is unchanged.
6. Optional worker-side evidence: `sudo conntrack -L` on the boxd host shows no new NAT entries for
   the twin during its outbound attempts.

**Measured N=1 on twin-a (2026-12-29, `results/boxd/controls.log`):** `acq-1` on its fresh network
with `--egress eth0=none` failed external DNS and TCP 1.1.1.1:80/443 and could not reach cross-network
peers, while the carried-over DVWA service still answered locally (HTTP 200); `open-1` on the mock-C2
network with `--egress eth0=all` reached DNS, 1.1.1.1:80/443 and mock C2 `10.64.0.2:4444`; `r1b` on
the mock-C2 network with `--egress eth0=none` still reached mock C2 (same-network probe); the original
victim stayed untouched (HTTP 200, marker file present, `vx machine get` unchanged). Repeated trials
and the containment checks on the original remain `TODO(evidence)`.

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

## 6. Fork fidelity — the fork is not the point

A fork is a disposable replica started from the point; the point stays as primary evidence.

| Property | Point | Fork |
|---|---|---|
| Memory/CPU/devices/disks at one instant | frozen exact instant | starts from that state, then runs and drifts |
| Address / MAC / hostname / generation id | original values | **new** values |
| Clock | original | **set by init** |
| RNG | original state | **reseeded by init**; userspace RNG duplication persists (#2980, fixed by PR #2995 after v0.1.26) |
| `/etc/machine-id`, SSH host keys | original | **copied unchanged** (identity collision with the original) |
| Conntrack | original | **inherited** from the point (#2824) |
| Worker memory | point memory counted once | fork can take up to **2×** its memory on the worker |
| Cross-host portability | — | arm64 only on the same CPU model; x86-64 single-box demo avoids the question |

Consequences for claims and ledger entries:

- The dump is a **fork-acquired replica**, not a bit-exact image of the original at capture time.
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
  repeated-trial headroom measurements remain `TODO(evidence)` (T-F7).

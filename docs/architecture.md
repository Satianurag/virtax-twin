# Architecture — how Virtax Twin maps onto stock virtax 0.1.26

Status: **P0 stages real; full P0 loop run once on twin-a (2026-12-29, N=1).** `twin capture`, `twin
fork`, `twin acquire`, `twin analyze` and `twin marker-check` are implemented in `src/vx.rs`,
`src/state.rs`, `src/marker.rs` and `src/stages.rs` and talk to stock virtax 0.1.26 via the `vx` CLI.
The ledger, checkpoints and offline verifier are real and tested. `twin replay`, `twin contain` and
`twin remediate` remain **plan-only stubs** (exit 4). The controlled P0 run on `twin-a` (host + steal
recorded) produced `results/boxd/` rows and the raw bundle `evidence/p0/`; repeated trials (N≥100 /
N≥20) are `TODO(evidence)`. Exact commands below were verified on boxd for capture/fork/acquire/analyze;
replay/contain/remediate remain design targets.

## 1. The loop

```mermaid
flowchart LR
  subgraph box["boxd machine A — single-node virtax 0.1.26 (control+worker+ingress, x86-64, pool 48 GiB)"]
    subgraph appnet["app network (egress allowed)"]
      ORIG["original OCI machine (2 vCPU / 2 GiB)<br/>vulnerable app + benign beacon + persistence"]
    end
    subgraph twin_net["fresh twin network — every twin eth0: --egress eth0=none, no public ports"]
      ACQ["acquisition fork (from incident point)"]
      REM["remediation fork (patched)"]
      PROOF["proof fork (from remediated point)"]
    end
    subgraph open_net["replay-open network (mock C2 on the same network)"]
      R2["control twin R2 (--egress eth0=all)"]
      R1B["same-network probe R1b (--egress eth0=none)"]
      C2["mock C2 (benign)"]
    end
    ANALYST["analyst OCI machine (6 GiB, egress none)<br/>Volatility 3 + YARA + ISF"]
    CTRL["twin CLI + evidence ledger<br/>hash chain + Ed25519 + Merkle checkpoints"]
  end
  LAPTOP["operator laptop (SSH tunnel / raw port)"] -->|"twin CLI (capture/fork/acquire/analyze real; replay/contain/remediate plan-only)"| CTRL
  ORIG -. "1. vx machine capture + vx point pin (point)" .-> ACQ
  ACQ -->|"2. in-fork AVML dump + sha256"| ANALYST
  ANALYST -->|"3. findings + hashes"| CTRL
  ORIG -. "4. replay twins from the same point" .-> R2
  ORIG -. "4. replay twins from the same point" .-> R1B
  R2 --> C2
  CTRL -->|"5. vx machine egress ORIG eth0 --none"| ORIG
  CTRL -->|"6. remediation proven in twin, original untouched"| REM
  REM --> PROOF
  CTRL -->|"7. seal + checkpoint"| VERIFY["twin verify (offline, pinned pubkey)"]
```

One boxd machine; no core patches; stock virtax 0.1.26 pinned; no host services in P0 (so egress-none
twins can reach nothing outside their network).

## 2. Components

| Component | Where | Status |
|---|---|---|
| `twin` CLI + library | `src/` | **real** for `keygen`, `pubkey`, `verify`, `ledger {init,append,checkpoint,show,proof,verify,bench}`, `capture`, `fork`, `acquire`, `analyze`, `marker-check` (ran on twin-a 2026-12-29, N=1); **stubs** (plans, exit 4) for `replay`, `contain`, `remediate` |
| Evidence ledger + checkpoints | `src/ledger.rs`, `src/merkle.rs`, `src/verify.rs`, `docs/ledger.md` | **real**, 21-case tamper suite |
| Independent reference verifier | `scripts/verify_reference.py` | **real** (Python stdlib, pure-Python Ed25519) |
| Controlled scenario | `scenario/`, `docs/scenario.md` | **fixtures real** (beacon static build, mock C2, persistence, YARA rule); DVWA victim pinned by digest (Juice Shop fallback); digests + runtime values recorded in `scenario/ground_truth.json` |
| Acquisition image (AVML v0.21.0) | planned OCI image | **P0 ran AVML 0.21.0 in-fork on twin-a** (binary uploaded via `vx machine fs write`, `vx machine exec` kept open); OCI image packaging `TODO(evidence)` |
| Analyst image (Volatility 3 + YARA + ISF) | planned OCI image | **P0 ran `twin analyze` on the boxd host `twin-a`** (Vol3 2.28.2 + ISF + YARA; ground truth 1/1); isolated analyst OCI image `TODO(evidence)` |
| Packaging | OCI images + `twin` CLI + optional host/guest service (`cluster.toml`) | `TODO(evidence)`; no App manifest claim |
| CI | `.github/workflows/ci.yml` | workflow committed; run URL `TODO(evidence)` |

## 3. Stage-by-stage contract

Each stage maps to one `twin` command, one exact virtax CLI/API sequence, one ledger `kind`, and one
Gate F test. The P0 stages (`capture`, `fork`, `acquire`, `analyze`, `marker-check`) emit and seal
these fields plus marker/guard fields (see `evidence/p0/ledger.jsonl`); the remaining stub plans
(`twin <stage> --json`) still print the planned fields.

### 3.1 `twin capture` — point of a live machine (real; twin-a N=1)

```bash
POINT=$(vx machine capture victim --name incident-1 --json | jq -r .id)   # returns at once
vx point wait "$POINT"                                                    # until any worker can start from it
vx point pin "$POINT"                                                     # keep whole on the single worker
vx point get "$POINT" --json                                              # id, of, shape, disks, ready, made, pinned
vx cluster events --json                                                  # anchor event positions
```

API: `Machine.Capture(CaptureRequest{machine, described}) → Point`; `Point.Ready`; `Point.Pin`.
Ledger kind `point.captured`; payload fields: `point_id, of_machine, name, made, ready, shape,
disks, pinned, event_anchor, capture_pause_ms, point_ready_ms`.
Gate F: T-F2 (capture pause / point-ready), T-F9 (marker provenance, #2966).

### 3.2 `twin fork` — twin from the point on a fresh network, egress none (real; twin-a N=1)

```bash
NET_TWIN=$(vx network create --name twin-isolated --json | jq -r .id)
COPY=$(vx disk copy "$BOOT_DISK" --name acq-boot --json | jq -r .id); vx disk wait "$COPY"
TWIN=$(vx machine create "$COPY" --point "$POINT" --name acq-1 \
        --net "eth0=$NET_TWIN" --egress eth0=none --wait --json | jq -r .id)
vx machine get "$TWIN"     # expect: eth0 net ... 10.64.x.y  out: nothing
```

API: `Disk.Copy`; `Machine.Create(FromPoint{point, disk}, devices:[NetDevice{name:"eth0",
network:NET_TWIN, egress: Egress{everything:false}}])`.
Ledger kind `fork.created`; fields: `twin_id, point_id, disk_copy_id, network_id, egress,
start_latency_ms, isolation_checks, event_anchor`.
Guard: the CLI refuses any `--egress` other than `eth0=none` unless `--allow-non-none` is passed
(negative-control twin). Gate F: T-F2, T-F4 (4 forks), T-F8 (RNG/conntrack).

### 3.3 `twin acquire` — AVML inside the fork (real; twin-a N=1)

```bash
vx machine fs write "$TWIN" /tmp/avml --input ./bin/avml --mode 755
vx machine exec "$TWIN" -- /tmp/avml acquire --source /proc/kcore /tmp/mem.lime   # keep the exec open
vx machine exec "$TWIN" -- sh -c 'sha256sum /tmp/mem.lime; cat /proc/version; grep -o la57 /proc/cpuinfo | head -1'
vx machine fs read "$TWIN" /tmp/mem.lime > "$OUT/mem.lime"
sha256sum "$OUT/mem.lime"     # must equal the in-fork hash
```

`vx machine exec` has no `--keep`: the process is killed ~3 s after the caller goes away, so the
controller must hold the exec open (SDK `keep=True` / `as_="avml"`). Ledger kind `acquisition`;
fields: `tool, tool_version, tool_sha256, fork_id, source, started_at, ended_at, size_bytes,
sha256_in_fork, sha256_out_of_fork, proc_version, la57_flag, provenance_marker_ok`.
Dump stays off the pool, is encrypted at rest and is never committed. Gate F: T-F1a, T-F9.

### 3.4 `twin analyze` — Volatility 3 + YARA (real; twin-a N=1, analyst on boxd host)

```bash
vx machine create "$ANALYST_BOOT" --name analyst --cpus 2 --memory 6G \
  --net "eth0=$ANALYST_NET" --egress eth0=none --wait -- sleep infinity --json
vx machine fs write "$ANALYST" /evidence/mem.lime --input ./mem.lime
vx machine exec "$ANALYST" -- sh -c 'vol -s /opt/isf -f /evidence/mem.lime banners'
vx machine exec "$ANALYST" -- sh -c 'vol -s /opt/isf -f /evidence/mem.lime linux.pslist'
vx machine exec "$ANALYST" -- sh -c 'for p in pstree psaux bash sockstat malfind; do vol -s /opt/isf -f /evidence/mem.lime linux.$p; done'
vx machine exec "$ANALYST" -- sh -c 'yara -s /opt/rules/twin_beacon.yar /evidence/mem.lime'
```

Ledger kinds `analysis` and `yara`; fields: `analyst_machine_id, analyst_location, volatility_version,
isf_sha256, rules_sha256, plugins, output_sha256, wall_ms, peak_rss_kb, banner_match, findings`.
P0 implementation: `twin analyze --dump <lime> --path oci-la57|efi|auto --vol-bin <vol> [--isf <dir>]
--rules <yar> --out <dir> --plugins ... [--expect-banner ...] [--expect-bash ...] [--expect-sockstat ...]
[--malfind-expected empty] [--min-pslist-rows N]`; it records `analyst_location` (`boxd-host` in the
P0 run, because the isolated analyst OCI machine was not used) and verifies the dump header/la57
before parsing. Gate F: T-F1b (ISF built for the 6.18.66 kernel, banner match; `oci-la57` path via
`vol5.py` 5-level patch), T-F3, plus the EFI stock path (`--path efi` with the Debian dbgsym ISF,
verified N=1 on `mem-efi2.lime`, see `evidence/p0/efi-analyze-result.json`).

### 3.5 `twin replay` — branching replay differential (plan-only, exit 4)

R1 on `twin-isolated` with `--egress eth0=none`; R2 on `replay-open` (mock C2 on the same network)
with `--egress eth0=all`; R1b on `replay-open` with `--egress eth0=none` (same-network probe).
Flush conntrack (`conntrack -D -p tcp --state SYN_SENT`) or wait ≥ 2 min; compare attempt logs across
N≥20 runs. Ledger kind `replay`; fields: `point_id, runs, r1_twin_ids, r2_twin_ids, r1b_twin_ids,
egress_rules, conntrack_handled, r1_attempts_blocked, r2_attempts_answered, r1b_same_network_reached,
attempt_log_sha256, differential`. Details: `docs/isolation.md` §4, `docs/scenario.md`.

### 3.6 `twin contain` — cut outbound internet on the original (plan-only, exit 4)

```bash
vx machine egress victim eth0 --none
vx machine get victim                         # out: nothing
vx machine exec victim -- sh -c 'curl -m 3 -sS http://1.1.1.1/ || echo BLOCKED; getent hosts example.com || echo NXDOMAIN'
```

Ledger kind `containment`; fields: `machine_id, net, egress_before, egress_after, verified_at,
curl_result, dns_result, same_network_peer_reachable, check_output_sha256, event_anchor`.
Outbound-internet only, per net device; same-network peers stay reachable (shown explicitly); lateral
isolation needs `vx machine unplug` / a network move. Gate F: T-F2 + containment checks.

### 3.7 `twin remediate` — prove the fix in a twin (plan-only, exit 4)

Fork `F` on the twin network (`--egress eth0=none`), apply the patch inside `F`, capture a remediated
point (`vx machine capture F --name remediated`), fork proof twin `P` from it, run the probe: it must
**fail** on `P` and **pass** on the unpatched twin; the original is untouched (API/events + probe).
Ledger kind `remediation`; fields: `fix_fork_id, patch_diff_sha256, remediated_point_id, proof_fork_id,
probe_output_sha256, probe_patched_fails, probe_unpatched_passes, original_untouched`.
Rollback = discard the fork; never patch the original.

## 4. Load-bearing primitives and negative/control tests

| Primitive | Removed / control | Expected failure (measured N=1 on twin-a where noted; repeated trials `TODO(evidence)`) |
|---|---|---|
| Point + fork (memory CoW) | No point → no twin; fork on original network | No frozen state / twin reaches production peers |
| Fresh network + per-device `--egress eth0=none` | Control twin R2 (`open-1`) with `--egress eth0=all` on its own network | R2 reaches internet / mock C2; R1 (`acq-1`) does not — **measured N=1** (`results/boxd/controls.log`) |
| Separate network | R1b on the mock-C2 network with `--egress eth0=none` | R1b **still** reaches the mock C2 (egress rules are outbound-internet only) — **measured N=1** (`results/boxd/controls.log`) |
| Live egress change | Containment on the original | outbound curl times out, DNS NXDOMAIN, original HTTP health 200 (`TODO(evidence)`: contain stage still plan-only) |
| Pins + events | Unpinned point | slower/less deterministic fork; events give the ledger anchor |
| Host/guest service (P1) | Not installed in P0 | egress-none twins cannot reach host services (cluster stays free of them) |

## 5. Packaging (what exists vs what does not)

- **Exists in 0.1.26:** OCI images, `vx` CLI/SDK/gRPC API, `cluster.toml` host/guest services,
  egress rules, events, pins.
- **Does not exist in 0.1.26:** a virtax App manifest/install format or Apps catalog; `vx disk export`.
- **Twin packaging:** OCI images (acquisition + analyst) + the `twin` CLI binary + docs + optional
  host/guest service (`after-start-from-point` hook or collector, P1) — "installable app/add-on on
  documented extension points, in the direction of the roadmap's virtax Apps line". No core patches.

## 6. Failure and recovery model

| Fault | Expected behaviour | Evidence |
|---|---|---|
| `kill -9` fork VMM / fork dies mid-acquisition | Original untouched; dump hash mismatch/absent → discard, fork again from the same point, retry succeeds | `results/boxd/failure_injection.log` (`TODO(evidence)`) |
| `/proc/kcore` unreadable or AVML blocked in OCI | Gate flips to EFI Debian + `no5lvl` + dbgsym ISF (T-F5); if both fail, flip the direction (Provenance) per HOME-122 | `results/boxd/hour0.log`, `evidence/p0/efi-analyze-result.json` (EFI stock path verified N=1 on twin-a) |
| `la57` active and Vol3 cannot translate | EFI path with `no5lvl` | same |
| Point capture provenance (#2966) marker mismatch | Do not seal; capture one machine per worker; file upstream repro | **real** guard: `src/marker.rs`, `src/stages.rs`; `twin marker-check` exits 5; twin-a N=1 in `results/boxd/controls.log` and `evidence/p0/` |
| Pool full / disk pressure (#3052) | Pool 48 GiB, dumps off pool, ≤4 forks, delete per-run forks | `evidence/p0/logs/pool-after-cleanup.txt` (48 GiB free after P0 cleanup, N=1) |
| Append to a tampered ledger | `twin ledger append` re-verifies and refuses (exit 2) | **real**, `tests/tamper.rs::append_refuses_tampered_ledger` |
| Tail truncation / rewrite / wrong key | `twin verify` fails at exact line/seq or reports `tail_truncation` / `history_rewritten` | **real**, `tests/tamper.rs` |

## 7. What Gate F landed (P0) and what remains

Gate F ran on the boxd machine (`twin-a`) with stock virtax 0.1.26. The P0 stages (`capture`, `fork`,
`acquire`, `analyze`, `marker-check`) are wired in `src/stages.rs` and completed one controlled loop
on 2026-12-29 (N=1): raw logs/CSVs under `results/boxd/` and the raw bundle under `evidence/p0/`.
`replay`, `contain` and `remediate` remain plan-only; repeated trials remain `TODO(evidence)`. Keep
secrets (API key, tokens, signing key) out of every file.

### 7.1 Environment and preflight

- `results/boxd/environment.txt`: `uname -a`, `rustc --version`, `vx --version`, `vx cluster version`,
  `vx node list`, `vx cluster pool`, `df -h /`, CPU model, 60 s steal probe output, boxd machine id /
  size (16 vCPU / 32 GiB / 100 GB), pool size chosen (48 GiB), whether `put_away` is off.
- `results/boxd/hour0.log`: T-F1a (`/proc/version`, `zcat /proc/config.gz | grep -E
  'PROC_KCORE|LOCKDOWN|KALLSYMS_ALL'`, `grep la57 /proc/cpuinfo`, `/proc/cmdline`,
  `head -c 1M /proc/kcore | sha256sum`), AVML version/sha256, exit code, dump size, in-fork vs
  host sha256, copy-out throughput; T-F1b ISF build log + banner match + Vol3 plugin outputs;
  T-F9 marker check output; T-F2 isolation checks + negative control; T-F4 4 forks + `vx node get`.

### 7.2 Stage values the ledger expects (exact payload fields)

| Stage / ledger kind | Required payload fields (from the stub plans) |
|---|---|
| `point.captured` | `point_id, of_machine, name, made, ready, shape, disks, pinned, event_anchor, capture_pause_ms, point_ready_ms` (+ P0: `marker_token, marker_planted, marker_pid, marker_readback_ok, marker_file, guard, pinned_wait_ms, point_wait_call_ms, worker`) |
| `fork.created` | `twin_id, point_id, disk_copy_id, network_id, egress, start_latency_ms, isolation_checks, event_anchor` (+ P0: `address, allow_non_none, boot_disk_id, control_plane_eth0_egress, disk_copy_ms, network_created, network_name, worker`) |
| `acquisition` | `tool, tool_version, tool_sha256, fork_id, source, started_at, ended_at, size_bytes, sha256_in_fork, sha256_out_of_fork, proc_version, la57_flag, provenance_marker_ok` (+ P0: `copyout_ms, dump_path, hash_match, in_fork_path, la57_lines, marker_counts, marker_occurrences, marker_token, other_marker_occurrences, other_markers_checked, other_markers_found, point_id, size_in_fork_bytes, tool_size_bytes, upload_ms, wall_ms, worker`) |
| `analysis` | `analyst_machine_id, volatility_version, isf_sha256, rules_sha256, plugins, output_sha256, wall_ms, peak_rss_kb, banner_match, findings` (+ P0: `analyst_location, dump_path, dump_sha256, dump_size_bytes, isf_file, outputs, path, plugin_errors, plugin_results, rules_file, yara`) |
| `replay` | `point_id, runs, r1_twin_ids, r2_twin_ids, r1b_twin_ids, egress_rules, conntrack_handled, r1_attempts_blocked, r2_attempts_answered, r1b_same_network_reached, attempt_log_sha256, differential` |
| `containment` | `machine_id, net, egress_before, egress_after, verified_at, curl_result, dns_result, same_network_peer_reachable, check_output_sha256, event_anchor` |
| `remediation` | `fix_fork_id, patch_diff_sha256, remediated_point_id, proof_fork_id, probe_output_sha256, probe_patched_fails, probe_unpatched_passes, original_untouched` |

`twin ledger append --kind <kind> --payload '<json>'` accepts any TCJ-compatible payload (no floats).

### 7.3 Evidence files (columns defined in `docs/evidence-program.md`)

- `results/boxd/capture_fork.csv` — N≥100 trials: `trial, run_kind(capture|fork), machine, point_id,
  fork_id, capture_pause_ms, point_ready_ms, fork_start_ms, host, cpu_steal_pct, notes`.
- `results/boxd/acquisition.csv`, `analysis.csv` — N≥20 runs: hashes, sizes, timings, banner match,
  ground-truth match booleans, Vol3/ISF/rules versions and hashes.
- `results/boxd/replay.csv` — N≥20: R1/R1b/R2 attempt counts, conntrack method, differential.
- `results/boxd/containment.csv` — N≥20: curl/DNS results, original health, same-network peer result.
- `results/boxd/remediation.csv` — N≥20: probe patched/unpatched, original untouched, rollback.
- `results/boxd/failure_injection.log` — ≥1 real fault (e.g. `kill -9` fork VMM mid-acquisition →
  retry succeeds, original untouched) with timestamps and hashes.
- `results/boxd/marker_check.log` — T-F9 per-machine marker results (#2966).
- `results/boxd/demo.sh` or `quickstart.log` — clean-shell one-command repro on the boxd machine.

### 7.4 Code hand-off points

- Stage adapters go in a new module (e.g. `src/stages/`) implementing the same plan structs; the CLI
  argument shapes are already fixed in `src/main.rs` and `src/stubs.rs` (keep them stable).
- Every stage should call `ledger::append_entry` (real, verified) with the payload fields above and
  write a checkpoint (`ledger::make_checkpoint` + `write_checkpoint`) at each phase to a path
  **outside** the ledger directory.
- The scenario fixtures in `scenario/` are ready for the boxd host: build the beacon with the
  Dockerfile (Linux), pin the Juice Shop digest, record hashes in `scenario/ground_truth.json`, and
  run `scenario/harness/compromise.sh` inside the victim.
- If any hour-0 result contradicts the design (e.g. AVML blocked in OCI, #2966 reproduces, no
  outbound internet on boxd), update `docs/claims.md` and `docs/isolation.md` first, then the code.

## 8. Non-goals (explicit)

No disk/memory export, no block mount, no RBAC/identity/audit log, no core patches, no fleet or
multi-worker scaling, no Windows Server support, no court-admissibility claim, no real malware or
real C2, no auto-remediation of production.

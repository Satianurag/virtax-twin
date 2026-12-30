# Architecture — how Virtax Twin maps onto stock virtax 0.1.26

Status: **all stages real; full loop runs end-to-end in one command (`twin incident`).**
`twin capture`, `twin fork`, `twin acquire`, `twin analyze`, `twin marker-check`, `twin replay`,
`twin contain` and `twin remediate` are implemented against stock virtax 0.1.26: capture/fork/acquire/
analyze/marker-check in `src/stages.rs` (+ `src/vx.rs`, `src/state.rs`, `src/marker.rs`), replay/
contain/remediate in `src/p1.rs`, the Guest transport (OCI `vx machine exec/fs`, EFI host→guest SSH)
in `src/guest.rs`, the scenario profile loader in `src/scenario.rs` and the one-command loop in
`src/incident.rs`. The ledger, checkpoints and offline verifier are real and tested.

Measured on boxd: P0 loop N=1 on `twin-a` OCI (2026-12-29, `evidence/p0/`); N=100 capture/fork and
N=20 acquisition/analysis on `twin-a` (`results/boxd/summary.md`, analysis ground truth 15/20 due to
timing-sensitive `linux.sockstat`); N=20 branching replay (20/20), N=20 containment (20/20) and
N=20 remediation proof (20/20) on `twin-b` EFI Debian 13 (`results/boxd/{replay,containment,remediation}.csv`);
one-command `twin incident` runs on `twin-b` EFI (`results/boxd/incident/`). OCI image packaging,
public CI URL and the demo video remain `TODO(evidence)`.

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
  LAPTOP["operator laptop (SSH tunnel / raw port)"] -->|"twin CLI (all stages real; twin incident runs the loop)"| CTRL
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
twins can reach nothing outside their network). On EFI machines the control channel is host→guest SSH
(`src/guest.rs`) because EFI guests have no virtax guest channel; OCI machines use `vx machine exec/fs`.
The measured P1/incident runs used an EFI Debian 13 victim with the benign scenario and the analyst
tools on the boxd host (`twin-b`).

## 2. Components

| Component | Where | Status |
|---|---|---|
| `twin` CLI + library | `src/` | **real** for `keygen`, `pubkey`, `verify`, `ledger {init,append,checkpoint,show,proof,verify,bench}`, `capture`, `fork`, `acquire`, `analyze`, `marker-check`, `replay`, `contain`, `remediate`, `incident` (P0 on twin-a N=1; N=20 replay/containment/remediation and incident runs on twin-b EFI) |
| Guest transport | `src/guest.rs` | **real**: OCI `vx machine exec/fs`; EFI host→guest SSH (`~/.ssh/twin_efi`, `twin@<ip>`, `sudo bash -s`); auto-detect via `vx machine exec true` |
| Scenario profile loader | `src/scenario.rs` | **real**: reads `profiles.<name>` from `scenario/ground_truth.json` (`dvwa-beacon`) |
| Evidence ledger + checkpoints | `src/ledger.rs`, `src/merkle.rs`, `src/verify.rs`, `docs/ledger.md` | **real**, 21-case tamper suite |
| Independent reference verifier | `scripts/verify_reference.py` | **real** (Python stdlib, pure-Python Ed25519) |
| Controlled scenario | `scenario/`, `docs/scenario.md` | **fixtures real** (beacon static build, mock C2, persistence, YARA rule); P0 OCI DVWA victim pinned by digest (Juice Shop fallback) and EFI `dvwa-beacon` profile (DVWA 2.5 on Debian 13, victim/mock-C2/network, expected analysis/replay/containment/remediation values); digests + runtime values in `scenario/ground_truth.json`; EFI bring-up `scripts/efi-scenario-up.sh` + `scripts/p1-setup-scenario.sh` |
| Acquisition image (AVML v0.21.0) | planned OCI image | **ran AVML 0.21.0 in-fork** on twin-a OCI (binary uploaded via `vx machine fs write`, `vx machine exec` kept open) and on twin-b EFI (binary baked into the image, run via host→guest SSH); OCI image packaging `TODO(evidence)` |
| Analyst image (Volatility 3 + YARA + ISF) | planned OCI image | **ran `twin analyze` on the boxd host** (`twin-a` OCI: Vol3 2.28.2 + ISF + YARA, ground truth 1/1; `twin-b` EFI: stock Vol3 2.28.2 + Debian dbgsym ISF `6.12.122+deb13-cloud-amd64.json` + YARA, ground truth true on `acq1`/`acq3`); isolated analyst OCI image `TODO(evidence)` |
| Packaging | OCI images + `twin` CLI + optional host/guest service (`cluster.toml`) | `TODO(evidence)`; no App manifest claim |
| CI | `.github/workflows/ci.yml` | workflow committed; run URL `TODO(evidence)` |

## 3. Stage-by-stage contract

Each stage maps to one `twin` command, one exact virtax CLI/API sequence, one ledger `kind`, and one
Gate F test. Every stage emits and seals these fields plus its measured extra fields (see
`evidence/p0/ledger.jsonl`, `results/boxd/p1-ledger.jsonl`, `results/boxd/incident/*/ledger.jsonl`).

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

### 3.5 `twin replay` — branching replay differential (real; twin-b EFI N=20, 20/20)

```bash
twin replay --point "$POINT" --control-network p1-open --c2-machine p1-c2 --runs 20   --allow-non-none --state state.json --ledger ledger.jsonl --key case.key
# per run, from the same point:
#   R1  fresh isolated network, --egress eth0=none  (3 attempts, 0 answered)
#   R2  control network, --egress eth0=all          (6-7 attempts, 6-7 ACK lines)   [needs --allow-non-none]
#   R1b control network, --egress eth0=none         (6-7 attempts, 6-7 ACK lines)
#   conntrack -F before the branches; /proc/net/snmp ActiveOpens + beacon log sample + mock-C2 JSONL
#   count per branch; tear down forks, disk copies, point, fresh network
```

Ledger kind `replay`; fields: `point_id, runs, r1_twin_ids, r2_twin_ids, r1b_twin_ids, egress_rules,
conntrack_handled, r1_attempts_blocked, r2_attempts_answered, r1b_same_network_reached,
attempt_log_sha256, differential` (+ measured `r1_attempts, r2_attempts, r1b_attempts,
r1_answered, r2_answered, r1b_answered, static_evidence`). **Measured N=20 on twin-b EFI: 20/20
differential** (R1 60 attempts / 0 answered; R2 123 attempts / 129 ACK lines; R1b 122 / 126; capture
call 6–13 ms, point ready 22–83 ms, fork create 114–258 ms). Details: `docs/isolation.md` §4,
`docs/scenario.md`, `results/boxd/replay.csv`.

### 3.6 `twin contain` — cut outbound internet on the original (real; twin-b EFI N=20, 20/20)

```bash
vx machine egress victim eth0 --none
vx machine get victim                         # out: nothing
# inside the original (Guest transport): curl -m 3 -sS http://1.1.1.1/ ; resolvectl flush-caches;
#   getent hosts example.com -> NXDOMAIN ; curl http://127.0.0.1:8080/login.php -> 200 ;
#   same-network peer reachable (victim -> C2:4444 and C2 -> victim:8080)
twin contain --machine p1-victim --net eth0 --peer-ip 10.64.0.2 --peer-port 4444   --http-url http://127.0.0.1:8080/login.php --state state.json --ledger ledger.jsonl --key case.key
# add --restore to put egress back after the checks (twin incident always restores)
```

Ledger kind `containment`; fields: `machine_id, net, egress_before, egress_after, verified_at,
curl_result, dns_result, same_network_peer_reachable, check_output_sha256, event_anchor` (+ measured
`outbound_only=true, lateral_isolation=false, scope_statement, pre_checks, restore_checks,
egress_restored, flip_ms`). Outbound-internet only, per net device; same-network peers stay reachable
(shown explicitly, and the mock C2 kept ACKing the beacon while contained in 20/20 P1 runs); lateral
isolation needs `vx machine unplug` / a network move. **Measured N=20 on twin-b EFI: 20/20 pass**
(flip 6–10 ms, curl `blocked_timeout`, DNS `nxdomain`, HTTP 200, running, peer reachable both
directions, restored 20/20). Gate F: T-F2 + containment checks.

### 3.7 `twin remediate` — prove the fix in a twin (real; twin-b EFI N=20, 20/20)

```bash
twin remediate --point "$POINT" --network "$TWIN_NET" --original-machine p1-victim   --state state.json --ledger ledger.jsonl --key case.key --yara scenario/rules/twin_beacon.yar
# fork fix twin F on the twin network (--egress eth0=none), run the patch script inside F
#   (removes /opt/beacon/beacon, /etc/cron.d/twin-beacon, /var/log/twin-beacon.log; stops beacon)
# capture remediated point from F; fork proof twin P from it; probe P: beacon pid absent, files
#   absent, app 200 -> probe_patched_fails; probe unpatched twin from the original point -> passes
# YARA proof (default; --no-reboot-proof skips): dump P before reboot, reboot P (boot_id change),
#   dump again; pslist beacon 0 and probe still patched after reboot; YARA hits on both dumps are
#   recorded as measured evidence (freed-page/slab copies of the beacon line can survive a warm
#   reboot) — not a pass gate
# original untouched: pid + file hashes + HTTP 200 + mock-C2 hits + vx machine get unchanged
# rollback: delete F, P, unpatched twin, disk copies, remediated point; original never patched
```

Ledger kind `remediation`; fields: `fix_fork_id, patch_diff_sha256, remediated_point_id,
proof_fork_id, probe_output_sha256, probe_patched_fails, probe_unpatched_passes, original_untouched`
(+ measured `rollback_ok, yara_proof{pre_fix, patched_in_memory, after_reboot}, yara_clean_in_memory,
yara_clean_after_reboot, reboot_ms, boot_id_before/after, probe_patched_result,
probe_unpatched_result`). **Measured N=20 on twin-b EFI: 20/20 differential, 20/20 original
untouched, 20/20 rollback**; YARA recorded as measured: P1 patched in-memory proof dump 1 rule hit /
4 offsets in freed pages (pslist beacon 0), after reboot (16,061 ms) 0 hits; incident runs patched
in-memory 0 hits, after warm reboot 1 rule hit / 1–2 string offsets. Pass = probe differential +
original untouched + rollback + pslist beacon 0 (both patched dumps) + hash matches. Rollback =
discard the fork; never patch the original.

### 3.8 `twin incident` — one-command end-to-end loop (real; twin-b EFI)

```bash
twin incident --scenario dvwa-beacon --case ~/cases/inc-1 --replay-runs 1
# preflight (vx, case dir, scenario profile, tools, victim/mock-C2/network reachable)
# -> keygen + ledger init -> capture -> fork acq (fresh net, egress none) -> acquire (AVML in fork)
# -> analyze (Vol3 + YARA, ground truth vs profile) -> teardown acq
# -> replay (R1/R2/R1b x --replay-runs; conntrack -F) -> contain (--restore)
# -> remediate (patch + proof + unpatched rollback + original untouched + YARA after reboot)
# -> cleanup point + forks/disks -> checkpoint -> offline verify -> tamper/truncation self-checks
# -> summary.json + summary.md in <case>
```

`--scenario <name>` loads `profiles.<name>` from `scenario/ground_truth.json` (`dvwa-beacon` carries
victim/mock-C2/network, expected analysis values, replay/containment/remediation specs and measured
P1 numbers). `--replay-runs N` (default 1), `--no-reboot-proof` (skip reboot/YARA proof),
`--keep-case` semantics: dumps are deleted at the end unless kept; `case.key` stays 0600 in the case
dir and is never copied to `results/`. The summary records every stage's verdict, timings, hashes,
ledger head/root, verify and tamper results, and cleanup counts. Evidence: `results/boxd/incident/`,
`src/incident.rs`, `src/scenario.rs`.

## 4. Load-bearing primitives and negative/control tests

| Primitive | Removed / control | Expected failure (N=1 on twin-a; N=100/20 evidence program on twin-a; N=20 replay/containment/remediation on twin-b EFI) |
|---|---|---|
| Point + fork (memory CoW) | No point → no twin; fork on original network | No frozen state / twin reaches production peers |
| Fresh network + per-device `--egress eth0=none` | Control twin R2 (`open-1`) with `--egress eth0=all` on its own network | R2 reaches internet / mock C2; R1 (`acq-1`) does not — **measured N=1** (`results/boxd/controls.log`) |
| Separate network | R1b on the mock-C2 network with `--egress eth0=none` | R1b **still** reaches the mock C2 (egress rules are outbound-internet only) — **measured N=1** (`results/boxd/controls.log`) |
| Live egress change | Containment on the original | outbound curl `blocked_timeout`, DNS `nxdomain`, original HTTP 200, running, same-network peer still reachable — **N=20 on twin-b EFI, 20/20** (`results/boxd/containment.csv`) |
| Branching replay | R1 vs R2 vs R1b from one point | R1 0 answered, R2 answered, R1b same-network answered — **N=20 on twin-b EFI, 20/20** (`results/boxd/replay.csv`) |
| Remediation proof | Patched vs unpatched twin, original untouched | patched probe `beacon_absent_app_200`, unpatched `beacon_present_app_200`, original untouched, rollback — **N=20 on twin-b EFI, 20/20** (`results/boxd/remediation.csv`); YARA clean only after reboot |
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
| `kill -9` fork VMM / fork dies mid-acquisition | Original untouched; dump hash mismatch/absent → discard, fork again from the same point, retry succeeds | **measured on twin-a**: SIGKILL fork VMM 1.2 s into AVML → `twin acquire` rc=1, no dump copied; original running/HTTP 200, point intact; re-fork 7,166 ms + retry acquire 50,243 ms, hash + marker OK (`results/boxd/failure_injection.log`) |
| `/proc/kcore` unreadable or AVML blocked in OCI | Gate flips to EFI Debian + `no5lvl` + dbgsym ISF (T-F5); if both fail, flip the direction (Provenance) per HOME-122 | `results/boxd/hour0.log`, `evidence/p0/efi-analyze-result.json` (EFI stock path verified N=1 on twin-a) |
| `la57` active and Vol3 cannot translate | EFI path with `no5lvl` | same |
| Point capture provenance (#2966) marker mismatch | Do not seal; capture one machine per worker; file upstream repro | **real** guard: `src/marker.rs`, `src/stages.rs`; `twin marker-check` exits 5; twin-a N=1 in `results/boxd/controls.log` and `evidence/p0/` |
| Pool full / disk pressure (#3052) | Pool 48 GiB, dumps off pool, ≤4 forks, delete per-run forks | `evidence/p0/logs/pool-after-cleanup.txt` (48 GiB free after P0 cleanup, N=1) |
| Append to a tampered ledger | `twin ledger append` re-verifies and refuses (exit 2) | **real**, `tests/tamper.rs::append_refuses_tampered_ledger` |
| Tail truncation / rewrite / wrong key | `twin verify` fails at exact line/seq or reports `tail_truncation` / `history_rewritten` | **real**, `tests/tamper.rs` |

## 7. What Gate F landed (P0) and what remains

Gate F ran on boxd machines with stock virtax 0.1.26. `capture`, `fork`, `acquire`, `analyze` and
`marker-check` are wired in `src/stages.rs` (P0 loop on `twin-a`, N=1 on 2026-12-29; evidence-program
N=100 capture/fork and N=20 acquisition/analysis on `twin-a` 2026-12-29/30); `replay`, `contain` and
`remediate` are wired in `src/p1.rs` (N=20 each on `twin-b` EFI Debian 13, 2026-12-29/30); the
one-command loop is `src/incident.rs` (`twin incident --scenario dvwa-beacon --case <dir>`, twin-b
EFI). Raw logs/CSVs under `results/boxd/`, raw P0 bundle under `evidence/p0/`. The clean-host
rerun is done (wiped `twin-a` → verified 8-entry incident PASS in 21m59s on 2026-12-30; see
`docs/fresh-host-quickstart.md`, `docs/quickstart-validation.md`, `results/boxd/quickstart.log`).
Remaining `TODO(evidence)`: OCI image packaging, public CI URL, demo video. Keep secrets
(API key, tokens, signing key) out of every file.

**EFI control channel (twin-b):** EFI machines have no virtax guest channel, so `src/guest.rs` uses
host→guest SSH (`ssh -i ~/.ssh/twin_efi twin@<ip> sudo bash -s`) for in-guest commands and file
transfer; OCI machines use `vx machine exec/fs`. Analysis runs on the boxd host, not a separate
analyst machine. The twin-b scenario has victim and mock C2 on `p1-open` (topology note in
`scenario/ground_truth.json` `profiles.dvwa-beacon`).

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

| Stage / ledger kind | Required payload fields (stage contracts) |
|---|---|
| `point.captured` | `point_id, of_machine, name, made, ready, shape, disks, pinned, event_anchor, capture_pause_ms, point_ready_ms` (+ P0: `marker_token, marker_planted, marker_pid, marker_readback_ok, marker_file, guard, pinned_wait_ms, point_wait_call_ms, worker`) |
| `fork.created` | `twin_id, point_id, disk_copy_id, network_id, egress, start_latency_ms, isolation_checks, event_anchor` (+ P0: `address, allow_non_none, boot_disk_id, control_plane_eth0_egress, disk_copy_ms, network_created, network_name, worker`) |
| `acquisition` | `tool, tool_version, tool_sha256, fork_id, source, started_at, ended_at, size_bytes, sha256_in_fork, sha256_out_of_fork, proc_version, la57_flag, provenance_marker_ok` (+ P0: `copyout_ms, dump_path, hash_match, in_fork_path, la57_lines, marker_counts, marker_occurrences, marker_token, other_marker_occurrences, other_markers_checked, other_markers_found, point_id, size_in_fork_bytes, tool_size_bytes, upload_ms, wall_ms, worker`) |
| `analysis` | `analyst_machine_id, volatility_version, isf_sha256, rules_sha256, plugins, output_sha256, wall_ms, peak_rss_kb, banner_match, findings` (+ P0: `analyst_location, dump_path, dump_sha256, dump_size_bytes, isf_file, outputs, path, plugin_errors, plugin_results, rules_file, yara`) |
| `replay` | `point_id, runs, r1_twin_ids, r2_twin_ids, r1b_twin_ids, egress_rules, conntrack_handled, r1_attempts_blocked, r2_attempts_answered, r1b_same_network_reached, attempt_log_sha256, differential` (+ measured `r1_attempts, r2_attempts, r1b_attempts, r1_answered, r2_answered, r1b_answered, static_evidence`) |
| `containment` | `machine_id, net, egress_before, egress_after, verified_at, curl_result, dns_result, same_network_peer_reachable, check_output_sha256, event_anchor` (+ measured `outbound_only, lateral_isolation, scope_statement, pre_checks, restore_checks, egress_restored, flip_ms`) |
| `remediation` | `fix_fork_id, patch_diff_sha256, remediated_point_id, proof_fork_id, probe_output_sha256, probe_patched_fails, probe_unpatched_passes, original_untouched` (+ measured `rollback_ok, yara_before_hits, yara_after_reboot_hits, reboot_ms, boot_id_changed, probe_patched_result, probe_unpatched_result`) |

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

### 7.4 Code map and hand-off points

- `src/stages.rs` — `capture`, `fork`, `acquire`, `analyze`, `marker-check` (+ shared fork/teardown
  helpers); `src/p1.rs` — `replay`, `contain`, `remediate`; `src/guest.rs` — Guest transport (OCI
  `vx machine exec/fs`, EFI host→guest SSH, `put_file`/`get_file`/`wait_ready`); `src/scenario.rs` —
  loads `profiles.<name>` from `scenario/ground_truth.json`; `src/incident.rs` — one-command loop,
  `summary.json`/`summary.md`; `src/state.rs` — case state incl. `AnalysisRecord`/`analyses`.
- Every stage appends to the ledger through `ledger::append_entry` (verified) with the payload fields
  above and `twin incident` writes a checkpoint + runs `twin verify` offline plus tamper/truncation
  self-checks in `<case>/tamper/`.
- Scenario fixtures and profiles live in `scenario/` (`ground_truth.json` `profiles.dvwa-beacon`);
  EFI bring-up is `scripts/efi-scenario-up.sh` + `scripts/p1-setup-scenario.sh`.
- If a result contradicts the design (e.g. YARA residual after in-place patch, sockstat timing,
  #2966), update `docs/claims.md` and `docs/isolation.md` first, then the code.

## 8. Non-goals (explicit)

No disk/memory export, no block mount, no RBAC/identity/audit log, no core patches, no fleet or
multi-worker scaling, no Windows Server support, no court-admissibility claim, no real malware or
real C2, no auto-remediation of production.

# Technique specs — lanes C and D (Virtax Twin)

_Companion to [`registry-cd.md`](registry-cd.md) and [`registry-cd.json`](registry-cd.json). Every technique below is derived from a pinned competitor commit inspected on 2026-12-30 (device-only; no boxd machines woken). **Nothing here is reproduced yet:** each lab experiment has a status of `NOT REPRODUCED YET`, and a lab result may only be written into `docs/claims.md` / the registry after it actually runs on `twin-a` / `twin-b` with raw artifacts committed under `results/boxd/`._

## 0. Ground rules for every lab

- **Hosts.** `twin-a` = boxd 16 vCPU / 32 GiB, OCI Linux primary path, stock virtax 0.1.26, steal ≈ 0.02%; `twin-b` = boxd 16 vCPU / 32 GiB, EFI Debian 13 victim, stock virtax 0.1.26. Single node, x86-64. No core patches, no second worker, no GPU.
- **Scenario.** Controlled benign `dvwa-beacon` profile only (`scenario/ground_truth.json`): DVWA + benign beacon + benign cron fixture + local mock C2 + YARA rule. Never real malware, never a real C2, never a third-party target.
- **Baseline before each lab.** `twin incident --scenario dvwa-beacon --case ~/cases/lab-<id> --replay-runs 1` must PASS (verified ledger — 9 entries with `point.proof` on the current pipeline; historical runs were 8 entries; cleanup back to 2 base machines / 0 points / 1 network / 6 disks). If the baseline fails, the lab is **inconclusive** (environment), not a pass/fail of the technique.
- **Evidence.** Each lab writes raw output to `results/boxd/lab-<id>/` and a summary row to `results/boxd/lab-<id>.csv` (or appends to the named CSV), with host, steal, date, N, pass/fail counts, and artifact sha256s. Failures are kept, never deleted.
- **Verification flips.** Only after a lab passes its pass gates: update the registry row's `verified_result` to `REPRODUCED N/N on twin-<a|b> <date> — results/boxd/lab-<id>/`, add/update the matching `docs/claims.md` row (with exact wording), and keep the competitor's own numbers labelled as competitor-reported.
- **Licence rule.** All techniques are implemented independently in Twin (Apache-2.0). No code is copied from any competitor; see the per-row licence notes in `registry-cd.md`. Repos without a LICENSE file (NIVRA, vkube, vscale, vxgpu, Classfork app code) and PolyForm/GPL/LGPL parts (Portage `source/`+`patches/`, Early Riser `patches/`+`checker/asker/`, Ferry `tab/machine.wasm`) must never be copied.
- **Cost.** All labs run on the existing `twin-a` / `twin-b` boxd hosts with the controlled scenario; incremental cash cost $0. Time estimates below are wall-clock including setup/cleanup.

## 1. Technique and lab index

| Lab | Technique | Source row | Priority | Target | Est. time | Status |
|---|---|---|---|---:|---|---|
| LAB-C1 | Point restore proof + explicit cold-fallback refusal | Lifeboat | P0 | twin-a | 25 min | NOT REPRODUCED YET |
| LAB-D2 | Pre/post-capture witness markers + matched cold-restore baseline | Offshoot | P0 | twin-a | 30 min | NOT REPRODUCED YET |
| LAB-C7 | Idempotency labels + createOnce + resume reconciliation | NIVRA | P0 | twin-a | 30 min | NOT REPRODUCED YET |
| LAB-C4 | Ambiguous-op journal + readback + degraded capture preservation | Aegis-VX | P0 | twin-a (mock + 1 live) | 35 min | NOT REPRODUCED YET |
| LAB-C5 | Offline content-addressed proof bundle + cleanup_verified | RehearseOps | P0 | twin-b | 25 min | NOT REPRODUCED YET |
| LAB-C12 | Independent expected-state oracle + pool-headroom guard | Unrun | P1 | twin-b | 30 min | NOT REPRODUCED YET |
| LAB-D9 | Zero-install HTML report + rule-break mutants + write/clock counters | Ferry | P1 | twin-b | 35 min | NOT REPRODUCED YET |
| LAB-C8 | Transactional remediation rollback + per-case lock + foreign-point rejection | Branchbox | P1 | twin-b | 25 min | NOT REPRODUCED YET |
| LAB-C9 | Original-drift / stale-proposal invalidation | Already | P1 | twin-b | 20 min | NOT REPRODUCED YET |
| LAB-C11 | Ownership-bound cleanup by label + egress-reapply proof | Cubiczan | P1 | twin-a | 20 min | NOT REPRODUCED YET |
| LAB-D1 | Isolation matrix + in-memory counter oracle + 28-fork fanout bench | Classfork | P1 | twin-a | 30 min | NOT REPRODUCED YET |
| LAB-C6 | Parallel fault rehearsal + invariant oracle + promotion gate | ForkLab | P1 | twin-a | 35 min | NOT REPRODUCED YET |
| LAB-C3 | Recursive crash-during-recovery + independent witness classification | TwiceDead | P1 | twin-a | 30 min | NOT REPRODUCED YET |
| LAB-D7 | Mutant tests of Twin's own oracles | Portage | P1 | local + twin-a | 20 min | NOT REPRODUCED YET |
| LAB-C2 | Bounded point operation-sequence drill | Restore Drill | P2 | twin-a | 30 min | NOT REPRODUCED YET |
| LAB-C10 | Teardown-verified + scenario policy gate | AgentTaint | P2 | twin-a | 20 min | NOT REPRODUCED YET |
| LAB-D4 | Per-case lock + singleflight + HTTP-200 readiness | vscale | P2 | twin-a | 15 min | NOT REPRODUCED YET |
| LAB-D5 | CoW-aware accounting columns + pool-headroom guard | vx-pack | P2 | twin-a | 20 min | NOT REPRODUCED YET |
| LAB-D3 | Post-fork identity-isolation assertions + Pss accounting | vkube | P2 | twin-a | 20 min | NOT REPRODUCED YET |
| LAB-D6 | Stage state vocabulary accepted/running/ready/complete/verified | Early Riser | P2 | twin-a/b (schema) | 15 min | NOT REPRODUCED YET |
| LAB-D8 | Baseline leak check + high-entropy byte-for-byte marker check | vxgpu (discipline only) | defer | twin-a | 15 min | NOT REPRODUCED YET |

---

## 2. P0 techniques

### LAB-C1 — Point restore proof + explicit cold-fallback refusal (Lifeboat)

**Technique.** Before trusting a point as forensic evidence, prove that a fork from it actually resumed the captured memory (not a cold boot from disk). If the fork cannot resume memory, refuse by default; only an explicit `--allow-cold-fallback` may proceed, and the ledger must record that the memory evidence is a cold fallback.

**Algorithm / interface.**
- New CLI: `twin point-proof --point <pnt> --network <fresh-net> --case <dir> --ledger ledger.jsonl --key case.key [--allow-cold-fallback]`.
- New flag on `twin fork`: `--allow-cold-fallback` (default off). `twin incident` runs the proof step in preflight, before `acquire`.
- Steps: (1) read the per-machine marker/counter planted at capture time (`src/marker.rs`); (2) `vx disk copy <boot>`; (3) `vx machine create <copy> --point <pnt> --net eth0=<fresh-net> --egress eth0=none --wait`; (4) read the marker from fork memory via the guest channel (`vx machine exec` on OCI, SSH on EFI) **before** AVML, e.g., `/proc/kcore` scan or a known in-guest file/page; (5) assert the marker is present and equals the capture-time value; (6) tear down fork + disk copy + network; (7) append ledger kind `point.proof` with `{point_id, proof_fork_id, memory_resumed, marker_sha256, cold_fallback, cold_fallback_authorized, ms}`.
- Interface sketch: `pub fn point_proof(point: &str, allow_cold: bool) -> Result<PointProof>` in `src/stages.rs`; ledger payload fields registered in `src/ledger.rs` tests.

**Inputs / outputs.** In: point id, fresh network name, marker value/token from capture state, `--allow-cold-fallback`. Out: `point.proof` ledger entry, `proof.json` in the case dir, exit code 0 on resumed memory, 6 on cold fallback without authorisation, 2 on usage/IO.

**Invariants.** No `acquire`/`analyze` entry may be sealed unless the case ledger verifies under the case key and a prior `point.proof` entry exists for the payload's non-empty `point_id` with `memory_resumed=true` or `cold_fallback_authorized=true`, successful teardown (`proof_fork_removed && disk_copies_removed && network_removed`), and a matching `point.captured` binding (marker SHA-256, `boot_id`, `of_machine`); only `point.proof` entries authorize (a `twin fork --allow-cold-fallback` without a valid proof emits a `proof_skipped_by_flag` `point.proof` entry); the proof fork is always on a freshly created network with exactly one net device (`eth0`, explicit boolean egress), `--egress eth0=none`, no public port, and `proof_fork_id != of_machine`, and the stage runs a guest-side DNS/TCP egress probe on the proof fork (must fail), failing closed on missing devices/egress metadata; the proof fork, disk copies and network are torn down before sealing, and teardown failure seals a non-authorizing entry and exits 6; the original is never touched.

**Pass gates.** N=10 proof runs on the incident point: 10/10 `memory_resumed=true`, 0 forks/disk copies/networks left, ledger verifies anchored, `twin incident` still PASS. Negative: when the fork is forced to a cold boot (see negative controls), `twin fork` without `--allow-cold-fallback` exits non-zero and no `acquisition` entry is written; with the flag, the entry records `cold_fallback_authorized=true` and `memory_resumed=false`.

**Negative controls.** (a) `--allow-cold-fallback` omitted + point whose memory cannot resume (simulate with a point of a stopped machine or a CPU-incompatible fixture if available; otherwise unit-test the branch with a mock fork returning `memory_resumed=false`); (b) wrong marker value → proof fails; (c) proof fork on the original network instead of fresh → CLI refuses (existing `--egress` guard).

**Lab experiment (twin-a).** Fixture: running `dvwa-beacon` victim + captured incident point. Commands: `twin capture ...`; `twin point-proof --point "$POINT" --network lab-c1-net --case ~/cases/lab-c1 ...`; repeat N=10 (capture once, proof 10x); then `twin incident --scenario dvwa-beacon --case ~/cases/lab-c1-inc --replay-runs 1` to confirm the proof step integrates. **N=10 proofs + 1 incident.** Pass: 10/10 `memory_resumed=true`, cleanup exact, incident PASS. Fail: any proof false-negative on a valid point, or any leftover resource. Inconclusive: host/steal anomaly (steal > 1%) or baseline incident fails for unrelated reasons.

**Cost / time.** ~25 min (10 forks at ~0.1–0.2 s each + teardown; mostly setup/verification). $0.

**Risks.** Marker may be paged out or not present in a freshly resumed fork if read too early — read after the guest channel answers but before AVML; a cold-booted fork could still have the marker on disk if the marker was persisted to a file (keep the marker memory-only, as today); `--allow-cold-fallback` must be loud in `summary.md` and never silently defaulted.

---

### LAB-D2 — Pre/post-capture witness markers + matched cold-restore baseline (Offshoot)

**Technique.** Prove the point-in-time boundary of the dump with two witness markers planted on the original: a `pre` marker written **before** capture must appear in the fork/dump; a `post` marker written **after** capture must be absent. Also measure fork-from-point against a matched cold restore (fresh machine from the same disk image without `--point`).

**Algorithm / interface.**
- `src/marker.rs`: add `plant_pre_marker()` (before `vx machine capture`) and `plant_post_marker()` (immediately after capture returns, while the original is running), each returning a random 32-byte token written to memory (and an in-guest file for readback); record `pre_marker_sha256`, `post_marker_sha256`, `post_marker_written_at`.
- `src/stages.rs`: after acquire, scan the dump for both markers; ledger `acquisition` fields `pre_marker_ok`, `post_marker_absent`, `point_in_time_ok = pre_marker_ok && post_marker_absent`.
- `src/stages.rs` fork: add a per-fork unique branch token in guest memory; assert absent on original and siblings; ledger `branch_token_unique`.
- `scripts/bench-evidence.sh`: add a matched baseline loop — N=20 fork-from-point timings vs N=20 fresh `vx machine create <disk>` without `--point` (cold boot + app probe), same host/scenario; emit `results/boxd/fork_vs_cold.csv`.

**Inputs / outputs.** In: victim guest, incident point, marker tokens. Out: `acquisition` ledger fields above, `results/boxd/fork_vs_cold.csv` with `trial,mode(fork|cold),ready_ms,app_http_ms,ok`.

**Invariants.** `pre` marker is memory-only (never written to disk before capture); `post` marker is written only after the capture RPC returns and before any fork is created; a fork is never created before the `post` marker is planted; scanning uses the same dump bytes that are hashed into the ledger.

**Pass gates.** N=20 acquisitions: 20/20 `pre_marker_ok=true`, 20/20 `post_marker_absent=true`, 0 false positives across all other markers; matched baseline N=20 fork vs N=20 cold restore both 20/20 success, report median/p95/worst without rounding away failures. Negative: a dump taken after a second capture (or a dump from a different machine) must fail `post_marker_absent`/`pre_marker_ok`.

**Negative controls.** (a) Take a dump after planting a second `post` marker in the fork → `post_marker_absent=false` and the gate fails; (b) run `marker-check` against a dump from the non-incident mock-C2 machine → exit 5 (existing control, keep); (c) mutate one byte of the marker in a copy of the dump → `pre_marker_ok=false`.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim + mock C2. Commands: extend `scripts/bench-evidence.sh` (or a new `scripts/lab-d2.sh`) to run 20 capture→acquire→marker-scan trials, then 20 fork-from-point and 20 cold-create trials with app HTTP probe. **N=20 each arm.** Pass: 20/20 pre present + post absent, 20/20 fork and 20/20 cold success, baseline unaffected. Fail: any marker check wrong, any ledger entry missing fields, any fork/cold failure. Inconclusive: cold-create probe times out due to guest boot readiness > threshold (re-run with fixed timeout, record both).

**Cost / time.** ~30 min (20 acquisitions ~15 min at ~45 s each; 20 cold boots ~5 min). $0.

**Risks.** Marker scanning adds memory/time to acquisition (~2 GiB dump scan; reuse the existing single-pass marker scan to keep cost near zero); writing the `post` marker via guest exec may race the capture if capture returns before the pause — write it only after `vx point wait` confirms ready; cold-restore baseline is not an apples-to-apples service-level comparison (different app state) — report it as a boot-time baseline only, never as "7.6× faster".

---

### LAB-C7 — Idempotency labels + createOnce + resume reconciliation (NIVRA)

**Technique.** Every resource Twin creates carries a unique operation key and case label; a create is never blindly repeated — look up by label first, and after a timeout/unknown outcome look up again before deciding it failed. A crashed `twin incident` can be resumed without duplicate machines, disks, points or networks.

**Algorithm / interface.**
- `src/vx.rs`: `create_once(kind, labels, find_by_label, make)`; every create/capture/copy passes `--label twin-case=<case_id> --label twin-op=<opkey>` (opkey = deterministic hash of `case_id + stage + sequence`, persisted in `state.json` before the call).
- `src/state.rs`: `pending_ops: [{opkey, kind, started_at, status: pending|done}]`; written before the vx call, cleared after readback.
- `src/incident.rs`: `--resume` flag: on start, `list` machines/disks/points/networks by `twin-case=<case_id>`; reconcile `pending_ops`; remove or adopt labelled orphans before continuing; never create a second resource for a `done` opkey.
- `src/vx.rs`: bound each vx call with `--call-timeout` (default 60 s), retry only `unavailable`/`timeout` on reads, re-lookup on writes.

**Inputs / outputs.** In: case id, stage sequence, vx CLI. Out: `state.json` `pending_ops`, ledger `op.reconciled` entries with `{opkey, kind, found_existing:true|false, adopted:true|false}`, `twin incident --resume` exit 0.

**Invariants.** At most one live resource per `(case_id, opkey)`; labels are set at creation time, never patched afterwards; reconciliation only removes resources whose label matches the case; `twin incident` on a clean case creates exactly the same resource set as today (no behaviour change).

**Pass gates.** N=10 simulated crashes (SIGKILL between vx call and readback, using a wrapper/mock or fault injection at the `src/vx.rs` boundary) + N=3 live `twin incident --resume`: 10/10 leave 0 duplicate resources, 3/3 resume to a verified ledger (9 entries with `point.proof` on the current pipeline; historical runs were 8 entries); cleanup still returns to 2 machines/0 points/1 network/6 disks. Negative: a resource with a different case label is never removed or adopted.

**Negative controls.** (a) Unknown outcome then re-lookup finds the resource → no second create; (b) re-lookup finds nothing → create once; (c) foreign resource with same name but no label → refused; (d) `--resume` on a complete case is a no-op (exit 0, no new entries).

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim. Commands: `twin incident --scenario dvwa-beacon --case ~/cases/lab-c7 --replay-runs 1`; inject SIGKILL at 10 points via a test harness (env `TWIN_FAULT_AFTER=create_network|disk_copy|capture|create_machine|...`); then `twin incident ... --resume`; plus 3 unforced `--resume` runs after killing the process mid-loop. **N=10 faulted + 3 live resumes.** Pass: no duplicates, resume reaches verified ledger, cleanup exact. Fail: duplicate resources, orphan not cleaned, or resume creates a second machine/point. Inconclusive: fault harness does not fire at the intended call (re-run, log call trace).

**Cost / time.** ~30 min. $0.

**Risks.** vx 0.1.26 CLI label syntax must be verified for each create command (some commands may not accept `--label`; if not, use name prefix `twin-<case>-<opkey>` and list-by-name, documenting the fallback); `list --label` may return resources from other cases if labels collide — use a full 16-hex opkey; resume must not adopt a resource whose spec differs (e.g., wrong network) — compare phase/spec before adoption.

---

### LAB-C4 — Ambiguous-operation journal + readback + degraded preservation (Aegis-VX)

**Technique.** Treat every mutating vx call as journaled and potentially ambiguous: a lost reply may mean the operation committed. On timeout/unknown outcome, read back the actual state (list by label, `vx machine get`) before retrying or reporting failure. If a forensic step fails, preserve the last good point/state and hold the original for operator review rather than acknowledging success.

**Algorithm / interface.**
- `src/state.rs`: journal entries `{op, args_hash, sent_at, outcome: pending|committed|failed|unknown}`; fsync before the vx call.
- `src/vx.rs`: wrap `machine capture`, `disk copy`, `machine create`, `machine egress`, `machine remove`; on error/timeout classify `{definitely_failed, unknown}`; for `unknown`, run readback (label list / `vx machine get`) and resolve to `committed`/`failed`; never report success for an unverified mutation.
- `src/p1.rs` contain: after `vx machine egress ... --none`, read back `vx machine get` and require `out: nothing` before running curl/DNS/health checks; if readback is ambiguous, ledger `containment.verified=false` and exit non-zero.
- `src/p1.rs` remediate: if patch/proof capture fails, keep the original point, mark the fix twin for cleanup, ledger `remediation.preserved_original_point=true`, `degraded:true`, and stop (no `remediated:true`).
- `tests/ambiguous_ops.rs`: deterministic mock `vx` binary (like Aegis-VX `tests/restart.py`) with modes: lost create reply, lost disk-copy reply, lost egress reply, committed-but-hidden resource, rejected create.

**Inputs / outputs.** In: vx commands, journal path, mock-vx mode env. Out: journal file in case dir, ledger fields `readback_ok`, `outcome`, `degraded`, test binary output.

**Invariants.** No `contained:true` or `remediated:true` without a post-mutation readback; an `unknown` outcome is resolved by readback before any retry; a failed forensic step never deletes the last good point or the original; one and only one resource per operation.

**Pass gates.** Mock tests: 5/5 modes produce the expected classification and exactly one resource/ledger entry. Live N=3: kill `twin contain` between the egress API call and the readback; `twin contain` re-run reads back the already-`none` egress, completes checks, appends one `containment` entry, restores egress; N=3 `twin remediate` with a forced patch failure preserve the original point, mark `degraded:true`, leave original untouched.

**Negative controls.** (a) Readback says egress still `all` after a "successful" call → contain fails; (b) committed-but-hidden resource → re-list finds it, no duplicate; (c) rejected create → no candidate is routed to.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim + mock vx. Commands: `cargo test --test ambiguous_ops`; then live: `twin contain --machine <victim> --net eth0 --restore ...` interrupted after the API call, re-run; `twin remediate ...` with a patch script that exits 1. **N=5 mock modes + 3 live contain interruptions + 3 live remediate failures.** Pass: all classifications right, readback gates hold, no false success, original untouched, cleanup exact. Fail: false `contained:true`/`remediated:true`, duplicate resource, or deleted point. Inconclusive: cannot land the kill inside the ~10 ms window (record attempts; use the mock path for the gate).

**Cost / time.** ~35 min (mock tests ~1 min; live runs ~25 min). $0.

**Risks.** The contain window is 6–10 ms (measured), so live interruption is hard to land — do not claim live ambiguity coverage from missed kills; the mock binary must be clearly labelled `mock` in test output; journal fsync adds small latency to each mutation (negligible vs stage times).

---

### LAB-C5 — Offline content-addressed proof bundle + cleanup_verified (RehearseOps)

**Technique.** From a finished case, emit one self-contained proof bundle that anyone can verify offline with only a pinned public key: canonical JSON of the case summary + ledger head/root + checkpoint hash + artifact sha256s, content ID = sha256(bundle), Ed25519 signature over the canonical bytes, and a human-readable report. Also record `cleanup_verified` explicitly.

**Algorithm / interface.**
- New CLI: `twin bundle --case <dir> --out <dir>`; `twin bundle --verify --bundle <dir> --pubkey <hex>`.
- Files: `bundle.json` (canonical JSON: schema, case_id, ledger head/root, checkpoint_hash, verify.json summary, artifact list with sha256+size, stage table, `cleanup_verified`), `bundle.sig` (Ed25519 over `bundle.json` bytes), `bundle_id = sha256(bundle.json)`, `report.md`, `report.html` (self-contained, no external assets/JS).
- `src/incident.rs`: add `cleanup_verified: bool` (true only when post-cleanup counts equal the pre-loop baseline), `teardown_status: "removed"` per fork, per-stage timings, `mode: "live"`.
- `src/verify.rs` (or new `src/bundle.rs`): canonical serialization must match `src/canonical.rs` TCJ rules; verify recomputes `bundle_id`, checks the signature with the pinned key, re-runs the ledger/checkpoint verifier against the bundle's checkpoint copy, and reports `VERIFIED`/`FAIL` at field level.

**Inputs / outputs.** In: case dir (ledger, checkpoint, verify.json, summary.json, stage-*.json, state.json, case.pub), pinned pubkey. Out: `bundle/` dir, exit 0 verified / 1 failed / 2 usage.

**Invariants.** `bundle_id` = sha256 of the exact `bundle.json` bytes; signature covers those exact bytes; bundle verify never reads `case.key`; `cleanup_verified` is false if any machine/point/network/disk beyond baseline remains; `report.html` contains no external links required to render and no secrets.

**Pass gates.** N=3 cases: bundle verify with the pinned key exits 0; edit one byte of `bundle.json` → exit 1 `content_hash_mismatch`; replace `bundle.sig` → exit 1 `signature_invalid`; wrong key → exit 1 `key_mismatch`; missing artifact listed in bundle → exit 1 `artifact_missing`; `report.html` opens offline (no network). Negative: a case with a leftover fork must produce `cleanup_verified=false` and bundle verify must still distinguish signature validity from cleanup status (cleanup is evidence, not signature failure).

**Negative controls.** Tamper `bundle.json` payload, tamper signature, wrong pinned key, drop an artifact, leftover-resource case.

**Lab experiment (twin-b).** Fixture: `dvwa-beacon` EFI victim. Commands: `twin incident --scenario dvwa-beacon --case ~/cases/lab-c5 --replay-runs 1`; `twin bundle --case ~/cases/lab-c5 --out ~/cases/lab-c5-bundle`; `twin bundle --verify --bundle ~/cases/lab-c5-bundle --pubkey "$(cat ~/cases/lab-c5/case.pub)"`; then the 4 tamper variants. **N=3 cases (inc-2/inc-3 style) + 5 tamper variants.** Pass: 3/3 verified, 3/3 `cleanup_verified=true`, 5/5 tamper variants detected at the right field. Fail: any tamper accepted or any valid bundle rejected. Inconclusive: case fails baseline incident (environment).

**Cost / time.** ~25 min (bundles are small; 3 incidents ~15–20 min). $0.

**Risks.** Canonical JSON drift between Rust `src/canonical.rs` and any report generator (use the same TCJ serializer, no floats); HTML escaping of case strings; do not embed the private key or raw dump paths that reveal secrets; keep the bundle one-shot (no Merkle/tail-truncation) and say so — the ledger remains the append-only record.

---

## 3. P1 techniques

### LAB-C12 — Independent expected-state oracle + pool-headroom guard (Unrun)

**Technique.** Verify replay/remediation against an oracle computed outside the machine (expected ACK counts, attempt counts, patched file manifest from the scenario profile), tolerating only the documented in-flight step; and refuse a capture/fork when the pool has no headroom.

**Algorithm / interface.**
- `src/scenario.rs`: add `oracle` section per profile: `expected.r2_ack_lines_per_attempt`, `expected.r1b_ack_lines_per_attempt`, `expected.r1_answered=0`, `expected.patched_files_absent[]`, `expected.app_http=200`, `tolerance.last_step_half_done=true`.
- `src/p1.rs`: after replay compute `oracle_expected` vs `oracle_actual`; record `oracle_ok`, `oracle_delta` in the `replay` ledger entry; after remediation compare patched-twin file manifest to the oracle manifest; record `oracle_ok`.
- `src/stages.rs`: preflight `pool_free_bytes >= required_bytes` (from `vx cluster pool` / `vx node get`), where required = 2 × point memory + dump margin; refuse with exit 6 and ledger `pool.guard` when insufficient; count points per machine and warn at 40 layers (Already/Unrun 64-layer lesson).
- `scripts/bench-evidence.sh`: `--oracle-trials N` mode running N replay oracle checks.

**Inputs / outputs.** In: scenario profile, measured attempt/ACK logs, mock-C2 JSONL, guest file manifest, pool stats. Out: `oracle_ok` booleans + deltas in ledger/CSV, `pool_headroom_bytes` in `fork.created`/preflight.

**Invariants.** The oracle is computed from the profile and raw logs only — never from the same code path that produced the measurement; tolerance is limited to one in-flight step; a failed oracle fails the stage even if the differential "looks right".

**Pass gates.** N=20 replay runs on twin-b: 20/20 `oracle_ok=true` with the existing 20/20 differential; N=10 remediation: 10/10 oracle ok; pool guard refuses when `pool_free < required` (mock/fixture) and passes on twin-a's 48 GiB pool; a tampered log (drop one ACK line) makes `oracle_ok=false`.

**Negative controls.** Drop one mock-C2 ACK line → oracle fails; add one extra ACK line → fails; remove one expected patched-file-absent check → fails; set pool free below threshold → guard refuses.

**Lab experiment (twin-b).** Fixture: `dvwa-beacon` EFI victim + mock C2. Commands: `twin replay --point "$POINT" --control-network p1-open --c2-machine p1-c2 --runs 20 ...`; `twin remediate ...` ×10; negative: copy mock-C2 JSONL, delete one ACK line, re-run oracle check. **N=20 replay + 10 remediation + 4 negative.** Pass: 20/20 + 10/10 oracle ok, 4/4 negatives caught. Fail: any false oracle ok or any false failure on valid data. Inconclusive: sockstat timing variability (record, do not gate on sockstat).

**Cost / time.** ~30 min. $0.

**Risks.** Over-tight expected counts could turn normal timing jitter (SYN_SENT/CLOSE) into false failures — keep the oracle on deterministic counts (ACK lines, file manifest, HTTP 200) and leave sockstat timing out of the gate; pool stats parsing differs by vx version (0.1.26 verified).

---

### LAB-D9 — Zero-install HTML report + rule-break mutants + write/clock counters (Ferry)

**Technique.** A self-contained HTML evidence report a judge can open with no install; deliberate rule-break mutants proving the containment/replay gates notice violations; explicit confirmed-writes/lost-writes and clock-delta counters.

**Algorithm / interface.**
- `twin report --case <dir> --html <file>` (in `src/incident.rs` or new `src/report.rs`): render a single HTML file from `summary.json` + `verify.json` + ledger entries: verdict, stage table with timings/hashes, ledger head/root, checkpoint hash, offline verify command, tamper results, cleanup counts, "no install needed" banner; inline CSS only; escape all strings.
- `src/p1.rs` replay: count `confirmed_writes` (mock-C2 ACK lines) and `lost_acks = attempts - answered`; ledger fields `confirmed_writes`, `lost_acks`.
- `src/stages.rs` fork: measure host clock vs fork clock (`date +%s%3N` via guest channel) → `clock_delta_ms` in `fork.created` (tolerance recorded, not gated).
- `scripts/controls.sh` + `results/boxd/controls.log`: add rule-break mutants: (a) control twin R2 with `eth0=none` → differential must be false; (b) R1 on the C2 network → `r1_answered>0` must fail the gate; (c) contain with egress left `all` → contain must fail; (d) marker removed from dump → acquire gate fails; each recorded `mutant_detected=true`.

**Inputs / outputs.** In: case dir, mock-C2 JSONL, attempt logs, clock reads. Out: `report.html`, ledger fields, `results/boxd/controls.log` lines.

**Invariants.** HTML report renders with no network (no CDN/fonts/JS required); all values come from the case dir (no hardcoded numbers); mutants must be detected by the existing gate (no special-case code); counters are counts, not rates.

**Pass gates.** N=3 cases → 3/3 HTML reports render offline and show the same verdict/hashes as `twin verify`; 4/4 rule-break mutants detected; N=20 replay runs record `confirmed_writes` > 0 and `lost_acks=0` (or record the real non-zero value, never hide); clock delta recorded for 20/20 forks.

**Negative controls.** The four rule-break mutants above; plus an HTML report built from a tampered verify.json must show FAIL (report reads verify output, never assumes pass).

**Lab experiment (twin-b).** Fixture: `dvwa-beacon` EFI victim. Commands: `twin incident --scenario dvwa-beacon --case ~/cases/lab-d9 --replay-runs 2`; `twin report --case ~/cases/lab-d9 --html ~/cases/lab-d9/report.html`; open offline in a browser/Playwright screenshot; run `scripts/controls.sh --mutants`. **N=3 incidents + 4 mutants + 20 replay rows.** Pass: 3/3 reports correct offline, 4/4 mutants detected, counters complete. Fail: any mutant unnoticed or report disagrees with verifier. Inconclusive: browser unavailable on host (use headless Chromium/Playwright; if none, verify DOM text with a parser and record the limitation).

**Cost / time.** ~35 min. $0.

**Risks.** HTML escaping/injection from case strings (hostnames, beacon lines); report may be mistaken for a signed artifact — label it "rendered from case dir; verify with `twin verify`/`twin bundle --verify`"; clock delta can be noisy on loaded hosts — record only, never gate.

---

### LAB-C8 — Transactional remediation rollback + per-case lock + foreign-point rejection (Branchbox)

**Technique.** Treat remediation as a transaction with the incident point as the pre-fix checkpoint: on patch/probe failure re-fork from the pre-fix point, remove the damaged fix twin, and record the rollback; serialise operations on one case; reject points that do not belong to the case.

**Algorithm / interface.**
- `src/p1.rs` remediate: wrap fix-twin patch + probe in a transaction: capture pre-fix state (already the incident point), run patch with a timeout (`--patch-timeout`, default 120 s), on non-zero/timeout/signal re-fork from the pre-fix point, remove the damaged fix twin + its disk copy, append `remediation.rollback` entry `{rolled_back:true, reason, preserved_point_id}`; continue only if the probe differential passes.
- `src/state.rs`: `flock` on `<case>/.lock` for `incident`/`remediate`/`contain`; second concurrent invocation exits 7 `case_locked` without touching resources.
- `src/stages.rs`: label every point created for a case (`twin-case=<case_id>`); `twin remediate --point` refuses a point whose label/owner does not match the case (`foreign_point` exit 4).

**Inputs / outputs.** In: case dir, incident point, patch script, timeout. Out: `remediation` ledger entry with `rolled_back`/`preserved_point_id`, lock file, exit codes.

**Invariants.** The original is never patched; a failed patch never leaves a half-patched twin as evidence; only one mutating process per case; a foreign point is never forked into a remediation.

**Pass gates.** N=10 remediation runs with a forced patch failure (patch exits 1 / sleeps past timeout / kills its own process): 10/10 `rolled_back=true`, damaged twin removed, pre-fix point preserved, original untouched, cleanup exact; N=5 concurrent invocation pairs: 5/5 one succeeds and one exits 7, 0 resource collisions; N=5 foreign-point attempts: 5/5 refused.

**Negative controls.** Patch succeeds → no rollback; wrong point (mock-C2 point) → exit 4; two concurrent remediations → one locked out; kill during rollback → re-run reconciles (with LAB-C7).

**Lab experiment (twin-b).** Fixture: `dvwa-beacon` EFI victim. Commands: `twin remediate --point "$POINT" --network "$TWIN_NET" --original-machine p1-victim --patch-script scenario/patches/fail.sh ...`; concurrent: run two `twin remediate` in parallel; foreign: pass the mock-C2 point. **N=10 failure + 5 concurrent + 5 foreign.** Pass as above. Fail: damaged twin kept, original touched, foreign point forked, or both concurrent runs proceed. Inconclusive: EFI SSH flakiness unrelated to rollback (re-run with baseline incident check).

**Cost / time.** ~25 min. $0.

**Risks.** Re-forking on failure costs a fork (~0.1–0.3 s + boot); timeout too short could abort a legitimate slow patch — make it a flag with a clear ledger reason; flock semantics on macOS/Linux host (boxd host is Linux) — test on twin-b host.

---

### LAB-C9 — Original-drift / stale-proposal invalidation (Already)

**Technique.** Before sealing containment or remediation, compare the original's current state with the baseline recorded at capture; if the original drifted (files/processes/HTTP), invalidate the stale claim rather than attributing the change to the twin.

**Algorithm / interface.**
- `src/state.rs`: baseline record `original_baseline: {pid, file_sha256s, http_status, captured_at}` written at capture.
- `src/p1.rs`: `original_drift_check()` before contain (pre-check) and before sealing remediation: compare pid alive, file hashes, HTTP 200, mock-C2 hit count delta; ledger fields `original_drift: {pid_changed, files_changed, http_changed, drift_detected}`; if `drift_detected=true`, `original_untouched` cannot be claimed for the window and remediation exits 8 `original_drifted` unless `--record-drift` is passed (which marks the entry `original_untouched:false, drift_recorded:true`).
- `src/stages.rs`: verify the fork's marker equals the point's marker before trusting the point (stale-point invalidation; complements LAB-C1).

**Inputs / outputs.** In: baseline snapshot, current original reads. Out: `original_drift` ledger fields, exit 8 on unexpected drift.

**Invariants.** Drift is computed against the capture-time baseline only; a twin change never counts as original drift; the claim is never silently downgraded without an explicit flag.

**Pass gates.** N=10 clean runs: 10/10 `drift_detected=false`, remediation passes; N=5 drift-injected runs (write a file / restart the app on the original after capture): 5/5 `drift_detected=true`, exit 8 without `--record-drift`, `original_untouched:false` with it; stale-point test: mutate the marker in the fork → proof/marker check fails.

**Negative controls.** Clean run → no drift; drift injected on the twin only → not counted as original drift; drift injected on the original → detected.

**Lab experiment (twin-b).** Fixture: `dvwa-beacon` EFI victim. Commands: baseline `twin incident`; drift arm: after capture, `touch /tmp/drift` and restart beacon/app on original, then run `twin remediate`; stale arm: overwrite marker in a dump copy and run `twin marker-check`. **N=10 clean + 5 drift + 3 stale.** Pass as above. Fail: drift missed or false drift on clean runs. Inconclusive: EFI guest clock/SSH issue (record, re-run).

**Cost / time.** ~20 min. $0.

**Risks.** File hashes must target the scenario's monitored files, not `/tmp` noise; the original's own beacon writes change its log file continuously — exclude known-mutating scenario files from the drift set or hash only the app binary/config set; restarting the app on the original is itself an incident-response action (only in lab).

---

### LAB-C11 — Ownership-bound cleanup by label + egress-reapply proof (Cubiczan)

**Technique.** Every resource is labelled with the case id; cleanup removes only labelled resources and verifies leftovers; every fork proves its egress policy was re-applied (egress is not inherited from a point).

**Algorithm / interface.**
- `src/vx.rs`: add `twin-case=<case_id>` to network/disk/machine/point creation (shared with LAB-C7).
- `twin cleanup --case <id>`: list machines/disks/points/networks by label, remove in dependency order, re-list, append ledger `cleanup` with `{removed_by_label:true, removed_count, leftover_count, baseline_counts}`.
- `src/stages.rs` fork: record `egress_reapplied:true` + the isolation checks (already 100/100) in `fork.created`; add a positive-control check per bench run (a twin with `--egress eth0=all` reaches the mock C2, recorded as control only, never used for evidence).

**Inputs / outputs.** In: case id, vx inventory. Out: cleanup ledger entry, `results/boxd/cleanup.csv`, `leftover_count`.

**Invariants.** Cleanup never touches resources without the case label (other cases, base machines, template disks); `leftover_count=0` required for `cleanup_verified=true`; a fork is never reported isolated unless its own network and egress are verified.

**Pass gates.** N=5 cases with a deliberate leftover fork each: 5/5 `twin cleanup --case` removes only labelled resources, 5/5 `leftover_count=0`; a foreign unlabelled test resource placed on the cluster survives cleanup 5/5; 20/20 forks `egress_reapplied=true` + isolation checks OK.

**Negative controls.** Foreign resource unlabelled → untouched; labelled leftover → removed; fork with wrong egress → `egress_reapplied=false` gate fails.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim + one extra unlabelled disposable machine. Commands: run 5 short capture→fork→cleanup cycles leaving one fork behind, then `twin cleanup --case <id>`; verify unlabelled machine still present. **N=5 cases + 20 forks.** Pass as above. Fail: foreign resource removed or leftover remains. Inconclusive: vx list pagination/label filter mismatch (record list output).

**Cost / time.** ~20 min. $0.

**Risks.** Label filter semantics in 0.1.26 must be verified; cleanup order matters (machine → disk → point → network); never use wildcard name matching (only labels).

---

### LAB-D1 — Isolation matrix + in-memory counter oracle + 28-fork fanout (Classfork)

**Technique.** Expand fork isolation checks to the full matrix (metadata, private ranges, IPv6, mail ports, gateway, host ports), prove memory resume with an in-memory monotonic counter, and measure a 28-fork batch from one point.

**Algorithm / interface.**
- `src/stages.rs`/`src/guest.rs`: isolation probe set per fork: `dns`, `tcp 1.1.1.1:80`, `local_service`, `metadata 169.254.169.254`, `private 10.0.0.0/8 sample`, `ipv6`, `mail 25/587`, `gateway`, `host ports 22/3000/7400`; record `isolation_matrix:{passed,total,checks}`; all must be blocked/refused on a fresh `eth0=none` network.
- `src/marker.rs`/`src/stages.rs`: plant an in-memory counter value (e.g., 42 → 43) in the victim before capture; read it in the fork before AVML (`counter_resumed:true`), complementing the random marker.
- `scripts/bench-evidence.sh` (or `twin fork-batch --point <p> --n 28`): fork N=28 from one point (5 at a time or parallel as vx allows), measure wall/median/slowest, record promised vs actual memory; cleanup.

**Inputs / outputs.** In: victim guest, point, fresh network(s). Out: `isolation_matrix` in `fork.created`/CSV, `counter_resumed` in `acquisition`, `results/boxd/fork_batch.csv`.

**Invariants.** The isolation matrix runs inside each fork before any evidence is sealed; a single reachable check fails the fork gate; counter oracle uses memory only (never disk).

**Pass gates.** N=20 forks: 20/20 isolation matrix all-blocked (10/10 checks), 20/20 `counter_resumed=true`; N=28 batch completes on twin-a with 28/28 forks and exact cleanup; report memory promise vs actual without claiming sharing.

**Negative controls.** Control twin with `--egress eth0=all` on the C2 network must reach the mock C2 (positive control, existing); a fork on the original network must fail isolation; a cold-booted fork (no `--point`) must have `counter_resumed=false`.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim + mock C2. Commands: `twin fork --point "$POINT" --name lab-d1-1 --network lab-d1-net --egress eth0=none` ×20 with probe script; `twin fork-batch --point "$POINT" --n 28 --network lab-d1-net`; cold-create control. **N=20 isolation + 28 batch + 2 controls.** Pass: 20/20 matrix, 20/20 counter, 28/28 batch, cleanup exact. Fail: any leak in matrix or counter false. Inconclusive: host memory pressure prevents 28 forks (record max N reached; do not claim 28).

**Cost / time.** ~30 min. $0.

**Risks.** Probing metadata IP from an egress-none network may hang until timeout — bound each probe to 2 s; 28 forks need pool/memory headroom (see LAB-D5 guard); IPv6 may be absent in guest (treat "no IPv6 address" as pass with note, not a silent skip).

---

### LAB-C6 — Parallel fault rehearsal + invariant oracle + promotion gate (ForkLab)

**Technique.** Declarative rehearsal scenarios with fault injection and invariant probes, run in parallel from one point on separate egress-none networks; promote only if every fork passes every invariant.

**Algorithm / interface.**
- `scenario/ground_truth.json`: add `rehearsal.scenarios[] = [{id, title, fault_script, invariants:[{name, command, expect_exit}]}]` (e.g., `writer-killed-mid-write`, `disk-full`, `egress-cut`, `control`).
- New `twin rehearse --point <p> --network-prefix <n> --parallel --case <dir> --ledger ledger.jsonl --key case.key`: per scenario fork a fresh network + twin from the point (`--egress eth0=none`), inject the fault via guest exec, run invariant probes, record `rehearsal` ledger entry `{scenarios:[{id, passed, checks}], promotable: all(passed)}`; teardown in `finally`; exit 0 only if promotable.
- `twin replay --parallel`: optional parallel fan-out for R1/R2/R1b branches (per-branch networks).

**Inputs / outputs.** In: point, scenario profile, case dir. Out: `rehearsal` ledger entry, `results/boxd/rehearsal.csv`, exit code.

**Invariants.** Every scenario gets its own fresh network with `eth0=none`; all scenarios start from the same point; teardown happens even on failure; `promotable` is true only if every check in every scenario passed.

**Pass gates.** N=5 rehearsal runs (5 scenarios each, parallel): 5/5 `promotable=true`, 25/25 scenario forks pass all invariants, cleanup exact; fault-injected scenario with a broken invariant → `promotable=false` and exit non-zero.

**Negative controls.** A scenario whose invariant command exits 1 → `promotable=false`; a fork on the wrong network → isolation invariant fails; a point from a different scenario → invariant fails (no false promote).

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim with shop/app fixture (or the EFI scenario on twin-b if guest exec is needed). Commands: `twin rehearse --point "$POINT" --case ~/cases/lab-c6 --parallel ...` ×5; negative: edit one invariant command to `exit 1`. **N=5 runs x 5 scenarios.** Pass: 5/5 promotable, 25/25 forks, negative false. Fail: any false promote or leftover. Inconclusive: parallel forks exceed host capacity (reduce to sequential, record).

**Cost / time.** ~35 min. $0.

**Risks.** Parallel forks from one point multiply memory/pool usage (budget 2× RAM per fork); fault scripts must be benign and scoped to the fork; invariant commands run in-guest — keep them deterministic and fast.

---

### LAB-C3 — Recursive crash-during-recovery + independent witness (TwiceDead)

**Technique.** Inject faults during recovery (not only during the first run): kill the fork VMM during acquire retry, kill `twin incident` between ledger append and checkpoint, kill during remediation reboot proof; classify each outcome with an independent witness.

**Algorithm / interface.**
- `scripts/failure-recursive.sh`: fault matrix `{kill_fork_during_retry_acquire, kill_incident_before_checkpoint, kill_during_reboot_proof, kill_during_ledger_append}`; for each: run `twin incident`/`twin acquire`, inject fault at a timed point, then re-run recovery; collect witness = original HTTP 200 + file hashes, mock-C2 JSONL line count, dump sha256, `twin verify` result.
- `src/stages.rs`: acquire retry state machine emits `recovery:{attempt, fault, recovered, ms, hash_match, marker_ok}` to ledger/CSV.
- Classification: `recovered` (hash+marker+verify ok, original untouched), `silent_loss` (missing/extra bytes with ok-looking status), `corrupt` (hash/marker mismatch), `stuck` (timeout/no progress).

**Inputs / outputs.** In: scenario victim, fault points. Out: `results/boxd/failure_injection.csv` rows with `fault,recovered,silent_loss,corrupt,stuck,ms,witness_equal,ledger_verify`.

**Invariants.** Fault injection never targets the original or the base machines (only disposable forks/processes); recovery re-verifies hash+marker before sealing; ledger append to a tampered/truncated ledger is refused (existing test); witness is external to the recovering process.

**Pass gates.** N=5 per fault class (4 classes = 20 fault runs): 0 `silent_loss`, 0 `corrupt`; recovery succeeds (`recovered`) in ≥ 18/20 and the remaining are cleanly `stuck` with no bad data sealed; ledger verifies after every recovered run; original untouched 20/20.

**Negative controls.** Corrupt one byte of a dump copy → `marker-check`/hash fails and nothing is sealed; truncate ledger tail → verify fails `tail_truncation`; kill with no retry → clean failure, no partial dump.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim + mock C2. Commands: `scripts/failure-recursive.sh --fault <class> --trials 5`; base `twin incident`; after each, `twin verify --ledger ... --pubkey ... --checkpoint ...`. **N=20 fault runs (5 × 4 classes).** Pass as above. Fail: any silent loss/corrupt, or original touched. Inconclusive: fault does not land in the target window (log attempts; exclude from N only with reason).

**Cost / time.** ~30 min. $0.

**Risks.** Killing the fork VMM may race vx cleanup (existing E10 showed 7 s re-fork + 50 s retry); killing `twin incident` mid-append may leave a partial line — verify must fail cleanly and resume must repair with LAB-C7; never kill the original's VMM.

---

### LAB-D7 — Mutant tests of Twin's own oracles (Portage)

**Technique.** A test is only worth something if it can fail: plant a deliberate defect in each oracle input and confirm the gate catches it.

**Algorithm / interface.**
- `scripts/controls.sh` (or `scripts/mutants.sh`): 4 mutants with expected detection: (a) tampered dump byte → `twin marker-check` exit 5; (b) wrong expected ground truth (or wrong YARA rule) → `twin analyze` ground-truth false; (c) mock-C2 ACK expectation off by one → `twin replay` differential false; (d) mutated patch manifest → `twin remediate` probe fails; (e) tampered ledger byte → `twin verify` exit 1 `payload_hash_mismatch` (existing 21-case suite).
- `results/boxd/controls.log`: one `RESULT mutant=<name> detected=true expected=<code>` line each.

**Inputs / outputs.** In: valid case artifacts + mutated copies. Out: `results/boxd/controls.log` lines, exit non-zero if any mutant is not detected.

**Invariants.** Mutants operate on copies only (never the real case dir); the gate under test runs unmodified; expected failure code/field recorded.

**Pass gates.** 5/5 mutants detected at the expected code/field; clean control passes 5/5.

**Negative controls.** The clean (unmutated) artifacts must still pass every gate.

**Lab experiment (local + twin-a).** Fixture: existing `inc-2` case artifacts + `dvwa-beacon` dump. Commands: run `scripts/mutants.sh --case results/boxd/incident/inc-2` and on twin-a with a fresh dump. **N=5 mutants × 2 runs.** Pass: 10/10 detected. Fail: any mutant passes. Inconclusive: artifact missing (regenerate with baseline incident).

**Cost / time.** ~20 min. $0.

**Risks.** Mutating a 2 GiB dump copy costs disk/time (~1–2 min) — mutate a 4 KiB header/known-marker region or use `dd` at the marker offset; keep copies out of the repo.

---

## 4. P2 techniques

### LAB-C2 — Bounded point operation-sequence drill (Restore Drill)

**Technique.** A small, bounded sequence drill around the scenario victim: run ~20 operation sequences (≤3 ops from capture/plug/unplug/hibernate/pause), then assert every `ready` point forks and the marker is present.

**Algorithm / interface.** `scripts/point-drill.sh`: sequences from `scenario/point-drill.json`; per sequence: perform ops via `vx`, `vx point wait`, fork on fresh egress-none net, check fork boots + marker, teardown; CSV `seq,ops,point_ready,fork_ok,marker_ok,ms`; `twin incident` preflight runs one `capture → fork` probe (`point.probe_ok`).

**Inputs / outputs.** In: victim machine, sequence list. Out: `results/boxd/point-drill.csv`, `point.probe_ok` ledger field.

**Invariants.** Every sequence ends with teardown; a refused/unclear outcome never counts as a pass; failures kept in CSV.

**Pass gates.** N=20 sequences: 20/20 fork_ok and marker_ok; 0 leftovers; 0 unclear.

**Negative controls.** A sequence ending in hibernate-then-fork from a stopped machine must fail cleanly (or be excluded by the sequence validity rule); a foreign point must be refused.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim. Commands: `scripts/point-drill.sh --victim <m> --seqs 20`. **N=20 sequences.** Pass 20/20; fail any ready point not forking; inconclusive if vx API rate/timeout.

**Cost / time.** ~30 min. $0.

**Risks.** `plug`/`unplug` on the scenario victim changes its devices — run on a disposable clone of the victim, not the incident original; 0.1.26 already has #2058/#2051 fixes, so a 20/20 result is expected and only confirms no regression.

---

### LAB-C10 — Teardown-verified + scenario policy gate (AgentTaint)

**Technique.** Every fork's teardown is verified (`removed`) and recorded; guest commands/probe targets pass a scenario policy gate with an audited decision; a blocked unsafe action control is recorded.

**Algorithm / interface.**
- `src/incident.rs`: after teardown, verify machine/disk/point/network removal and record `teardown_status:"removed"` per fork + `cleanup_verified`; ledger `cleanup` entry.
- `src/scenario.rs`/`src/guest.rs`: allowlist policy for guest commands and probe URLs (scenario hosts/ports only; deny metadata IP, non-scenario external hosts, secret-looking env keys, `curl|sh`-style patterns); blocked action appends ledger `policy.blocked` and exits 9.
- `results/boxd/controls.log`: blocked unsafe action (`curl http://169.254.169.254/latest/meta-data/` from the fork) recorded as a control.

**Inputs / outputs.** In: scenario profile, guest commands. Out: `policy.blocked` ledger entries, `teardown_status` fields, control log line.

**Invariants.** The policy never blocks the controlled scenario's own probes; blocked commands never run in the guest; teardown status is read from vx, not assumed.

**Pass gates.** N=5 runs: 5/5 `teardown_status=removed`; 5/5 blocked-unsafe-action controls blocked before execution; 5/5 scenario probes still pass.

**Negative controls.** Metadata curl blocked; non-scenario host blocked; legitimate scenario probe allowed.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim. Commands: baseline incident + 3 blocked probes via a small `twin policy-check` or guest exec harness. **N=5.** Pass as above; fail if a blocked command runs or a scenario probe is blocked.

**Cost / time.** ~20 min. $0.

**Risks.** Over-broad allowlists could block legitimate analysis commands; keep the policy scoped to guest commands issued by Twin, not the analyst's Vol3/YARA host commands.

---

### LAB-D4 — Per-case lock + singleflight + HTTP-200 readiness (vscale)

**Technique.** Serialise mutating operations per case, collapse concurrent waits for the same point/fork into one, and treat a backend as ready only when it answers HTTP 200 (not a bare TCP connect).

**Algorithm / interface.**
- `src/state.rs`: `flock(<case>/.lock)` for incident/remediate/contain (shared with LAB-C8).
- `src/vx.rs`: `singleflight_wait(point)` — concurrent callers share one `vx point wait` poll; no duplicate waits.
- `src/guest.rs`: `wait_http_200(url, timeout)` helper used by fork/replay/remediate probes; a bare TCP connect is never sufficient behind `vx machine tunnel`.

**Inputs / outputs.** In: case dir, point id, probe URL. Out: lock exit 7, singleflight result, HTTP readiness boolean.

**Invariants.** At most one mutating process per case; a singleflight failure is returned to all waiters; readiness requires HTTP 200 from the app, not just tunnel accept.

**Pass gates.** Unit tests: 10 concurrent waits → 1 vx wait call; 2 concurrent incident runs → 1 exit 7; readiness test with a tunnel that accepts but app returns 503 → not ready, then 200 → ready.

**Negative controls.** Tunnel accepts, app down → not ready; second process on same case → locked; singleflight error propagates.

**Lab experiment (twin-a).** Fixture: unit tests + 1 live incident. Commands: `cargo test`; `twin incident` twice concurrently; probe helper against the scenario app. **N=10 unit + 2 live.** Pass as above; fail any duplicate wait or both processes proceeding.

**Cost / time.** ~15 min. $0.

**Risks.** In-process singleflight does not coordinate across processes — the flock handles that; flock on network filesystems is unreliable (case dir is local).

---

### LAB-D5 — CoW-aware accounting columns + pool-headroom guard (vx-pack)

**Technique.** Report memory metrics with explicit definitions (pool delta, worker memory given/in use/reclaimable, CoW layers if exposed) and never conflate kernel-layer CoW savings with overall worker memory reduction; refuse forks without pool headroom.

**Algorithm / interface.**
- `scripts/bench-evidence.sh`: add columns `pool_before_bytes`, `pool_after_bytes`, `pool_delta_bytes`, `worker_memory_given_bytes`, `worker_memory_in_use_bytes`, `worker_memory_reclaimable_bytes`, `cow_layers_before`, `cow_layers_after` per fork trial.
- `src/stages.rs`: preflight `pool_free >= 2× point memory` (LAB-C12 guard); `vx point pin`/`unpin` bookkeeping in `state.json`.

**Inputs / outputs.** In: `vx node get`/`vx cluster pool` JSON. Out: extended CSV columns, `pool_headroom` ledger field.

**Invariants.** Column names define the metric source; no aggregate "memory saved" claim without the source counter named; guard refusal leaves no partial resource.

**Pass gates.** N=20 fork trials with complete columns; guard refuses below threshold in fixture; numbers reconcile (pool delta ≈ copied bytes) or the discrepancy is documented.

**Negative controls.** Fixture pool below threshold → refuse; metric source missing → column null, not 0.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim. Commands: `scripts/bench-evidence.sh` extended. **N=20 trials.** Pass: 20/20 complete rows, guard behaves. Fail: missing columns or guard bypass. Inconclusive: vx 0.1.26 does not expose CoW layer counts → record null and state the limitation.

**Cost / time.** ~20 min. $0.

**Risks.** `vx node get` field names differ across versions; do not claim kernel-layer savings from worker-reported fields.

---

### LAB-D3 — Post-fork identity-isolation assertions + Pss accounting (vkube)

**Technique.** Assert each fork has a new identity (hostname, machine-id, SSH host key, address/MAC) and record per-fork RAM accounting (Pss where available).

**Algorithm / interface.**
- `src/guest.rs`/`src/stages.rs`: read original and fork hostname, `/etc/machine-id`, SSH host-key fingerprint, `vx machine get` address/MAC; record `identity_isolation:{hostname_differs, machine_id_differs, ssh_key_differs, address_differs, mac_differs}` in `fork.created`; any false fails the fork gate.
- `scripts/bench-evidence.sh`: collect `Pss` from host `proc-smaps` for `virtax-vmm` processes where available; else record `null`.

**Inputs / outputs.** In: original/fork identity reads, host proc files. Out: `identity_isolation` ledger field, `results/boxd/capture_fork.csv` Pss columns.

**Invariants.** Identity reads happen before any evidence is sealed; identity checks are assertions, not best-effort.

**Pass gates.** N=20 forks: 20/20 all five identity fields differ; N=20 rows with Pss or explicit null+reason.

**Negative controls.** A fork created without `--point` from the same disk (cold) still gets a new address/MAC but may share machine-id — record the difference, do not claim identity isolation beyond what is checked.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim. Commands: `twin fork ...` ×20 with identity probe. **N=20.** Pass: 20/20 identity fields differ. Fail: any shared identity. Inconclusive: `/etc/machine-id` absent in guest (record null, not pass).

**Cost / time.** ~20 min. $0.

**Risks.** SSH host-key fingerprint on OCI guest may need `ssh-keygen -lf`; do not gate on RAM accounting (informational only).

---

### LAB-D6 — Stage state vocabulary accepted/running/ready/complete/verified (Early Riser)

**Technique.** Every stage reports explicit states — `accepted`, `running`, `ready`, `complete`, `verified` — with timestamps, so "API accepted" is never reported as "functionally ready" or "verified".

**Algorithm / interface.**
- `src/state.rs`/`src/incident.rs`/`src/stages.rs`: per-stage `states:{accepted_at, running_at, ready_at, complete_at, verified_at}`; `verified_at` only set after the stage's pass gate (ground-truth check, containment checks, probe differential, ledger verify); `summary.json`/`summary.md` print the state table.
- `docs/architecture.md`: document the vocabulary and which gate sets `verified`.

**Inputs / outputs.** In: stage timings/booleans already recorded. Out: `summary.json` `stages[].states`, `summary.md` table, ledger payload fields.

**Invariants.** `verified` is never set before its gate passes; a stage that times out stays at its last state; no state is backdated.

**Pass gates.** Schema test: for a passing case all 5 states monotonic; for a case where analysis ground truth is false, `analysis.verified_at` is null and `analysis.complete_at` is set; summary table matches ledger payloads.

**Negative controls.** Force ground truth false → analysis never `verified`; force containment curl blocked but readback missing → containment not `verified`.

**Lab experiment (twin-a/b).** Fixture: existing `inc-2`/`inc-3` cases + 1 fresh run. Commands: `twin incident ...`; inspect `summary.json`; unit test with a failing profile. **N=2 existing + 1 fresh + 2 negative fixtures.** Pass as above. Fail: `verified` set without gate. Inconclusive: n/a (schema-only).

**Cost / time.** ~15 min. $0.

**Risks.** Purely additive schema; ensure existing claim-check script/README wording still matches; no behaviour change to gates.

---

### LAB-D8 — Baseline leak check + high-entropy byte-for-byte marker check (vxgpu, discipline only)

**Technique.** Take a baseline resource snapshot before the incident loop and require exact return to baseline after cleanup (`leak_check_ok:true`, `leftover_count:0`); verify a high-entropy marker blob byte-for-byte (sha256) in the acquired dump. GPU virtualization/hibernation is deferred (see D-1).

**Algorithm / interface.** `src/incident.rs`: `baseline = inventory_counts()` before preflight; after cleanup `baseline_after = inventory_counts()`; ledger `cleanup` fields `baseline_counts`, `final_counts`, `leak_check_ok = (baseline == final)`. `src/marker.rs`/`src/stages.rs`: plant a 1 MiB high-entropy random blob in guest memory (memory-only) and compare its sha256 in the dump.

**Inputs / outputs.** In: vx inventory counts (machines/points/networks/disks), marker blob bytes. Out: `leak_check_ok`, `marker_blob_sha256` in ledger/summary.

**Invariants.** Baseline includes pre-existing base machines and the scenario network; the check is equality of sets, not just counts where possible; marker blob is never written to disk before capture.

**Pass gates.** N=5 incidents: 5/5 `leak_check_ok=true` and 5/5 marker blob sha256 matches; a deliberately left-over fork makes `leak_check_ok=false`.

**Negative controls.** Leave one fork behind → `leak_check_ok=false`; flip one byte of the marker blob in a dump copy → sha256 mismatch.

**Lab experiment (twin-a).** Fixture: `dvwa-beacon` OCI victim. Commands: `twin incident ...` ×5; leftover arm: leave a fork before cleanup check. **N=5 + 1 negative.** Pass as above; fail if leftover undetected or marker mismatch on valid dump. Inconclusive: inventory API does not expose a resource kind (record).

**Cost / time.** ~15 min. $0.

**Risks.** Inventory counts can include other operators' resources on a shared host — use labelled sets where possible and record the raw inventory.

## 5. Deferred (not scheduled) — explicit list with reasons

| # | Deferred item | Source | Why deferred |
|---:|---|---|---|
| D-1 | GPU virtualization, VRAM hibernation, CUDA state tests, PTX taint analysis | vxgpu | Requires an NVIDIA RTX-class GPU + custom host/guest services; `twin-a`/`twin-b` are CPU-only; irrelevant to forensic incident response; no LICENSE file. Only the baseline leak check + high-entropy byte-for-byte marker discipline is taken (LAB-D8, P2). |
| D-2 | Two-server memory disaggregation / virtax core patches | Portage | Changes virtax core (monitor/worker/installer); `source/` and `patches/` are PolyForm Noncommercial derivatives; out of scope for stock 0.1.26 single-node; needs two hosts with memory lending. Only mutant tests are taken (LAB-D7). |
| D-3 | Early-response patches to virtax host module, storage server and worker | Early Riser | Changes virtax core; GPL-2.0-only / PolyForm patch licences; Twin pins stock 0.1.26 with no core patches; speed gain only on slow disks/small requests. Only the state vocabulary is taken (LAB-D6). |
| D-4 | Kubernetes (k3s) multi-VM cluster snapshot/fork/rollback/hibernate | vkube | Kubernetes management is out of scope for a 2-host forensic lab; k3s-specific workarounds; no LICENSE file. Only identity-isolation assertions + Pss accounting are taken (LAB-D3). |
| D-5 | Live migration across Intel/AMD hosts, browser-tab WASM visits, power-cut portability | Ferry | Needs two clusters/different CPUs; `tab/machine.wasm` + `ferry-learn` embed Bochs under LGPL-2.1-or-later; not IR. Only HTML report + rule-break mutants + counters + clock delta are taken (LAB-D9). |
| D-6 | Off-site whole-server backup/restore + encryption key custody | Lifeboat | Backup/DR product; off-box storage and key custody are out of scope for the incident loop. Only restore proof + explicit cold-fallback refusal are taken (LAB-C1). |
| D-7 | SQLite/ext4 crash-during-recovery fuzzing workload + ddmin | TwiceDead | Storage-engine fuzzing, not IR memory forensics; slow (411 s suite); kernel-specific. Only recursive fault injection + independent witness are taken (LAB-C3). |
| D-8 | Command guessing / pre-execution terminal switch | Already | Developer terminal UX, not IR; only stale-proposal/original-drift invalidation is taken (LAB-C9). |
| D-9 | Exhaustive 780-sequence 4-operation sweep | Restore Drill | The two failure causes (#2058, #2051) were fixed in 0.1.21/0.1.22; stock 0.1.26 is not affected; full sweep cost is high. Only a 20-sequence bounded drill is taken (LAB-C2). |
| D-10 | Upgrade canary / schema-migration diff | RehearseOps | Upgrade rehearsal is out of IR scope; only the offline proof bundle + `cleanup_verified` are taken (LAB-C5). |
| D-11 | 28-student web classroom app + Go SDK | Classfork | Classroom product; no root LICENSE. Only the isolation matrix + counter oracle + fanout bench are taken (LAB-D1). |
| D-12 | MCP gateway / taint DAG / agent tool-call proxy | AgentTaint | AI-agent sandbox policy, adjacent to IR; only teardown-verified + scenario policy gate are taken (LAB-C10). |
| D-13 | Autoscaling TCP proxy + mock mode | vscale | Traffic-driven autoscaler, not IR; no LICENSE file. Only per-case lock + singleflight + HTTP-200 readiness are taken (LAB-D4). |
| D-14 | Placement advisor, live defragmenter, dashboard, kernel ioctl telemetry | vx-pack | Stock 0.1.25+ already performs CoW-affinity placement natively; efficiency only. Only accounting columns + pool-headroom guard are taken (LAB-D5). |
| D-15 | HTTP API / dashboard / Prometheus / agent-sandbox product | Branchbox | Agent sandbox product surface; only transactional rollback + per-case lock + foreign-point rejection are taken (LAB-C8). |
| D-16 | Disk-fill / schema-migration scenarios as shipped | ForkLab | Scenario-specific; only declarative scenarios + parallel forks + promotion gate are taken (LAB-C6). |
| D-17 | Signed SQLite/JSONL audit ledger (no checkpoints) | AgentTaint / Cubiczan | Twin's Ed25519 hash-chained ledger with signed Merkle checkpoints + offline verifier is strictly stronger; no adoption needed. |
| D-18 | Docker-in-guest / OCI image packaging for analyst | (none — Twin `TODO(evidence)`) | Out of this lane; remains Twin's own packaging gap (C9 `TODO(evidence)`). |

## 6. Top-5 recommendations for the deadline (ranked by value)

1. **LAB-C1 Lifeboat — point restore proof + explicit cold-fallback refusal (P0).** Cheapest fix for the biggest evidence-validity hole: a point that silently cold-boots would make the memory claim false; `point.proof` in the ledger makes "memory resumed" explicit and `--allow-cold-fallback` mirrors Lifeboat's `--or-fresh` honesty. ~25 min on twin-a.
2. **LAB-D2 Offshoot — pre/post-capture witness markers (P0).** Proves the point-in-time boundary of the acquired replica (pre present, post absent) using the marker code Twin already has; strengthens C2/C11/C16 wording and gives a matched fork-vs-cold-restore baseline. ~30 min on twin-a.
3. **LAB-C7 NIVRA + LAB-C4 Aegis-VX — labelled idempotent resources, readback on ambiguous replies, resume (P0, two labs).** Prevents duplicate machines/disks/points and false `contained`/`remediated` claims when a vx call times out or the incident loop is killed; `twin incident --resume` becomes crash-safe. ~65 min combined on twin-a.
4. **LAB-C5 RehearseOps + LAB-D9 Ferry — content-addressed offline proof bundle + zero-install HTML report + rule-break mutants (P0/P1).** Gives judges and responders one artifact to verify offline with the pinned key, plus explicit `cleanup_verified` and mutant-tested gates. ~60 min combined on twin-b.
5. **LAB-C12 Unrun — independent expected-state oracle + pool-headroom guard (P1).** Replaces self-consistency with an oracle recomputed from the scenario profile and raw logs, and stops pool exhaustion during long incident loops. ~30 min on twin-b.

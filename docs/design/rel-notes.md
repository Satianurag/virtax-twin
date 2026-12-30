# REL implementation notes — LAB-C1 point restore proof and LAB-D2 witness markers

Status: **device-only implementation + local tests** (2026-12-30, HOME-344 / HOME-148). All code
and unit/integration tests below are real and run locally (`cargo test --offline --all-targets`,
109 tests; `scripts/lab-rel.sh --dry-run`); **no virtax machine was woken or touched and nothing
here is measured on boxd yet.** The lab run on `twin-a` (OCI) / `twin-b` (EFI) is DEFERRED to the
later lab thread, with the exact runbook in §6. No claim in `docs/claims.md` or the competitor
registries was changed.

## 1. What was implemented

### 1.1 LAB-C1 — point restore proof + explicit cold-fallback refusal

- `src/marker.rs`
  - `fork_memory_probe_script` / `probe_fork_memory` / `parse_fork_memory_probe`: reads
    `/proc/sys/kernel/random/boot_id`, `/proc/uptime`, and the capture-time marker from fork memory
    via the guest channel **before any AVML**. The marker is checked by SHA-256 against tmpfs file
    contents (`/dev/shm`, `/run`) and process argv/environ fields, so the probe script carries only
    the expected hash, never the token itself (a script containing the token would plant it in the
    scanning process's own memory and make the check trivially true).
  - `read_boot_identity` / `parse_boot_identity`: capture-time `boot_id` and `uptime_s`.
- `src/stages.rs`
  - `evaluate_point_proof` (pure): `memory_resumed = marker_present && boot_id_matches && uptime_ok`.
    A cold fallback (`boot_id` changed / uptime reset and marker absent) exits `6` without
    `--allow-cold-fallback`, and exits `0` with `cold_fallback_authorized=true` when the flag is
    passed. A missing/wrong marker while `boot_id`/uptime still match is always a proof failure
    (exit `6`, `cold_fallback=false`) even with the flag.
  - `point_proof` + `PointProofOptions`: copies the point's disks, creates a proof fork on a
    **freshly created** network with `--point`, `--egress eth0=none`, `--wait`, asserts the fresh
    network has only the proof fork, no public port routes to it and control-plane egress is none,
    connects the guest channel, runs the memory probe before any AVML, evaluates the proof, tears
    the proof fork/disk copies/network down, writes `proof.json`, seals `point.proof` and updates
    `state.json` (`proofs`). If teardown did not fully succeed the stage returns exit `6` even when
    memory resumed, so `twin incident` cannot proceed to acquire.
  - `Seal::require_point_proof` + `ledger_proof_allows` + `point_proof_status`: gate over ledger
    entries; `Seal::append` refuses `acquisition` / `analysis` entries unless the ledger holds a
    `point.proof` with `memory_resumed=true` or `cold_fallback_authorized=true` (or a
    `fork.created` for the point recording `cold_fallback_authorized=true`). `acquire` also checks
    the gate early (before tool upload/acquisition) and `analyze` checks it early (resolving the
    point from `state.acquisitions` by dump path when available).
  - `fork`: new `--allow-cold-fallback` (default off). With a case ledger, a fork from a point
    without a valid proof is refused with exit `6` before creating any network/disk/machine;
    `--allow-cold-fallback` proceeds and records `cold_fallback_authorized=true` in `fork.created`.
    The fork payload also records `point_proof_checked`, `point_proof_ok`,
    `point_proof_memory_resumed`.
- `src/incident.rs`: `twin incident` runs `point_proof` right after `capture` and before `fork` /
  `acquire` (fresh network `twin-proof-iso-<ts>`, case dir, same ledger/key/state/guest options),
  records `stages.point_proof` + `stage-point_proof.json`, propagates the proof exit code (`6`
  refusal stops the incident before any acquisition entry), and adds a point-proof row plus a loud
  cold-fallback caveat to `summary.md`. New `--allow-cold-fallback` opt-in on `twin incident`
  (default off; never silently enabled).
- `src/main.rs`: new `twin point-proof` command and CLI flags.

### 1.2 LAB-D2 — pre/post-capture witness markers, point-in-time boundary, branch token

- `src/marker.rs`
  - `generate_witness_token` / `validate_witness_token` / `token_sha256`: random 32-byte tokens
    (`TWINPRE_<64 hex>`, `TWINPOST_<64 hex>`, `TWINBRANCH_<64 hex>`).
  - `plant_pre_marker`, `plant_post_marker`, `plant_branch_token` (+ `witness_plant_script`,
    `parse_witness_plant_output`): memory-only tmpfs file + process argv[0]/environment, with
    tmpfs/ramfs and readback assertions; a non-tmpfs directory or missing readback fails closed.
  - `scan_witness_dump` / `WitnessScan`: scans a dump for the pre/post tokens (same bytes hashed
    into the acquisition entry); `pre_marker_ok`, `post_marker_absent`,
    `point_in_time_ok = pre_marker_ok && post_marker_absent`; empty tokens fail closed.
  - `branch_token_scan_script` / `scan_guest_for_token` / `parse_branch_probe`: hash-only guest
    scan for a branch token (no raw token in the scan script).
- `src/stages.rs`
  - `capture`: reads `boot_id`/`uptime_s`, plants the pre marker **before** `vx machine capture`,
    plants the post marker **after** the capture RPC and `vx point wait` return and **before**
    `vx point pin` or any fork; either plant failing closes the capture with exit `6`. Records
    `pre_marker_sha256`, `post_marker_sha256`, `post_marker_written_at` (+ pids/files/readback and
    boot identity) in `point.captured` and the raw tokens in `state.json` (`PointRecord`).
  - `acquire`: after copy-out and hashing, scans the dump for both witness markers and records
    `pre_marker_sha256`, `post_marker_sha256`, `post_marker_written_at`,
    `pre_marker_occurrences`, `post_marker_occurrences`, `pre_marker_ok`, `post_marker_absent`,
    `point_in_time_ok`. A failed boundary (`pre` absent / `post` present / witness tokens missing
    from state) seals `provenance.refused` with reason `pre_marker_absent`, `post_marker_present`,
    `witness_pre_marker_missing_in_state` or `witness_post_marker_missing_in_state` and exits `5`;
    no `acquisition` entry is written.
  - `fork`: plants a per-fork unique branch token in the fork's memory only, verifies it is found
    in the fork, then asserts it is **absent on the original machine and on every other running
    fork recorded in state**; a leak or failed check tears the fork down and fails closed with
    exit `6`. Ledger `fork.created` records `branch_token_sha256`, `branch_token_planted`,
    `branch_token_found_in_fork`, `branch_token_found_in_original`, `original_checked`,
    `siblings_checked`, `siblings_with_token`, `branch_token_unique`, `branch_check_ms`.
  - `marker_check`: optional `--pre-token` / `--post-token` witness scan on any dump (existing
    provenance behavior unchanged; witness failure exits `5`).
- `src/state.rs`: additive `serde(default)` fields on `PointRecord`, `ForkRecord`,
  `AcquisitionRecord`, plus `State.proofs` / `ProofRecord`.
- `scripts/lab-rel.sh`: matched-baseline lab runner (N=20 fork-from-point vs N=20 cold create
  without `--point`, same host/scenario, in-guest app probe) writing
  `results/boxd/fork_vs_cold.csv`, plus a `--mode c1` point-proof loop (`results/boxd/rel/point_proof.csv`).
  Dry-run friendly (`--dry-run` prints the plan and exits 0 without touching anything), idempotent
  (re-run with the same `CASE` reuses key/ledger/point; fresh run directory; CSV replaced
  atomically only after all trials complete), failures kept in the CSV/raw files.

## 2. CLI reference

### `twin point-proof`

```bash
twin point-proof --point <pnt> --network <fresh-net> --case <dir> \
  --ledger <ledger.jsonl> --key <case.key> [--allow-cold-fallback] \
  [--state <state.json>] [--vx <vx>] [--transport auto|vx|ssh] \
  [--ssh-key <key>] [--ssh-user twin] [--actor twin-cli] [--json]
```

- `--network` must be a **freshly created** network name; an existing network/id is refused
  (exit 2). The proof fork always uses `--egress eth0=none`, no public port, and is torn down
  before the stage returns.
- `--state` defaults like other stages: `twin-state.json` or `$TWIN_STATE`; the capture-time marker,
  `boot_id` and `uptime_s` come from the point/machine records written by `twin capture`.
- Exit codes: `0` memory resumed (or cold fallback explicitly authorised); `6` cold fallback
  without authorisation, wrong/missing marker, proof failure, or teardown failure; `2` usage/IO
  (missing point/state/marker, existing network, vx/guest failure).
- Outputs: `point.proof` ledger entry, `<case>/proof.json` (payload + ledger info), `state.json`
  `proofs.<point>` record.

### `twin fork`

- New `--allow-cold-fallback` (default off): with a ledger, `twin fork` refuses (exit `6`, before
  creating any resource) when the ledger has no valid `point.proof` for the point and the flag is
  off; with the flag it proceeds and records `cold_fallback_authorized=true` in `fork.created`.
- `twin fork` also records the branch-token uniqueness fields (§1.2) and the point-proof status.

### `twin incident`

- New `--allow-cold-fallback` (default off). The proof runs automatically after `capture` and
  before `fork`/`acquire`; a refusal (exit `6`) stops the incident before any acquisition entry.
- A normal incident now seals **9 entries**: `case.open`, `point.captured`, `point.proof`,
  `fork.created`, `acquisition`, `analysis`, `replay`, `containment`, `remediation`. Existing
  docs (`docs/claims.md` C21, `docs/architecture.md`) still say 8 entries; the lab thread should
  update that wording only after the lab run produces fresh evidence.

### `twin marker-check`

- Existing provenance check unchanged; optional `--pre-token <TWINPRE_...>` and
  `--post-token <TWINPOST_...>` add the witness scan fields and make the exit code `5` when the
  point-in-time boundary fails.

## 3. Ledger payload schemas (additive)

### `point.proof`

Required fields: `point_id`, `of_machine`, `proof_fork_id`, `memory_resumed`, `marker_present`,
`marker_sha256`, `marker_file`, `marker_process`, `boot_id`, `point_boot_id`, `boot_id_matches`,
`uptime_s`, `point_uptime_s`, `uptime_ok`, `cold_fallback`, `cold_fallback_authorized`,
`allow_cold_fallback`, `failure_reason`, `fork_ms`, `disk_copy_ms`, `guest_ready_ms`, `proof_ms`,
`ms`, `network_id`, `network_name`, `network_fresh` (always `true`), `network_members`,
`public_port_count` (always `0`), `egress` (always `"eth0=none"`), `disk_copy_ids`,
`proof_fork_removed`, `disk_copies_removed`, `network_removed`, `guest_transport`, `proven_at`.
`marker_sha256` is SHA-256 of the capture-time marker token bytes. All values are integers,
strings, booleans or objects (no floats; TCJ-compatible).

### `point.captured` additions

`pre_marker_sha256`, `post_marker_sha256`, `post_marker_written_at`, `pre_marker_planted`,
`pre_marker_pid`, `pre_marker_file`, `post_marker_planted`, `post_marker_pid`, `post_marker_file`,
`boot_id`, `uptime_s`.

### `fork.created` additions

`point_proof_checked`, `point_proof_ok`, `point_proof_memory_resumed`,
`cold_fallback_authorized`, `allow_cold_fallback`, `branch_token_sha256`,
`branch_token_planted`, `branch_token_found_in_fork`, `branch_token_found_in_original`,
`original_checked`, `siblings_checked`, `siblings_with_token`, `branch_token_unique`,
`branch_check_ms`.

### `acquisition` additions

`pre_marker_sha256`, `post_marker_sha256`, `post_marker_written_at`, `pre_marker_occurrences`,
`post_marker_occurrences`, `pre_marker_ok`, `post_marker_absent`, `point_in_time_ok`.

### `provenance.refused` additions

`pre_marker_ok`, `post_marker_absent`, `point_in_time_ok`, `pre_marker_occurrences`,
`post_marker_occurrences`; reasons extended with `pre_marker_absent`, `post_marker_present`,
`witness_pre_marker_missing_in_state`, `witness_post_marker_missing_in_state`.

### `state.json` additions (all `serde(default)`, old state files still load)

- `PointRecord`: `pre_marker_token`, `post_marker_token`, `pre_marker_sha256`,
  `post_marker_sha256`, `post_marker_written_at`, `boot_id`, `uptime_s`.
- `ForkRecord`: `point_proof_ok`, `cold_fallback_authorized`, `branch_token_sha256`,
  `branch_token_unique`.
- `AcquisitionRecord`: `pre_marker_ok`, `post_marker_absent`, `point_in_time_ok`.
- `State.proofs` → `ProofRecord { point_id, proof_fork_id, memory_resumed, cold_fallback,
  cold_fallback_authorized, marker_sha256, boot_id, fork_ms, proven_at }`.

## 4. Invariants and enforcement

1. No `acquisition` or `analysis` entry is sealed unless the ledger has a prior `point.proof` with
   `memory_resumed=true` or `cold_fallback_authorized=true` (or a `fork.created` for the point
   recording `cold_fallback_authorized=true`). Enforced in `Seal::append` (defense in depth), early
   in `acquire`, early in `analyze`, and in `twin incident` (proof runs before fork/acquire and its
   exit code stops the run).
2. The proof fork is always on a freshly created network, `--egress eth0=none`, no public port;
   the original machine is never touched (only read-only guest probes: boot_id, uptime, tmpfs file
   hashes, `/proc` argv/environ hashes). The proof fork, disk copies and network are removed before
   the proof entry/exit; teardown failure returns exit `6`.
3. `pre` marker is planted before capture in memory only (tmpfs + process); `post` marker is planted
   only after the capture RPC and `point wait` return, and before pin or any fork; neither touches
   disk. Witness tokens live in `state.json`; the ledger records their SHA-256s and written-at.
4. Acquisition scans the same dump bytes that are hashed into the ledger; `point_in_time_ok`
   gates sealing (`pre` present, `post` absent, tokens known) and failures seal
   `provenance.refused`, not `acquisition`.
5. A fork is never accepted unless its branch token is found in the fork and absent on the original
   and on every running sibling recorded in state; the scan script carries only the token hash.
6. `--allow-cold-fallback` is never a default and is loud: recorded in the ledger
   (`cold_fallback_authorized=true`, `memory_resumed=false`), in `proof.json`, and in the incident
   `summary.md` caveat.

## 5. Local verification already run (device-only, $0)

- `cargo fmt --all -- --check`
- `cargo clippy --offline --all-targets --all-features -- -D warnings`
- `cargo test --offline --all-targets` → **109 passed** (60 lib unit tests including 7 marker +
  6 stages point-proof/gate + 1 incident render; 5 ledger_roundtrip; 2 merkle_vectors; 9 rel
  integration tests; 33 tamper)
- `./scripts/demo.sh` → 19 passed, 0 failed
- `python3 scripts/check_claims.py` → OK (11 docs + 313 video strings)
- `bash -n scripts/lab-rel.sh` and `./scripts/lab-rel.sh --dry-run` → exit 0, no files written

Local tests cover (with a fake `vx` CLI in `tests/rel.rs`): resumed proof exit 0 + `proof.json` +
ledger schema/TCJ hash + cleanup calls + no AVML; cold fallback exit 6 without flag and no
acquisition entry; cold fallback exit 0 with flag and `cold_fallback_authorized=true`; wrong marker
exit 6 even with flag (`marker_mismatch`, `cold_fallback=false`); existing network refused (exit 2)
and public-port proof fork torn down (exit 6); fork refused without proof and allowed with
`--allow-cold-fallback`; branch token leak to original tears the fork down (exit 6); acquisition
witness pass (pre present, post absent, `point_in_time_ok=true`) and refusals for post present and
wrong-machine pre marker (exit 5, `provenance.refused`, no acquisition entry); `marker-check`
witness pass / post-present / mutated-byte / wrong-machine controls; synthetic-dump scan tests in
`src/marker.rs`; pure proof-decision and sealing-gate tests in `src/stages.rs`.

## 6. Lab runbook (for the later lab thread; do not run while a machine is busy)

### 6.1 Preconditions (both labs)

- Host: `twin-a` (OCI `dvwa-beacon` victim + mock C2) or `twin-b` (EFI Debian 13 victim + mock C2),
  stock virtax 0.1.26, single node. Record `uname -a`, `vx --version`, `vx cluster version`, host
  and 60 s CPU steal (inconclusive if steal > 1%).
- Scenario: controlled benign `dvwa-beacon` only; never real malware/C2.
- Baseline before each lab: `twin incident --scenario dvwa-beacon --case ~/cases/lab-<id>-base
  --replay-runs 1` must PASS (now a 9-entry ledger with `point.proof`, anchored verify, tamper and
  truncation detected, cleanup back to 2 base machines / 0 points / 1 network / 6 disks). If the
  baseline fails, the lab is **inconclusive** (environment), not a pass/fail of the technique.
- Build: `cargo build --release` (binary `target/release/twin`), `jq`, `vx` on PATH, env
  `VIRTAX_API` / `VIRTAX_API_KEY` (key read from `~/.virtax-api-key` or env; never print it).
- Evidence: raw output under `results/boxd/rel/run-<UTC timestamp>/` and CSVs
  `results/boxd/rel/point_proof.csv` / `results/boxd/fork_vs_cold.csv`; keep failures, never
  delete failed trials; record host, steal, date, N, pass/fail counts and artifact sha256s.
- Never use `--allow-cold-fallback` for a pass gate; it is only for the labelled negative control.

### 6.2 LAB-C1 — point restore proof (N=10 proofs + 1 incident; twin-a OCI primary)

Setup (capture once, proof 10x):

```bash
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API=...; export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
VX="$HOME/bin/vx"; TWIN="$HOME/twin/target/release/twin"
CASE="$HOME/cases/lab-c1"; mkdir -p "$CASE"
"$TWIN" keygen --out "$CASE/case"
"$TWIN" ledger init --ledger "$CASE/ledger.jsonl" --case lab-c1 --key "$CASE/case.key" \
  --payload '{"scenario":"dvwa-beacon","lab":"LAB-C1"}'
"$TWIN" capture --machine p1-victim --name lab-c1-point --ledger "$CASE/ledger.jsonl" \
  --key "$CASE/case.key" --state "$CASE/state.json" --vx "$VX" --json > "$CASE/capture.json"
POINT="$(jq -r .point_id "$CASE/capture.json")"; echo "$POINT" > "$CASE/point"
```

Option A (single run):

```bash
"$TWIN" point-proof --point "$POINT" --network lab-c1-proof-1 --case "$CASE/trial-01" \
  --ledger "$CASE/ledger.jsonl" --key "$CASE/case.key" --state "$CASE/state.json" \
  --vx "$VX" --json > "$CASE/trial-01/proof.json"
echo "rc=$?"
```

Option B (scripted N=10, reuses the same point; `--mode c1`):

```bash
CASE="$HOME/cases/lab-c1" POINT="$POINT" ./scripts/lab-rel.sh --mode c1 --n 10
# -> results/boxd/rel/point_proof.csv (trial,rc,memory_resumed,cold_fallback,cold_fallback_authorized,
#    marker_sha256,boot_id,fork_ms,proof_fork_removed,disk_copies_removed,network_removed,ok)
# -> results/boxd/rel/run-<TS>/proof-N.json + proof-N.proof.json + run.log
```

After the proofs, check leftovers (must be 0 proof forks / 0 proof disk copies / 0 fresh proof
networks beyond the base 1 network and 0 points):

```bash
"$VX" machine list --json | jq '.machines | length'
"$VX" point list --json | jq '.points | length'
"$VX" network list --json | jq '.networks | length'
"$VX" disk list --json | jq '.disks | length' 2>/dev/null || true
```

Then confirm integration:

```bash
"$TWIN" incident --scenario dvwa-beacon --case "$HOME/cases/lab-c1-inc" --replay-runs 1
# must PASS with a 9-entry ledger (case.open, point.captured, point.proof, fork.created,
# acquisition, analysis, replay, containment, remediation), anchored verify, cleanup counts
# back to baseline; stage-point_proof.json and proof.json exist in the case dir.
```

**Pass gates (N=10 proofs + 1 incident):** 10/10 `memory_resumed=true`; 10/10
`marker_sha256` equals the capture-time marker hash; 10/10 `boot_id` matches the point's
capture-time `boot_id` and `uptime_ok=true`; 10/10 proof fork/disk/network cleanup flags true and
0 leftover resources; ledger verifies anchored; incident PASS with 9 entries and cleanup exact.
**Fail:** any proof false-negative on a valid point, any leftover resource, any incident failure
attributable to the new stage. **Inconclusive:** host/steal anomaly (steal > 1%) or baseline
incident fails for unrelated reasons.

**Negative controls (C1):**

- (a) Cold fallback refusal/authorization: on stock virtax 0.1.26 there may be no way to force a
  valid point to cold-boot; if a stopped-machine point or CPU-incompatible fixture is available,
  run `twin point-proof` on it without the flag (expect exit 6, `memory_resumed=false`,
  `cold_fallback=true`, `cold_fallback_authorized=false`, no acquisition entry) and with
  `--allow-cold-fallback` (expect exit 0, `cold_fallback_authorized=true`, `memory_resumed=false`).
  If no live cold boot can be forced, record that the branch is covered by the unit/integration
  mock-fork tests (`tests/rel.rs`, `src/stages.rs` tests) and mark the live negative control
  inconclusive (do not claim a live cold-boot refusal).
- (b) Wrong marker: copy `state.json` to `state-bad-marker.json`, replace the point/machine
  `TWINPROV_...` token with another valid token (e.g. `TWINPROV_0123456789abcdef0123456789abcdef`),
  copy the ledger to a negative-control ledger, and run
  `twin point-proof ... --state state-bad-marker.json --ledger neg-ledger.jsonl --case neg-wrong-marker`
  (with and without `--allow-cold-fallback`): expect exit 6, `memory_resumed=false`,
  `cold_fallback=false`, `failure_reason=marker_mismatch`, no acquisition entry.
- (c) Proof fork on the original/existing network: pass `--network <existing-net-id-or-name>`:
  expect exit 2 (`requires a freshly created network`), no proof fork created, no leftover
  resources. (`--egress` is hard-coded `eth0=none` in the proof path.)

### 6.3 LAB-D2 — witness markers (N=20 acquisitions) + matched baseline (N=20 fork vs N=20 cold)

Witness-marker acquisition trials (N=20 capture→point-proof→fork→acquire→scan; twin-a OCI):

```bash
CASE="$HOME/cases/lab-d2"; mkdir -p "$CASE"
"$TWIN" keygen --out "$CASE/case"
"$TWIN" ledger init --ledger "$CASE/ledger.jsonl" --case lab-d2 --key "$CASE/case.key" \
  --payload '{"scenario":"dvwa-beacon","lab":"LAB-D2"}'
for i in $(seq 1 20); do
  T="$CASE/trial-$(printf %02d "$i")"; mkdir -p "$T/out"
  "$TWIN" capture --machine p1-victim --name "lab-d2-$i" --ledger "$CASE/ledger.jsonl" \
    --key "$CASE/case.key" --state "$CASE/state.json" --vx "$VX" --json > "$T/capture.json"
  P="$(jq -r .point_id "$T/capture.json")"
  "$TWIN" point-proof --point "$P" --network "lab-d2-proof-$i" --case "$T" \
    --ledger "$CASE/ledger.jsonl" --key "$CASE/case.key" --state "$CASE/state.json" \
    --vx "$VX" --json > "$T/proof.json"
  "$TWIN" fork --point "$P" --name "lab-d2-acq-$i" --network "lab-d2-iso-$i" --egress eth0=none \
    --state "$CASE/state.json" --ledger "$CASE/ledger.jsonl" --key "$CASE/case.key" \
    --vx "$VX" --json > "$T/fork.json"
  F="$(jq -r .twin_id "$T/fork.json")"
  if "$TWIN" acquire --fork "$F" --tool auto --out "$T/out" --state "$CASE/state.json" \
       --ledger "$CASE/ledger.jsonl" --key "$CASE/case.key" --vx "$VX" --json \
       > "$T/acquire.json" 2> "$T/acquire.err"; then ARC=0; else ARC=$?; fi
  echo "$i acquire_rc=$ARC $(jq -c '{pre_marker_ok,post_marker_absent,point_in_time_ok}' "$T/acquire.json") branch_unique=$(jq -r .branch_token_unique "$T/fork.json")"
  # cleanup per trial (point removed at trial end; re-capture a base point below for the matched arm):
  "$VX" machine stop "$F" >/dev/null 2>&1 || true
  "$VX" machine wait "$F" stopped >/dev/null 2>&1 || true
  "$VX" machine remove "$F" >/dev/null 2>&1 || true
  jq -r '.disk_copy_ids[]' "$T/fork.json" | while read -r d; do "$VX" disk remove "$d" >/dev/null 2>&1 || true; done
  jq -r '.network_id' "$T/fork.json" | while read -r n; do "$VX" network remove "$n" >/dev/null 2>&1 || true; done
  "$VX" point remove "$P" >/dev/null 2>&1 || true
done
```

Matched baseline (N=20 fork-from-point vs N=20 cold create without `--point`, same host/scenario;
pairs fork and cold per trial, same boot disk copy, fresh network, egress none, in-guest app
probe). Capture and prove one base point in the same case/ledger first (the fork gate requires a
valid `point.proof` in the case ledger), then run the matched script:

```bash
"$TWIN" capture --machine p1-victim --name lab-d2-base --ledger "$CASE/ledger.jsonl" \
  --key "$CASE/case.key" --state "$CASE/state.json" --vx "$VX" --json > "$CASE/base-capture.json"
POINT="$(jq -r .point_id "$CASE/base-capture.json")"
"$TWIN" point-proof --point "$POINT" --network lab-d2-base-proof --case "$CASE" \
  --ledger "$CASE/ledger.jsonl" --key "$CASE/case.key" --state "$CASE/state.json" \
  --vx "$VX" --json > "$CASE/base-proof.json"
CASE="$HOME/cases/lab-d2" POINT="$POINT" \
  ./scripts/lab-rel.sh --mode matched --n 20
# -> results/boxd/fork_vs_cold.csv  (header: trial,mode,ready_ms,app_http_ms,ok; 40 rows)
# -> results/boxd/rel/run-<TS>/run.log, point.json, fork-N.json, cold-N.json,
#    fork-N.err, cold-N.err, fork_vs_cold_summary.json
# (lab-rel.sh reuses CASE's key/ledger/state and the proven POINT; fork arm runs with the
#  proof gate satisfied; cold arm creates from the same boot disk with no --point.)
```

If cold-create guest readiness hits the timeout (`COLD_READY_TIMEOUT_S`, default 120 s), re-run
that arm with a larger timeout (e.g. `COLD_READY_TIMEOUT_S=240`) and record both attempts; mark
the arm inconclusive if readiness cannot be observed.

**Pass gates (N=20 each):** 20/20 acquisitions `pre_marker_ok=true`, 20/20
`post_marker_absent=true`, 20/20 `point_in_time_ok=true`, 20/20 `branch_token_unique=true` and
0 false positives across all other markers; 20/20 fork trials `ok=true` and 20/20 cold-create
trials `ok=true` (HTTP 200 app probe); baseline incident unaffected; cleanup exact. Report
median/p95/worst for `ready_ms` and `app_http_ms` per arm from `fork_vs_cold_summary.json` without
rounding away failures. Report the cold arm as a **boot-time baseline only** (cold restore has
different app state; never present it as a service-level "N× faster" comparison).

**Fail:** any witness check wrong (`pre` absent, `post` present, wrong-machine marker accepted),
any ledger entry missing the fields in §3, any fork/cold trial failure kept as failed, any
leftover resource. **Inconclusive:** cold-create probe times out due to guest boot readiness >
threshold (re-run with fixed timeout and record both), host/steal anomaly, or baseline incident
fails for unrelated reasons.

**Negative controls (D2):**

- (a) Post marker present in the fork/dump: copy `state.json` to `state-post-present.json`, set the
  point's `post_marker_token` to a fresh `TWINPOST_<64 hex>` and `post_marker_sha256` to its
  SHA-256, plant that token in the acquisition fork's memory only
  (`vx machine exec "$F" -- bash -c "echo '$POST' > /dev/shm/twin-witness-post-$POST; env TWINWITNESS_TOKEN='$POST' nohup sleep 600 >/dev/null 2>&1 &"`),
  then run `twin acquire ... --state state-post-present.json` (fresh ledger/point.proof): expect
  exit 5, `post_marker_absent=false`, `point_in_time_ok=false`, reason `post_marker_present`,
  a `provenance.refused` entry, and no `acquisition` entry.
- (b) Wrong machine / mock-C2 dump: run `twin marker-check --dump <mock-c2-dump> --state state.json
  --machine <mock-c2-id> --json` → exit 5 (existing control, keep).
- (c) Mutate one byte of the pre marker in a copy of the dump:
  `cp "$T/out/mem.lime" "$T/out/mem-mutated.lime"`, flip one hex character of the pre-marker token
  occurrence, then
  `twin marker-check --dump "$T/out/mem-mutated.lime" --state "$CASE/state.json" --machine p1-victim --pre-token "$PRE" --post-token "$POST" --json`
  → exit 5, `pre_marker_ok=false`, `point_in_time_ok=false`. (`$PRE`/`$POST` from
  `jq -r '.points[].pre_marker_token' "$CASE/state.json"` etc.) The synthetic wrong-machine dump
  case is also covered in `src/marker.rs` unit tests.

### 6.4 Artifacts to commit after the lab run

- `results/boxd/fork_vs_cold.csv` (matched baseline, 40 rows)
- `results/boxd/rel/point_proof.csv` (LAB-C1 N=10 rows)
- `results/boxd/rel/run-<TS>/` raw per-trial JSON/err, `run.log`, `fork_vs_cold_summary.json`
- case directories `~/cases/lab-c1*`, `~/cases/lab-d2*` (ledger, `proof.json`,
  `stage-point_proof.json`, `summary.json`/`summary.md` for the incident) — keep raw evidence, do
  not commit `case.key` or any credentials.
- Summary row with host, steal, date, N, pass/fail counts, median/p95/worst per arm, and artifact
  sha256s. Only after pass gates: update the registry rows (`LAB-C1`, `LAB-D2`) and
  `docs/claims.md` wording (including the 9-entry incident count) in the lab thread.

## 7. What remains untested until the lab run

- Live `vx machine create <copy> --point <pnt> --net eth0=<fresh> --egress eth0=none --wait` on
  stock virtax 0.1.26: whether fork memory actually resumes (marker tmpfs file + process
  argv/environ present via the guest channel), whether `boot_id` stays equal and `uptime` does not
  reset, proof-fork timings and teardown on OCI (`twin-a`) and EFI (`twin-b`).
- Live forced-cold-boot negative control (C1 a): may be impossible to force on stock 0.1.26; the
  branch is currently verified only with the fake-vx mock in `tests/rel.rs` and unit tests.
- Live witness markers on real guests: capture-time pre/post planting on OCI DVWA and EFI Debian,
  full-zero/AVML dump scans, 20/20 gate, post-present and mutated-marker negative controls on real
  dumps.
- Live branch-token plant/scan across the original and real sibling forks (OCI `vx exec`, EFI SSH),
  including fork latency impact and teardown on leak.
- Live matched fork-vs-cold baseline (`ready_ms`, `app_http_ms`, success rates, cold-boot readiness
  timeout on both guest kinds); no timings are claimed here.
- End-to-end `twin incident` with the new `point.proof` stage on both hosts: 9-entry ledger,
  RFC 3161 anchor, offline verify, tamper/truncation self-checks, cleanup counts, summary.md
  rows/caveat.
- No competitor-registry or `docs/claims.md` update was made (device-only scope; lab thread does
  it after the evidence exists).

## 8. Cost

$0 incremental cash cost: device-only code/tests and the later lab run on the existing `twin-a` /
`twin-b` boxd hosts with the controlled scenario.

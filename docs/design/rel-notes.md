# REL implementation notes — LAB-C1 point restore proof and LAB-D2 witness markers

Status: **device-only implementation + local tests** (2026-12-30, HOME-344 / HOME-148; REVIEW-2
findings REL-01..REL-14 fixed in the HOME-154 pass). All code and unit/integration tests below are
real and run locally (`cargo test --offline --all-targets`, 121 tests; `scripts/lab-rel.sh
--dry-run`); **no virtax machine was woken or touched and nothing here is measured on boxd yet.**
The lab run on `twin-a` (OCI) / `twin-b` (EFI) is DEFERRED to the later lab thread, with the exact
runbook in §6. No claim in `docs/claims.md` or the competitor registries was changed; the exact
integration doc edits are listed in §8.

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
    network has only the proof fork, no public port routes to it, `proof_fork_id != of_machine`,
    exactly one net device (`eth0`) with an explicit boolean `egress` field that is `false`, and
    runs a guest-side internet-egress probe (DNS `example.com`, TCP `1.1.1.1:80/443` must all fail)
    before trusting the proof. Missing `shape.devices`/`eth0`/`egress` metadata, an extra net
    device, a missing egress field, or a successful internet probe fails closed with exit `6` and
    tears the proof fork/disk copies/network down.
  - **Ledger binding (REL-05):** `point_proof` verifies the case ledger under the case key and
    requires a `point.captured` entry for the point in that ledger; state.json's marker token
    SHA-256, `boot_id`, `uptime_s` and `of_machine` must match the signed `point.captured` payload.
    The proof is refused (exit `6`, before creating any network/disk/machine) if the ledger fails
    verification, the capture entry is missing, or any binding field differs. A legacy point
    captured before this change (no `boot_id` or pre/post witness markers in state) is refused with
    a clear **re-capture** message (see §4.7).
  - **Teardown gate (REL-01):** the proof fork, disk copies and fresh network are torn down before
    sealing; teardown success is recorded in the payload as `proof_fork_removed`,
    `disk_copies_removed`, `network_removed` plus derived `teardown_ok` and `proof_ok`. If teardown
    fails, the sealed `point.proof` is **non-authorizing** (`memory_resumed=false`,
    `cold_fallback_authorized=false`, `failure_reason="teardown_failed"`, `teardown_ok=false`,
    `proof_ok=false`) and the stage exits `6`. The ledger gate independently requires all three
    teardown flags to be `true`, so a teardown-failed entry can never unlock standalone fork or
    acquire.
  - `Seal::require_point_proof` + `ledger_proof_allows` + `point_proof_status`: the ledger is
    verified under the case key before any proof entry is trusted (a tampered ledger fails closed
    with exit `6` before resources are created). `Seal::append` refuses `acquisition` / `analysis`
    entries unless the ledger holds a valid `point.proof` for the payload's non-empty `point_id`
    with `memory_resumed=true` or `cold_fallback_authorized=true`, successful teardown, and a
    matching `point.captured` binding. Only `point.proof` entries authorize (no `fork.created`
    exception). `acquire` also checks the gate early (before tool upload/acquisition) and `analyze`
    checks it early (see below).
  - **Cold-fallback authorization entry (REL-06):** `twin fork --allow-cold-fallback` without a
    valid proof now seals a `point.proof` authorization entry (`memory_resumed=false`,
    `cold_fallback=true`, `cold_fallback_authorized=true`, `proof_skipped=true`,
    `failure_reason="proof_skipped_by_flag"`, teardown flags vacuously true) before `fork.created`,
    bound to the ledger's `point.captured` entry (so a point captured in another case/ledger is
    refused). Every ledger that authorizes acquisition/analysis therefore carries a `point.proof`
    entry, matching the literal LAB-C1 invariant. The flag remains default-off and loud.
  - `fork`: new `--allow-cold-fallback` (default off). With a case ledger, a fork from a point
    without a valid proof is refused with exit `6` before creating any network/disk/machine;
    `--allow-cold-fallback` proceeds, emits the authorization `point.proof` entry and records
    `cold_fallback_authorized=true` in `fork.created`. The fork payload also records
    `point_proof_checked`, `point_proof_ok`, `point_proof_memory_resumed`. All post-create error
    paths tear the fork resources down; if sealing `point.proof`/`fork.created` or saving state
    fails, the created fork/disk copies/network are torn down and the stage fails closed.
  - `analyze` (REL-02): resolves the dump's acquisition point by canonicalised dump path
    (`fs::canonicalize`, so relative/`.`/`..`/symlinked paths match the state's `dump_path`), or by
    an explicit new `--point <pnt>` flag. When `--ledger` is given, `--state` (or `--point`) is
    mandatory and an unresolved point is refused (exit `2` for missing state/point, exit `6` when
    the state does not map the dump); `analysis` is never sealed with an empty `point_id` or with
    another point's proof.
- `src/incident.rs`: `twin incident` runs `point_proof` right after `capture` and before `fork` /
  `acquire` (fresh network `twin-proof-iso-<ts>`, case dir, same ledger/key/state/guest options),
  records `stages.point_proof` + `stage-point_proof.json`, propagates the proof exit code (`6`
  refusal stops the incident before any acquisition entry), passes the captured point explicitly to
  `analyze`, and adds a point-proof row plus a loud cold-fallback caveat to `summary.md`. New
  `--allow-cold-fallback` opt-in on `twin incident` (default off; never silently enabled).
- `src/main.rs`: new `twin point-proof` command, new `twin analyze --point`, and CLI flags.

### 1.2 LAB-D2 — pre/post-capture witness markers, point-in-time boundary, branch token

- `src/marker.rs`
  - `generate_witness_token` / `validate_witness_token` / `token_sha256`: random 32-byte tokens
    (`TWINPRE_<64 hex>`, `TWINPOST_<64 hex>`, `TWINBRANCH_<64 hex>`).
  - `plant_pre_marker`, `plant_post_marker`, `plant_branch_token` (+ `witness_plant_script`,
    `parse_witness_plant_output`): memory-only tmpfs file + process argv[0]/environment, with
    tmpfs/ramfs and readback assertions, `umask 077`/`chmod 600` on the token file; a non-tmpfs
    directory or missing readback fails closed.
  - `scan_witness_dump` / `WitnessScan`: scans a dump for the pre/post tokens (same bytes hashed
    into the acquisition entry); `pre_marker_ok`, `post_marker_absent`,
    `point_in_time_ok = pre_marker_ok && post_marker_absent`; empty tokens fail closed.
  - `branch_token_scan_script` / `scan_guest_for_token` / `parse_branch_probe`: hash-only guest
    scan for a branch token (no raw token in the scan script).
- `src/stages.rs`
  - `capture`: the capture-time provenance marker now uses the same tmpfs/ramfs fstype assertion
    and `umask 077`/`chmod 600` as the witness markers (a disk-backed `/dev/shm` or `/run` fails
    capture exit `6` before `vx machine capture`). Reads `boot_id`/`uptime_s`, plants the pre marker
    **before** `vx machine capture`, plants the post marker **after** the capture RPC and
    `vx point wait` return and **before** `vx point pin` or any fork; either plant failing closes
    the capture with exit `6`. Records `marker_sha256`, `marker_fstype`,
    `pre_marker_sha256`, `post_marker_sha256`, `post_marker_written_at` (+ pids/files/readback and
    boot identity) in `point.captured` and the raw tokens in `state.json` (`PointRecord`). The
    `point.captured` ledger payload still contains the raw provenance token (`marker_token`) and
    the marker file paths (which embed the raw pre/post tokens), plus their SHA-256s; this is
    host-side audit data only, and every guest probe/scan script carries only hashes, never raw
    tokens (REL-07, documented accurately here).
  - `acquire`: after copy-out and hashing, scans the dump for both witness markers and records
    `pre_marker_sha256`, `post_marker_sha256`, `post_marker_written_at`,
    `pre_marker_occurrences`, `post_marker_occurrences`, `pre_marker_ok`, `post_marker_absent`,
    `point_in_time_ok`. The pre-existing `marker_token` / `marker_counts` fields in the acquisition
    payload also contain the raw provenance token (host-side audit only). A failed boundary (`pre`
    absent / `post` present / witness tokens missing from state) seals `provenance.refused` with
    reason `pre_marker_absent`, `post_marker_present`,
    `witness_pre_marker_missing_in_state` or `witness_post_marker_missing_in_state` and exits `5`;
    no `acquisition` entry is written. A legacy point with no pre/post witness tokens is refused
    early (exit `6`) with a re-capture message.
  - `fork`: plants a per-fork unique branch token in the fork's memory only, verifies it is found
    in the fork, then asserts it is **absent on the original machine and on every running sibling
    fork recorded in state**. Running-sibling discovery (`vx machine list --json --phase running`)
    must succeed: a list failure or malformed response tears the fork down and fails closed with
    exit `6` (it never defaults to an empty running set). A leak or failed check also tears the
    fork down and fails closed with exit `6`. Ledger `fork.created` records `branch_token_sha256`,
    `branch_token_planted`, `branch_token_found_in_fork`, `branch_token_found_in_original`,
    `original_checked`, `siblings_checked`, `sibling_discovery_ok`, `siblings_with_token`,
    `branch_token_unique`, `branch_check_ms`.
  - `marker_check`: optional `--pre-token` / `--post-token` witness scan on any dump; both tokens
    must be passed together (only one -> usage exit `2`). Existing provenance behavior unchanged;
    witness failure exits `5`.
- `src/state.rs`: additive `serde(default)` fields on `PointRecord`, `ForkRecord`
  (`sibling_discovery_ok`), `AcquisitionRecord`, `ProofRecord` (teardown flags/`teardown_ok`/
  `proof_ok`), plus `State.proofs`. Old state files still deserialize, but **old points must be
  re-captured** (see §4.7).
- `scripts/lab-rel.sh`: matched-baseline lab runner (N=20 fork-from-point vs N=20 cold create
  without `--point`, same host/scenario, in-guest app probe) writing
  `results/boxd/fork_vs_cold.csv`, plus a `--mode c1` point-proof loop (`results/boxd/rel/point_proof.csv`).
  `run_matched` now ensures a valid `point.proof` for the selected point (runs `twin point-proof`
  once on a fresh network if the ledger has none, and fails fast if it does not succeed), so
  `--mode matched` works on a fresh `CASE` instead of failing every fork at the proof gate.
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
  (exit 2). The proof fork always uses `--egress eth0=none`, no public port, one net device, and is
  torn down before the stage returns.
- `--state` defaults like other stages: `twin-state.json` or `$TWIN_STATE`; the capture-time marker,
  `boot_id`, `uptime_s` and `of_machine` come from the point/machine records written by `twin
  capture` and must match the signed `point.captured` entry in this ledger (a point not captured in
  this ledger, or a legacy point without boot_id/witness markers, is refused; re-capture).
- The ledger is verified under the case key before any proof is attempted or trusted.
- Exit codes: `0` memory resumed (or cold fallback explicitly authorised) with successful teardown;
  `6` cold fallback without authorisation, wrong/missing marker, proof failure, isolation failure,
  ledger verification/binding failure, or teardown failure; `2` usage/IO (missing point/state/marker,
  existing network, vx/guest failure).
- Outputs: `point.proof` ledger entry (non-authorizing on teardown failure), `<case>/proof.json`
  (payload + ledger info), `state.json` `proofs.<point>` record.

### `twin fork`

- New `--allow-cold-fallback` (default off): with a ledger, `twin fork` refuses (exit `6`, before
  creating any resource) when the ledger has no valid `point.proof` for the point and the flag is
  off. With the flag and no valid proof, it seals a `point.proof` authorization entry
  (`proof_skipped=true`, `failure_reason="proof_skipped_by_flag"`, `cold_fallback_authorized=true`,
  `memory_resumed=false`) bound to the ledger's `point.captured`, then proceeds; `fork.created`
  records `cold_fallback_authorized=true`. A point without a `point.captured` entry in this ledger
  is refused even with the flag.
- `twin fork` also records the branch-token uniqueness fields (§1.2) and the point-proof status.
  Running-sibling discovery failure fails closed (exit `6`, teardown). Seal/state failures after
  resource creation tear the fork/disk copies/network down.

### `twin analyze`

- New `--point <pnt>` explicit binding. With `--ledger`, `--state` or `--point` is required; the
  acquisition point is resolved by canonicalised dump path against `state.acquisitions`, or taken
  from `--point`. An unresolved point is refused (exit `2` if neither state nor point was given,
  exit `6` if state does not map the dump); `analysis` is never sealed with an empty `point_id` or
  another point's proof.

### `twin incident`

- New `--allow-cold-fallback` (default off). The proof runs automatically after `capture` and
  before `fork`/`acquire`; a refusal (exit `6`) stops the incident before any acquisition entry.
- A normal incident now seals **9 entries**: `case.open`, `point.captured`, `point.proof`,
  `fork.created`, `acquisition`, `analysis`, `replay`, `containment`, `remediation`. Existing
  docs (`docs/claims.md` C21, `docs/architecture.md`, README/registries/video) still say 8 entries;
  the exact integration edits are in §8 (do not claim 9 entries until a measured 9-entry incident
  run exists, or qualify the 8-entry statements as historical runs).

### `twin marker-check`

- Existing provenance check unchanged; optional `--pre-token <TWINPRE_...>` and
  `--post-token <TWINPOST_...>` add the witness scan fields and make the exit code `5` when the
  point-in-time boundary fails. Both flags must be passed together (only one -> usage exit `2`).

## 3. Ledger payload schemas (additive)

### `point.proof`

Required fields: `point_id`, `of_machine`, `proof_fork_id`, `memory_resumed`, `marker_present`,
`marker_sha256`, `marker_file`, `marker_process`, `boot_id`, `point_boot_id`, `boot_id_matches`,
`uptime_s`, `point_uptime_s`, `uptime_ok`, `cold_fallback`, `cold_fallback_authorized`,
`allow_cold_fallback`, `failure_reason`, `proof_skipped`, `proof_ok`, `teardown_ok`, `fork_ms`,
`disk_copy_ms`, `guest_ready_ms`, `proof_ms`, `ms`, `network_id`, `network_name`, `network_fresh`
(always `true` for real proofs), `network_members`, `public_port_count` (always `0`), `egress`
(always `"eth0=none"`), `egress_probe_ok`, `isolation_checks`, `disk_copy_ids`,
`proof_fork_removed`, `disk_copies_removed`, `network_removed`, `guest_transport`, `proven_at`.
`marker_sha256` is SHA-256 of the capture-time marker token bytes. A proof authorizes the gate only
when `memory_resumed=true` or `cold_fallback_authorized=true`, all three teardown flags are `true`,
and `marker_sha256`/`point_boot_id`/`of_machine` match the ledger's `point.captured` entry. A
`fork --allow-cold-fallback` skipped-proof authorization entry has `proof_skipped=true`,
`failure_reason="proof_skipped_by_flag"`, `memory_resumed=false`, `cold_fallback=true`,
`cold_fallback_authorized=true`, empty `proof_fork_id`/`network_id`, and vacuously true teardown
flags. All values are integers, strings, booleans or objects (no floats; TCJ-compatible).

### `point.captured` additions

`marker_sha256`, `marker_fstype`, `pre_marker_sha256`, `post_marker_sha256`,
`post_marker_written_at`, `pre_marker_planted`, `pre_marker_pid`, `pre_marker_file`,
`post_marker_planted`, `post_marker_pid`, `post_marker_file`, `boot_id`, `uptime_s`. The payload
also retains the raw `marker_token` and marker file paths (which embed the raw pre/post tokens) for
host-side audit; guest probes/scans carry only SHA-256 hashes.

### `fork.created` additions

`point_proof_checked`, `point_proof_ok`, `point_proof_memory_resumed`,
`cold_fallback_authorized`, `allow_cold_fallback`, `branch_token_sha256`,
`branch_token_planted`, `branch_token_found_in_fork`, `branch_token_found_in_original`,
`original_checked`, `siblings_checked`, `sibling_discovery_ok`, `siblings_with_token`,
`branch_token_unique`, `branch_check_ms`.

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
  `branch_token_unique`, `sibling_discovery_ok`.
- `AcquisitionRecord`: `pre_marker_ok`, `post_marker_absent`, `point_in_time_ok`.
- `State.proofs` → `ProofRecord { point_id, proof_fork_id, memory_resumed, cold_fallback,
  cold_fallback_authorized, marker_sha256, boot_id, fork_ms, proven_at, proof_fork_removed,
  disk_copies_removed, network_removed, teardown_ok, proof_ok }`.

## 4. Invariants and enforcement

1. No `acquisition` or `analysis` entry is sealed unless the ledger verifies under the case key and
   has a prior `point.proof` entry for the payload's non-empty `point_id` with
   `memory_resumed=true` or `cold_fallback_authorized=true`, successful teardown, and matching
   `point.captured` binding (marker SHA-256, `boot_id`, `of_machine`). Only `point.proof` entries
   authorize; `fork --allow-cold-fallback` without a proof emits such a `point.proof` entry
   (`proof_skipped_by_flag`). Enforced in `Seal::append` (defense in depth), early in `acquire`,
   early in `analyze`, and in `twin incident` (proof runs before fork/acquire and its exit code
   stops the run).
2. The proof fork is always on a freshly created network with exactly one net device (`eth0`,
   explicit boolean egress), `--egress eth0=none`, no public port, and `proof_fork_id !=
   of_machine`; the proof stage runs a guest-side DNS/TCP internet-egress probe on the proof fork
   (must fail) and fails closed on missing `shape.devices`/`eth0`/`egress` metadata. The proof
   probes run **on the proof fork**, never on the original machine (only read-only guest probes:
   boot_id, uptime, tmpfs file hashes, `/proc` argv/environ hashes). The proof fork, disk copies and
   network are torn down before sealing; teardown success is recorded and required by the gate,
   and teardown failure seals a non-authorizing entry and exits `6`.
3. `pre` marker is planted before capture in memory only (tmpfs/ramfs fstype asserted + process,
   `umask 077`/`chmod 600`); `post` marker is planted only after the capture RPC and `point wait`
   return, and before pin or any fork; neither touches disk. The capture-time provenance marker also
   asserts tmpfs/ramfs and `chmod 600`. Witness tokens live in `state.json`; the ledger records
   their SHA-256s and written-at, and its `point.captured` payload also contains the raw tokens via
   `marker_token`/marker file paths (host-side audit only; the `acquisition` payload likewise
   retains the pre-existing raw `marker_token`/`marker_counts` fields; probe/scan scripts carry
   only hashes).
4. Acquisition scans the same dump bytes that are hashed into the ledger; `point_in_time_ok`
   gates sealing (`pre` present, `post` absent, tokens known) and failures seal
   `provenance.refused`, not `acquisition`.
5. A fork is never accepted unless its branch token is found in the fork and absent on the original
   and on every running sibling recorded in state; running-sibling discovery must succeed (list
   failure fails closed with exit `6`, teardown). The scan script carries only the token hash.
6. `--allow-cold-fallback` is never a default and is loud: recorded in the ledger
   (`cold_fallback_authorized=true`, `memory_resumed=false`; for skipped proof also
   `proof_skipped=true`, `failure_reason="proof_skipped_by_flag"`), in `proof.json`, and in the
   incident `summary.md` caveat.
7. **Threat-model boundary:** the proof is sound against virtax accidental cold boots and honest
   guests (the guest-side probe trusts the guest kernel, `/proc`, and guest binaries `bash`, `cat`,
   `awk`, `sha256sum`, `tr`, `stat`). It is **not tamper-resistant against a compromised/adversarial
   guest** that can forge `boot_id`, `/proc/uptime`, or marker output, or tamper with guest
   binaries. Guest exec/audit logging may record the plant scripts (which contain the raw tokens
   by design) and the probe/scan scripts (which contain only token hashes); whether the guest agent
   or audit logs persist these exec scripts to the point disk is unverified until the lab run.
   Live virtax resume/teardown behaviour remains the lab gate (§7).
8. **Legacy state:** state files from before LAB-D2 still deserialize, but points captured before
   this change have no `boot_id` and no pre/post witness markers. They cannot be proven or acquired
   and must be **re-captured** with `twin capture`; `point-proof` and `acquire` refuse them early
   with an explicit re-capture message (exit `6`). `--allow-cold-fallback` does not waive missing
   witness markers (the dump point-in-time boundary would still be unverifiable).

## 5. Local verification already run (device-only, $0)

- `cargo fmt --all -- --check`
- `cargo clippy --offline --all-targets --all-features -- -D warnings`
- `cargo test --offline --all-targets` → **121 passed** (62 lib unit tests: 46 base + 6 new marker
  + 8 new stages point-proof/gate/teardown + 2 new incident render/stage_or_fail; 5
  ledger_roundtrip; 2 merkle_vectors; 19 rel integration tests; 33 tamper)
- `./scripts/demo.sh` → 19 passed, 0 failed
- `python3 scripts/check_claims.py` → OK (11 docs + 313 video strings)
- `bash -n scripts/lab-rel.sh` and `./scripts/lab-rel.sh --dry-run` → exit 0, no files written

Local tests cover (with a fake `vx` CLI in `tests/rel.rs`): resumed proof exit 0 + `proof.json` +
ledger schema/TCJ hash + cleanup calls + no AVML; cold fallback exit 6 without flag and no
acquisition entry; cold fallback exit 0 with flag and `cold_fallback_authorized=true`; wrong marker
exit 6 even with flag (`marker_mismatch`, `cold_fallback=false`); existing network refused (exit 2)
and public-port proof fork torn down (exit 6); **teardown failure** (machine remove fails) ->
exit 6, non-authorizing `point.proof` (`memory_resumed=false`, `teardown_ok=false`,
`failure_reason=teardown_failed`), and subsequent standalone fork/acquire refused; **ledger
binding/trust**: missing `point.captured`, marker/boot_id mismatch, tampered ledger refused before
resource creation, ledger tampered between gate and `fork.created` -> seal failure tears down
fork/disk/network; **isolation fail-closed**: missing devices/egress, extra net device, egress all,
successful egress probe, proof_fork_id == original, extra network member, probe failure all tear
down and seal no proof; **fork gate**: refused without proof and allowed with
`--allow-cold-fallback` (emits `point.proof` `proof_skipped_by_flag` entry bound to
`point.captured`), wrong-point proof refused on fork/acquire, missing `point.captured` refused even
with the flag; branch token leak to original and to a running sibling tears the fork down (exit 6);
**machine-list failure** for sibling discovery tears down (exit 6) and sibling-clean run records
`sibling_discovery_ok=true`; acquisition witness pass (pre present, post absent,
`point_in_time_ok=true`) and refusals for post present and wrong-machine pre marker (exit 5,
`provenance.refused`, no acquisition entry); **capture order** (provenance -> boot identity -> pre
marker -> capture -> point wait -> post marker -> pin) and non-tmpfs provenance marker refusal;
**analyze CLI gate** (wrong point, relative path canonicalised, missing state, explicit `--point`
override, matching proof passes gate); `marker-check` witness pass / post-present / mutated-byte /
wrong-machine controls / both-tokens-required usage refusal; **legacy state** re-capture refusal;
synthetic-dump scan tests in `src/marker.rs`; pure proof-decision, gate teardown/binding, and
`stage_or_fail` exit propagation tests in `src/stages.rs` / `src/incident.rs`.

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
- Legacy points captured before the LAB-D2 change have no boot_id/witness markers; re-capture
  instead of reusing old state.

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

Option A (single run; the stage writes `$CASE/trial-01/proof.json` itself, so create the trial
directory first and do not redirect stdout onto `proof.json`):

```bash
mkdir -p "$CASE/trial-01"
"$TWIN" point-proof --point "$POINT" --network lab-c1-proof-1 --case "$CASE/trial-01" \
  --ledger "$CASE/ledger.jsonl" --key "$CASE/case.key" --state "$CASE/state.json" \
  --vx "$VX" --json > "$CASE/trial-01/proof.stdout.json"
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
  (with and without `--allow-cold-fallback`): expect exit 6 (marker hash mismatch against the
  ledger `point.captured`), `memory_resumed=false`, no acquisition entry. (To exercise
  `failure_reason=marker_mismatch` after a matching capture, use the fake-vx tests or a state whose
  capture entry matches the marker but whose fork memory lost it.)
- (c) Proof fork on the original/existing network: pass `--network <existing-net-id-or-name>`:
  expect exit 2 (`requires a freshly created network`), no proof fork created, no leftover
  resources. (`--egress` is hard-coded `eth0=none` in the proof path.)
- (d) Teardown failure: not forceable on stock vx without fault injection; covered by the fake-vx
  test (`FAKE_VX_FAIL_REMOVE=1` -> exit 6, non-authorizing `point.proof`, subsequent fork/acquire
  refused). Record as mock-covered, not live.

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
    --vx "$VX" --json > "$T/proof.stdout.json"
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
probe). `scripts/lab-rel.sh --mode matched` captures a point once if `POINT` is unset and now runs
`twin point-proof` once itself when the ledger has no valid `point.proof` (fail-fast on refusal),
so a fresh `CASE` works without manual pre-proofing; capture and prove one base point in the same
case/ledger first if you want to reuse an existing point:

```bash
"$TWIN" capture --machine p1-victim --name lab-d2-base --ledger "$CASE/ledger.jsonl" \
  --key "$CASE/case.key" --state "$CASE/state.json" --vx "$VX" --json > "$CASE/base-capture.json"
POINT="$(jq -r .point_id "$CASE/base-capture.json")"
"$TWIN" point-proof --point "$POINT" --network lab-d2-base-proof --case "$CASE" \
  --ledger "$CASE/ledger.jsonl" --key "$CASE/case.key" --state "$CASE/state.json" \
  --vx "$VX" --json > "$CASE/base-proof.stdout.json"
CASE="$HOME/cases/lab-d2" POINT="$POINT" \
  ./scripts/lab-rel.sh --mode matched --n 20
# -> results/boxd/fork_vs_cold.csv  (header: trial,mode,ready_ms,app_http_ms,ok; 40 rows)
# -> results/boxd/rel/run-<TS>/run.log, point.json, fork-N.json, cold-N.json,
#    fork-N.err, cold-N.err, fork_vs_cold_summary.json
# (lab-rel.sh reuses CASE's key/ledger/state and the proven POINT; if the ledger has no valid
#  point.proof it runs point-proof once before the trials; cold arm creates from the same boot
#  disk with no --point.)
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
- Live witness markers on real guests: capture-time provenance/pre/post planting on OCI DVWA and
  EFI Debian (including tmpfs/ramfs `stat -f -c %T` behaviour and `chmod 600`), full-zero/AVML dump
  scans, 20/20 gate, post-present and mutated-marker negative controls on real dumps.
- Live branch-token plant/scan across the original and real sibling forks (OCI `vx exec`, EFI SSH),
  `vx machine list --phase running` discovery behaviour, fork latency impact and teardown on leak.
- Live proof-fork guest egress probes (DNS/TCP must fail with `--egress eth0=none`) on both guest
  kinds; `shape.devices`/`eth0`/`egress` metadata shape on live `vx machine get`.
- Live matched fork-vs-cold baseline (`ready_ms`, `app_http_ms`, success rates, cold-boot readiness
  timeout on both guest kinds); no timings are claimed here.
- End-to-end `twin incident` with the new `point.proof` stage on both hosts: 9-entry ledger,
  RFC 3161 anchor, offline verify, tamper/truncation self-checks, cleanup counts, summary.md
  rows/caveat.
- Guest-side probe trust boundary (§4.7): a compromised guest can forge `/proc`/binary output; no
  claim of tamper resistance against an adversarial guest is made. Whether guest agent/audit
  logging writes the exec plant scripts (which contain the raw tokens) to guest disk is
  unverified; probe/scan scripts contain only token hashes.
- No competitor-registry or `docs/claims.md` update was made (device-only scope; lab thread does
  it after the evidence exists; see §8 for the exact edits integration must make on merge).

## 8. Integration docs edits (not made here; edit outside this branch's scope)

On merge of `swarm/rel`, integration should make these edits (qualify historical 8-entry runs as
historical, and only claim 9 entries after a measured 9-entry incident run exists; alternatively
make them now if the wording says "will seal" / "pipeline includes"):

- `docs/claims.md:72` (C21): update the pipeline description from
  `capture -> fork -> acquire -> ...` to include `point-proof` (`capture -> point-proof -> fork ->
  acquire -> ...`) and the 9-entry ledger / cold-fallback refusal wording once measured.
- `README.md:13,15,42,120-121`: qualify "8-entry incident ledger"/"8 entries" as historical
  inc-2..inc-5 runs or update to 9 entries after the lab incident; mention point-proof in the
  pipeline summary where the command list is described.
- `docs/submission.md:64-65`: same 8-entry -> historical/9-entry qualification.
- `docs/architecture.md:341` (and the `point.captured` payload field table around line 367, plus
  §3.4 analyze CLI around line 157): update entry counts/pipeline, add `marker_sha256`,
  `marker_fstype`, `pre/post_marker_*` fields, and document `twin analyze --point` / `--state`
  requirement with `--ledger`.
- `docs/evidence-program.md:63,171`: qualify 8-entry statements as historical runs or update after
  the measured 9-entry incident.
- `docs/quickstart-validation.md:5,66`: qualify/update 8-entry wording; add point-proof to the
  quickstart pipeline description if it describes the current flow.
- `docs/competitors/techniques-cd.md:9,111` (and line 57 LAB-C1 invariant wording): update the
  baseline from "8-entry ledger verified" to 9 entries after measurement; ensure the LAB-C1
  invariant text says only `point.proof` authorizes (including the `proof_skipped_by_flag`
  authorization entry emitted by `twin fork --allow-cold-fallback`).
- `docs/competitors/registry-cd.json:176,413` and `docs/competitors/registry-cd.md:21,69,123`:
  update the LAB-C1/LAB-D2 implementation status, entry counts, and the cold-fallback/proof-skip
  entry wording after the lab run.
- `docs/media/beat-sheet.md:197` and `scripts/video_content.py:435-456,519`: update/qualify the
  8-entry incident ledger narration to 9 entries (or "8 entries in the historical incident; 9
  entries with point.proof in the current pipeline").
- `scripts/check_claims.py`: consider adding an assertion that C21 mentions `point-proof` and that
  forward-looking incident entry counts are consistent (currently it scans 11 public docs + 313
  video strings but not entry counts or `docs/design/rel-notes.md`).
- `scripts/p0-quickstart.sh:140-188` and `scripts/bench-evidence.sh:377-500` (outside this
  branch's edit scope): both call `twin fork`/`twin analyze` on the old flow. Add `twin point-proof`
  after capture (or an explicit `--allow-cold-fallback` only for negative controls), and pass
  `--state`/`--point` to `twin analyze` when sealing with `--ledger` (and pass `--ledger`/`--key`
  to capture if not already) before running them again.

## 9. Cost

$0 incremental cash cost: device-only code/tests and the later lab run on the existing `twin-a` /
`twin-b` boxd hosts with the controlled scenario.

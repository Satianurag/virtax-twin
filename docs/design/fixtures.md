# Fixture apps, competitor-technique experiments and consistent-cut spec

Status: **DESIGN + local offline validation** (2026-12-30, HOME-139/FIXTURES lane). All fixture
apps/scripts are real and tested on loopback (`./scenario/fixtures/run-tests.sh`, 56 tests + 2
offline oracle checks, ~40 s, $0, no boxd machines). Every experiment that needs virtax machines
(twin-a OCI / twin-b EFI) is **DEFERRED** to the lab wave; nothing in this document is claimed as
measured on boxd.

Everything here is **synthetic and benign**: a small journal HTTP service, a sleeping-process/file
sentinel generator, a seeded causal trace, a hold-open TCP connection, and a deterministic 2-VM cut
model. No real malware, no exploit payloads, no real C2, no external network, no secrets. The
existing controlled scenario files (`scenario/beacon`, `scenario/mock_c2`, `scenario/harness`,
`scenario/rules`, `scenario/ground_truth.json`) are untouched.

## 1. Why these fixtures

The owner's brief (§2/§3A/§3B) asks for two things beyond the current controlled scenario:

1. **Independently measured forensic ground truth** that beats the current honest 15/20 without
   weakening it — designed in `docs/design/ground-truth.md`; the sentinel/observer/score fixture is
   in `scenario/fixtures/sentinels/`.
2. **Reproduction on our own lab of competitor techniques**, so comparisons are like-for-like
   instead of literature claims:
   - Uchron-style exact record-ID/response oracle with witness / never-attacked / patched branches;
   - RewindLens-style bounded causal reducer (1-minimal only when every smaller valid candidate was
     tested);
   - ForkProof-style cold-restored vs memory-warm fork (RAM-only held reply; blind retry duplicates;
     idempotent retry does not);
   - ForkDiff-style deterministic trace comparison and first divergence;
   - Fission/Multiverse-style consistent cuts for a 2-VM case;
   - Plainsight-style randomized harmless sentinels + external before/after truth;
   - Rewind-style sibling isolation and source immutability.

The fixtures let us run those experiments with exact oracles and negative controls rather than
"looks similar" demos. Competitor rows themselves are tracked by the registry lanes
(HOME-136/HOME-137); this document only defines our reproducible experiments.

## 2. Fixture inventory and interfaces

| Folder | Entry points | Local tests | Guest requirement |
|---|---|---|---|
| `scenario/fixtures/journal_app/` | `journal_app.py`, `client.py`, `replay_oracle.py`, `trace_diff.py`, `test_journal_app.py`, `run-tests.sh` | 18 tests (~4 s) | `python3` on the guest (journal_app/client) |
| `scenario/fixtures/causal/` | `gen_trace.py`, `replay.py`, `test_causal.py`, `run-tests.sh` | 13 tests (~30 s) | host-side `python3`; drives journal_app over loopback/guest HTTP |
| `scenario/fixtures/sentinels/` | `generate.py`, `collect.py`, `score.py`, `findings_from_vol.py`, `test_sentinels.py`, `run-tests.sh` | 17 tests (~3 s) | POSIX `sh` + `ps` + `/proc` + `sha256sum` on guest; no guest python3 needed for sentinel/observer |
| `scenario/fixtures/oracle/` | `freeze_mid_connect.sh`, `hold_socket.py`, `score_legacy_analysis.py` | `--selftest`, legacy scorer (15/20), socket path in sentinels tests | `bash`, `/proc`, `ps` (freeze); `python3` (hold_socket) |
| `scenario/fixtures/consistent_cut/` | `cut_check.py`, `test_cut.py` | 8 tests (~0.1 s) | offline model/checker; live 2-VM run is lab-only |

Run all local checks:

```bash
./scenario/fixtures/run-tests.sh
# journal_app 18 tests, causal 13 tests, sentinels 17 tests, consistent_cut 8 tests,
# freeze_mid_connect.sh --selftest, score_legacy_analysis.py (legacy 15/20)
```

### 2.1 journal_app contract (short)

`GET /health` → `{"ok":true}`; `POST /op {"id","key","op"}` executes a deterministic op, appends
one fsynced record `{"seq","id","key","op","result","status"}` to the append-only journal (default
`/var/lib/journal/journal.log`, env `JOURNAL_PATH`) and returns `{"id","result","duplicate":false}`;
same `key` again → same result, `"duplicate":true`, **no** new record; same `id` with no `key` →
executes again and appends a new record (blind retry duplicates); `POST /hold {"id"}` computes the
reply and queues it in RAM only (never on disk); `GET /held` lists held ids; `POST /flush` writes
held replies to the journal; `GET /journal` returns all records. Patch mode
(`--dedupe-by-id` / `JOURNAL_DEDUPE_BY_ID=1`) is the fix variant for the patched branch: a blind
retry returns the existing result with `"duplicate":true` and appends nothing. Full contract,
record schema, deterministic ops and 18 invariants: `scenario/fixtures/journal_app/README.md`.

### 2.2 Deterministic event specs

- **Client scenarios** (`client.py --seed S --scenario full|idempotent|blind|hold --ops N`):
  seeded request sequences (`health`, N keyed ops, one keyed retry, one blind retry, 2 holds,
  `/held`, `/flush`, `/held`, `/journal`), deterministic for a given seed, recording exact record
  IDs and every response to JSON.
- **Causal traces** (`gen_trace.py --seed S --kind duplicate_id|lost_held [--events 12..20]`):
  deterministic JSON (`twin-causal-trace-v1`) with ordered events, `deps`, typed
  `failure_predicate` and test-only `intended_minimal_event_ids`; same seed+kind+events → identical
  bytes.
- **Sentinel manifests** (`generate.py --seed S`): deterministic nonces per seed
  (`TWIN_SENTINEL_<KIND>_<32 hex>`), fixture id, process/file entries, decoy nonce, YARA rule
  (`sentinels.yar`).
- **Consistent-cut simulation** (`cut_check.py simulate --mode ... --messages N --seed S`):
  deterministic schedule/witness/counters.

### 2.3 Findings / truth interfaces

- Observer truth: `twin-observer-truth-v1` from `sentinels/collect.py compare`
  (`docs/design/ground-truth.md` §3–§4).
- Analysis findings: `twin-analysis-findings-v1` from `sentinels/findings_from_vol.py` (Vol3 text
  outputs `pslist.txt`, `psaux.txt`, `envars.txt`, `sockstat.txt`, `bash.txt`, `malfind.txt` and
  `yara -s` output `yara.txt`).
- Score result: `twin-score-v1` / batch `twin-score-batch-v1`; exit 0 pass, 1 fail, 2 inconclusive,
  3 error.

## 3. Experiments

Each experiment lists: interface, invariants, pass gates, negative controls, lab runbook (twin-a
OCI / twin-b EFI), N, cost/time, DEFERRED. Unless stated otherwise, commands run on the boxd host
with the repo checked out and the fixture folder copied to the guest/host as noted; guest paths use
`/var/tmp/twin-fixtures`.

**Guest `python3` note:** `journal_app.py`, `client.py`, `replay_oracle.py`, `trace_diff.py` and
`hold_socket.py` need `python3` on the guest. The EFI Debian 13 guest (`p1-victim`, twin-b) has
`python3` (the existing patch script uses it). The OCI DVWA image (`vulnerables/web-dvwa`, Debian 9)
may not ship `python3`; for OCI runs use an OCI image with `python3` (e.g. a Debian/Ubuntu base)
or run the journal fixtures on the EFI guest. The sentinel generator/collector need only POSIX `sh`,
`ps`, `/proc` and `sha256sum`/`shasum` on the guest (no guest python3).

### E-FIX-1 — Uchron-style exact record-ID/response oracle (witness / never-attacked / patched)

**Technique reproduced:** Uchron captures a point, forks a witness, a never-attacked twin and a
patched twin, replays a request journal into all three, requires the witness to answer every
request as the machine did, and the patched twin to answer like the never-attacked one.

**Fixture interface:** `journal_app.py` + `client.py` (recorded attack run) + `replay_oracle.py`
(`replay` / `compare`).

**Branches (all forked from the same clean baseline point P0 of a victim running journal_app with
an empty journal):**

| Branch | Source | Request journal replayed | Expected |
|---|---|---|---|
| **witness** | fork from P0 (the exact state the original was in when the recorded run executed) | `J_attack` (recorded client `full` run with a blind retry) | Every step matches the recorded original run (`http_status`, `response`, new record IDs, journal counts) and the final journal records/held match exactly → `oracle verdict=pass` with `--check-requests` |
| **never-attacked** | fork from P0 | `J_benign` = same sequence with the blind retry replaced by a keyed retry | Reference run: no duplicate `id` in journal; keyed retry `duplicate:true`, no new record; final journal has unique ids |
| **patched** | fork from P0 + patch (`JOURNAL_DEDUPE_BY_ID=1` / `--dedupe-by-id` on the journal_app process) | `J_attack` | Must answer **exactly like never-attacked**: per-step responses, new record IDs, journal counts and final journal/held equal the never-attacked reference → `oracle verdict=pass` |

**Exact flow (local validation and lab):**

1. Start journal_app on the victim (clean journal, empty).
2. Capture baseline point **P0** (before the attack run) — lab only.
3. Run `client.py --seed S --scenario full --ops 3 --out run-orig.json` against the original
   victim → recorded responses and exact record IDs (`J_attack`).
4. Derive `J_benign` from `run-orig.json` by adding the original op's `key` to the blind-retry
   request (same `id`/`op`).
5. Replay `J_attack` on the witness fork (`replay_oracle.py replay --base-url <witness> --run
   run-orig.json --out run-witness.json`), then `compare --reference run-orig.json --candidate
   run-witness.json --check-requests` → must be `pass`.
6. Replay `J_benign` on the never-attacked fork → `run-benign.json` (reference).
7. Start journal_app on the patched fork with `JOURNAL_DEDUPE_BY_ID=1`; replay `J_attack` →
   `run-patched.json`; `compare --reference run-benign.json --candidate run-patched.json` → must be
   `pass`.

**Invariants:**

- A keyed retry returns the original result with `duplicate:true` and appends no record.
- A blind retry on the unpatched app appends a second record with the same `id`; on the patched app
  it returns `duplicate:true` with the original result and appends nothing.
- Deterministic results (`receipt = sha256("journal-v1|<id>|<op>")[:16]`), monotonic `seq`,
  append-only fsynced journal, `seq`/key index rebuilt on restart.

**Pass gates:**

- Witness vs original: `compare` `verdict=pass`, `steps_compared` equals both step counts,
  `journal_match=true`, `held_match=true`.
- Patched vs never-attacked: `compare` `verdict=pass` (responses, new record IDs, journal counts,
  final journal records and held equal).
- Never-attacked: final journal contains no duplicate `id`.

**Negative controls (must fail):**

- Unpatched fork replaying `J_attack` vs never-attacked reference → `compare` must `fail` with
  `first_divergence` at the retry step (`response.duplicate` false vs true, journal mismatch).
- Witness replay with a step omitted/reordered or a tampered journal file → `fail`.
- Comparing the witness run against the never-attacked reference with `--check-requests` → `fail`
  (request bodies differ at the retry step), proving the oracle is not vacuous.

**Local validation:** `test_journal_app.py::test_uchron_exact_record_id_response_oracle` executes
the three-branch flow on fresh loopback instances: patched vs benign reference `pass`; unpatched
vs benign reference `fail` at the blind-retry step; witness vs original `pass` with
`--check-requests`. `test_dedupe_by_id_patch_mode` proves the patch mode.

**Lab runbook (DEFERRED):**

```bash
# on the victim (EFI via ssh or OCI image with python3), start the service:
python3 journal_app.py --host 0.0.0.0 --port 8787 --journal /var/lib/journal/journal.log &
# host: baseline point P0
twin capture --machine "$VICTIM" --case "$CASE"          # or: vx machine capture "$VICTIM" --json
# host: attack run against the original, recording responses + record IDs
python3 scenario/fixtures/journal_app/client.py --base-url "http://$VICTIM_IP:8787" \
    --seed "$SEED" --scenario full --ops 3 --out "$CASE/run-orig.json"
# fork 3 twins from P0, each on its own fresh network with --egress eth0=none (docs/isolation.md):
#   witness, never-attacked, patched (patched starts journal_app with JOURNAL_DEDUPE_BY_ID=1)
python3 scenario/fixtures/journal_app/replay_oracle.py replay --base-url "http://$WITNESS_IP:8787" \
    --run "$CASE/run-orig.json" --out "$CASE/run-witness.json"
python3 scenario/fixtures/journal_app/replay_oracle.py compare --reference "$CASE/run-orig.json" \
    --candidate "$CASE/run-witness.json" --check-requests
# ... never-attacked + patched as in steps 4–7; record oracle JSONs + ledger entries
```

**N / cost / time (estimate, not measured):** N≥10 seeds on the EFI guest (or an OCI image with
python3); each seed = 3 forks + 3 replays ≈ 2–4 min including fork setup and teardown; total
~30–45 min on one boxd machine. Local tests $0.

**DEFERRED:** live three-branch run on twin-b EFI; wiring branch results into the `twin` ledger
(`replay`/`remediation` style entries); OCI image with python3.

---

### E-FIX-2 — ForkProof cold-restored vs memory-warm fork

**Technique reproduced:** ForkProof forks a live checkout and distinguishes state held only in RAM
from state persisted to disk: a cold-restored fork loses the RAM-only held reply, while the
journal/idempotency on disk survives; blind retry duplicates, idempotent retry does not.

**Fixture interface:** `journal_app.py` `/hold` (RAM only), `/held`, `/flush`, `/journal`, `/op`.

**Scenario:** victim runs journal_app with keyed ops recorded; `POST /hold {"id":"hold-x"}` computes
the reply and queues it in RAM only (journal bytes unchanged, hold token absent from the file).
Capture point **P_hold**. Fork two twins:

| Branch | Boot | Expected |
|---|---|---|
| **memory-warm** | fork from P_hold (memory continues) | `GET /held == ["hold-x"]`; `POST /flush` writes the hold record; journal has ops + hold; keyed retry `duplicate:true` no new record |
| **cold-restored** | cold boot from a disk copy **without** the point memory (new VM from the copied disk, no `--point`) | journal_app restarted: `GET /held == []` (RAM-only reply lost); `GET /journal` equals the pre-hold journal (disk persisted); keyed retry `duplicate:true`, no new record; blind retry (same id, no key) `duplicate:false` + new record |

**Invariants (proved locally by `test_journal_app.py`):**

- `/hold` never writes to disk (journal file bytes unchanged; hold token absent).
- Restart loses unflushed held replies (`test_restart_loses_unflushed_held_replies`).
- Restart preserves the journal and key idempotency; the next new op continues `seq`
  (`test_restart_preserves_journal_and_key_idempotency`).
- Keyed retry is idempotent (`test_keyed_retry_is_idempotent`); blind retry duplicates
  (`test_blind_retry_duplicates`); concurrent same-key requests produce one record
  (`test_concurrent_same_key_yields_one_record`).

**Pass gates:**

- Warm `/held == [hold_id]`; cold `/held == []`.
- Cold `/journal` == warm pre-flush `/journal` (byte-identical record list).
- Keyed retry after cold restore: `duplicate:true`, same result, journal bytes unchanged.
- Blind retry after cold restore: `duplicate:false`, exactly one new record with the same `id`.
- Original victim untouched (journal hash, `/held`, HTTP 200) after both forks.

**Negative controls:**

- **Flush before capture:** hold + `POST /flush` before P_hold → cold fork `/held == []` but the
  hold record is in the journal (so the loss is specifically RAM-only + unflushed, not a broken
  cold restore).
- **Warm fork restarted in place:** stopping and starting journal_app in the warm fork loses
  `/held` exactly like the cold fork (the difference is memory state, not the boot mechanism).
- **Idempotent retry must not duplicate** in either branch (if it does, the fixture contract is
  broken and the experiment fails).

**Lab runbook (DEFERRED):**

```bash
# victim: journal_app running with 3 keyed ops already in /var/lib/journal/journal.log
curl -s -X POST "http://$VICTIM_IP:8787/hold" -d '{"id":"hold-e2"}' -H 'Content-Type: application/json'
# host: capture P_hold; fork warm (from P_hold) and cold (disk copy, no --point), fresh networks egress none
# warm:  curl http://$WARM_IP:8787/held  -> ["hold-e2"]; /flush; /journal
# cold:  curl http://$COLD_IP:8787/held  -> []; /journal -> same ops; keyed retry -> duplicate true;
#        blind retry (same id, no key) -> duplicate false + new record
```

**N / cost / time (estimate):** N≥10 pairs (warm + cold) on EFI or an OCI python3 image; each pair
~2–3 min (2 forks + AVML not needed for this experiment unless combined with E-FIX-6); ~30 min on
one boxd machine. Local tests $0.

**DEFERRED:** live warm-vs-cold run; combining with sentinel memory truth (E-FIX-6) to also check
the hold token in a dump if desired (the token is in process RAM in the warm fork).

---

### E-FIX-3 — ForkDiff deterministic trace comparison and first divergence

**Technique reproduced:** ForkDiff compares deterministic traces from two forks of the same point
and reports the first divergence.

**Fixture interface:** `client.py` run JSON (or `replay_oracle.py replay` JSON) + `trace_diff.py`.

```bash
python3 scenario/fixtures/journal_app/trace_diff.py --left run-a.json --right run-b.json --out diff.json
# TRACE-DIFF verdict=identical|divergent steps_compared=N first_divergence=...
```

Compared per step: `request` (method/path/body), `http_status`, `response`, `new_record_ids`,
`journal_count_before/after`; then final `records` and `held`. Timestamps, ports and file paths are
excluded, so the trace is deterministic.

**Invariants:**

- Same app + same starting state + same request sequence → byte-identical trace across repeats.
- Known-different branches diverge at a predictable step:
  - patched vs unpatched on the blind retry → first divergence at the retry step (`response`
    duplicate true vs false, `new_record_ids` [] vs one record);
  - warm vs cold with an unflushed held id → divergence at the first step that reads `/held` or
    `/journal` (or in the final held list).
- First divergence is the lowest step index; `differences` lists up to 10 typed diffs.

**Pass gates:**

- Two fresh apps replaying the same seeded sequence: `verdict=identical`, `first_divergence=null`,
  `journal_identical=true`, `held_identical=true`.
- Known-different branches: `verdict=divergent`, `first_divergence.step_index` equals the expected
  step, `first_divergence.field` is a typed field name.

**Negative controls:**

- Same fork replayed twice must be identical (no spurious divergence from timing/ports).
- A preseeded journal (one extra op before the sequence) must diverge at the first step whose
  journal counts/record IDs differ (local test: step 0 health sees count 1 vs 0).
- Traces with different request sequences diverge at the first differing request.

**Local validation:** `test_trace_diff_identical_and_first_divergence` (identical fresh runs;
preseeded run diverges at step 0 with `journal_count_before`).

**Lab runbook (DEFERRED):** replay the same `run.json` on two forks from the same point (e.g. two
warm forks, or warm vs cold) with `replay_oracle.py replay`; compare with `trace_diff.py`; record
`first_divergence` + trace hashes in the case evidence. N≥10 pairs; ~10 min on one boxd machine
(no AVML needed); cost negligible. **DEFERRED:** live fork pair run.

---

### E-FIX-4 — RewindLens-style bounded causal reducer

**Technique reproduced:** RewindLens captures a running program, replays events on forks, and finds
the minimal event set that causes a failure. Our bounded reducer adds an explicit, honest
minimality rule and budget.

**Fixture interface:** `scenario/fixtures/causal/gen_trace.py` + `replay.py` driving
`scenario/fixtures/journal_app/journal_app.py`.

**Trace model (`twin-causal-trace-v1`):** 12–20 ordered benign events with `deps` (earlier event
ids only) and a typed `failure_predicate`:

- `duplicate_id`: a keyed op and a later blind retry with the same `id` → journal has ≥2 records
  with that id; typed failure `{"kind":"duplicate_id","id":"…","count":2}`.
- `lost_held`: `POST /hold` for an id, then a `restart` before any flush that includes it → the id
  is absent from both the final journal and `/held` while its hold succeeded; typed failure
  `{"kind":"lost_held","id":"…"}`.

Events: `op` (keyed or blind), `hold`, `flush`, `restart` (stop/start journal_app on the same
journal file). A **valid candidate** is a dependency-closed subsequence (order preserved).

**Reducer specification (implemented in `replay.py reduce`):**

1. **Dependency-preserving:** candidates are dependency-closed subsequences; removing an event
   removes all events in the candidate that transitively depend on it (cascade). Non-closed
   subsets are never accepted as candidates (subset mode reports `dependency_closed` for
   diagnostics).
2. **Repeat-agreement:** each candidate is replayed `R` times (default 3) on a fresh journal_app
   (fresh temp journal, ephemeral loopback port); all `R` runs must produce the same outcome
   signature (`sha256` of canonical `{events responses, journal records, held, failure}`) and the
   same typed failure object. Disagreement → verdict `unstable`.
3. **Typed failure outcomes:** failure is a typed object compared by kind + id (+ count for
   duplicate_id), never a boolean; the outcome signature covers per-event HTTP status/body, journal
   records (`seq,id,key,op,result,status`), held list and the typed failure.
4. **Budget/uncertainty:** every candidate replay costs 1 unit of a fixed replay budget (`--budget`,
   default 200). If the budget runs out at any phase (full trace, greedy shrink, minimality
   enumeration), the verdict is **`inconclusive`** with an `uncertainty` reason and the counts
   (`proper_valid_subsets_total`, `proper_valid_subsets_tested`, `replays_used`,
   `budget_remaining`); it is never reported as `1-minimal`.
5. **Exact `1-minimal` rule:** the candidate reproduces the typed failure on all `R` repeats AND
   **every dependency-closed proper subset of the candidate** (all sizes including the empty set,
   enumerated by size then trace order) was tested and none reproduces the typed failure. If any
   proper subset reproduces, the smallest such subset becomes the new candidate and the rule is
   re-checked on it. Only when all smaller valid candidates were tested and failed is the verdict
   `1-minimal`; otherwise `inconclusive` (budget) or `unstable`/`not_reproduced`.
6. Greedy shrink before verification: remove each event (with cascade) if the smaller candidate
   still reproduces the typed failure; repeat until no single cascade removal keeps the failure.
   Results are cached per candidate tuple so the same candidate is not replayed twice.

**Result schema (`twin-causal-reduction-v1`):** `verdict` (`1-minimal` | `inconclusive` |
`not_reproduced` | `unstable`), `candidate`, `candidate_events`, `candidate_failure`,
`candidate_signature`, `proper_valid_subsets_total`, `proper_valid_subsets_tested`,
`smaller_failing_candidates`, `greedy_removals_tested`, `repeats`, `budget_replays`, `replays_used`,
`budget_remaining`, `candidates_evaluated`, `uncertainty`, timings.

**Pass gates (local, measured by tests):**

- Seed 42 `duplicate_id`, 14 events, R=2, budget 200: candidate `["e04","e10"]` = intended
  minimal, failure `{"kind":"duplicate_id","id":"op-target-42","count":2}`, proper valid subsets
  2/2 tested, verdict `1-minimal` (42 replays).
- Seed 7 `lost_held`, 13 events, R=2: candidate `["e06","e07"]`, proper subsets 3/3 tested
  (`{}`, `{hold}`, `{restart}`), verdict `1-minimal`.
- Budget 4 (R=2) on the 14-event trace: verdict `inconclusive`
  (`budget_exhausted_during_greedy_shrink`), never `1-minimal`.
- Budget = full-run replays − 1: verdict `inconclusive`, never `1-minimal`.

**Negative controls:**

- Predicate that does not match the full trace → `not_reproduced` (no candidate claimed).
- Injected nondeterminism (test patches `replay_once` to alternate failures) → `unstable` via
  repeat-agreement, never a candidate.
- Blind retry replayed alone: dependency-closed = false, one record, no duplicate failure (proves
  the failure needs the dependency pair, not just the retry).

**Lab runbook (DEFERRED):** generate N=10 seeds × both kinds; run `replay.py reduce` host-side
against a journal_app instance on the host (or against journal_app in a fork over HTTP); record
each result JSON; pass gate = all N reductions return `1-minimal` with candidate ==
`intended_minimal_event_ids` and `proper_valid_subsets_tested == proper_valid_subsets_total`, plus
the budget-limited negative runs return `inconclusive`. Local tests cost $0; host-side reduction is
~5–9 s per seed (R=2); lab cost negligible (no AVML required; can run entirely on the host against
a local journal_app or a single fork).

**DEFERRED:** running reductions inside virtax forks with fork-per-candidate (the reducer currently
uses fresh journal_app instances; fork-based replay would additionally validate fork state
isolation for causal candidates); live N=10 run.

---

### E-FIX-5 — Plainsight-style randomized harmless sentinels + external before/after truth

**Technique reproduced:** Plainsight plants randomized harmless sentinels and collects external
before/after truth to verify what was present; our version pairs this with the strict held-out
oracle (`docs/design/ground-truth.md`).

**Fixture interface:** `sentinels/generate.py` (`create`/`stop`), `sentinels/collect.py`
(`snapshot`/`compare`), `sentinels/findings_from_vol.py`, `sentinels/score.py`,
`oracle/freeze_mid_connect.sh` (or `oracle/hold_socket.py`).

**Scenario:**

1. `generate.py --seed S` plants 2 harmless sleepers (cmdline nonce, `TWIN_SENTINEL_ENV` nonce) and
   2 nonce files (tmpfs `/dev/shm`, disk `<workdir>/files`), writes a decoy nonce that is never
   written to the target, and writes `sentinels.yar` (rule `Twin_Sentinel_Nonces` for the 4
   nonces + `Twin_Sentinel_Decoy_Negative_Control` for the decoy).
2. `collect.py snapshot --phase before` (baseline).
3. Incident step: start the benign beacon toward the mock C2; make the socket deterministic with
   `freeze_mid_connect.sh <beacon_pid> 10.64.0.2:4444 30` (`SYN_SENT`) or a hold-open connection
   with `hold_socket.py` (`ESTABLISHED`).
4. `collect.py snapshot --phase after --socket-pid <beacon_pid> --socket-remote 10.64.0.2:4444`
   at capture time.
5. `collect.py compare --scope memory` → `truth.json` (fail-closed: incomplete if any sentinel or
   socket is not observed → exit 2).
6. Existing `twin capture` → fork acq on fresh egress-none net → AVML → Vol3 (`linux.pslist`,
   `linux.psaux`, `linux.envars`, `linux.sockstat`, `linux.malfind`) + YARA with `sentinels.yar`.
7. `findings_from_vol.py` → `findings.json`; `score.py --truth truth.json --findings findings.json`
   → `PASS` / `FAIL` / `INCONCLUSIVE` with per-expectation details.

**Invariants:** all four sentinel channels observed in the `after` snapshot; truth complete;
observer never calls Volatility/YARA; decoy absent from all findings; analysis channels map
1:1 to truth expectations.

**Pass gates:** `truth.complete == true`; `freeze_mid_connect.sh` exits 0 with `frozen:true` and
`state:SYN_SENT` (or hold-open `ESTABLISHED`); `score.py` exits 0 with `VERDICT=PASS` (every
required expectation pass, including decoy absent and malfind empty); timing gates
freeze→capture ≤ 10 s and point→dump ≤ 90 s recorded.

**Negative controls:** decoy nonce in YARA/any finding → FAIL; `malfind` non-empty → FAIL; missing
channel (`envars`, `yara`, `sockstat`, `malfind`) → INCONCLUSIVE; channel present but empty →
FAIL; wrong socket state/remote → FAIL; wrong disk hash under `--scope full` → FAIL; incomplete
truth → INCONCLUSIVE; findings `fixture_id` mismatch → INCONCLUSIVE. All are exercised by
`sentinels/test_sentinels.py` (17 tests) and the local socket truth test with `hold_socket.py`.

**Local validation:** 17 tests pass, including generate → before/after snapshots → compare →
score PASS; every failure/inconclusive branch; `findings_from_vol.py` on the real P0 analysis
outputs (`evidence/p0/analysis`: pslist 79, cmdline 79, bash 7, sockstat 99, malfind 0, beacon
`SYN_SENT` row to `10.64.0.2:4444`); synthetic Vol3/YARA text → converter → score PASS.

**Lab runbook (DEFERRED):** exactly the command block in `docs/design/ground-truth.md` §3.2
(generate on victim via `--transport vx|ssh`, before snapshot, incident + freeze, after snapshot,
compare `--scope memory`, capture/fork/acquire/analyze with `sentinels.yar`, convert, score).

**N / cost / time (estimate, not measured):** first pass N=5 frozen-socket + N=5 hold-open; full
suite N=20. Each run ≈ 2–3 min (capture ~10 ms; fork ~0.2–1.5 s; AVML 30–52 s; Vol3+YARA 70–90 s;
copy-out ~5–10 s) → N=20 ≈ 1–1.5 h on one boxd machine ≈ $0.3–0.7 at the prior twin-b usage rate
(~$0.34/h observed across HOME-128/HOME-130 windows; estimate, not a quote). Local tests $0.

**DEFERRED:** live N≥20 run; `linux.envars` plugin in the `twin analyze` plugin set; sentinel YARA
rule in the analysis rule set; writing `results/boxd/fixtures/` rows; OCI image with python3.

---

### E-FIX-6 — Rewind-style sibling isolation and source immutability

**Technique reproduced:** Rewind forks siblings from one point; siblings must be isolated from each
other and the source point must remain immutable.

**Fixture interface:** `journal_app.py` + virtax forks (`twin fork` / `vx`).

**Scenario:** victim runs journal_app with a baseline journal (e.g. 2 keyed ops); capture point
**P_base**. Fork three siblings from P_base, each on its own fresh network with `--egress eth0=none`
and no public ports:

- **Sibling A (mutator):** `POST /op` new id/key → journal grows by one record; `POST /hold` +
  `/flush`; write a marker file `/var/tmp/sibling-a-marker`; record its journal.
- **Sibling B (observer):** `GET /journal` and `GET /held` must equal the baseline state at
  P_base (no record or held id from A, no marker file).
- **Sibling C (source-immutability check):** fork C from the same P_base **after** A and B ran;
  its journal/held/files must equal the baseline, proving the point was not modified.

**Invariants / pass gates:**

- `B.journal == baseline == C.journal`; `B.held == baseline == C.held == []`.
- `A.journal == baseline + A's record`; A's marker file exists only in A.
- Original victim: journal hash unchanged, `/held` unchanged, app still HTTP 200, process alive.
- Siblings have distinct addresses/MACs/hostnames (fork identity) and each is on its own network
  (cross-network unreachable).
- No shared journal file is modified across forks (disk CoW): A's writes are not visible in B/C/original.

**Negative controls:**

- A and B placed on the **same** network: B can reach A's HTTP endpoint, but B's own journal is
  still unchanged (state isolation comes from the fork's memory/disk, not from the network) — and
  this control demonstrates why network placement is a separate property (egress none does not
  block same-network peers; see `docs/isolation.md`).
- Original is never patched/mutated by sibling operations (hash check before/after).
- A sibling restarted loses only RAM-only `/held` (E-FIX-2 contract), not journal.

**Local validation:** journal_app tests prove state isolation across fresh instances and restart
semantics; the cross-fork isolation itself is a virtax property and is **DEFERRED** to the lab.

**Lab runbook (DEFERRED):** start journal_app on victim; capture P_base; fork A, B, C from P_base
on fresh networks; run A's mutations via `curl`; read B/C; compare journal hashes; verify original
unchanged (`sha256sum` of journal, HTTP 200, pid); record in ledger. N≥10 triples; ~15–20 min on
one boxd machine; cost negligible (no AVML). **DEFERRED:** live sibling run on twin-b EFI.

## 4. Consistent-cut 2-VM experiment spec (Fission/Multiverse-style)

Status: **spec + offline model/checker validated** (`scenario/fixtures/consistent_cut/cut_check.py`,
8 tests) and **live 2-VM run completed on the twin-b EFI lab (E-FIX-7)**: N=10 coordinated
barrier cuts consistent (zero in flight), N=10 uncoordinated cuts inconsistent/fail-closed
(`orphan_receive_a_to_b`), 5/5 checker fail-closed controls; runner
`scripts/fixtures-lab/efix7_cut.sh`, results `results/boxd/fixtures/efix7/`, summary
`docs/design/fixtures-lab-results.md`. The witness ran as a third EFI VM on the same network
because a host-process witness was measured unreachable from guests on virtax 0.1.26 (see
`docs/isolation.md`). This section is the full experiment spec.

### 4.1 Goal and scope

Two guest VMs A and B exchange sequenced messages through an external witness relay. We capture a
point of each VM and ask: **is the pair of points a consistent cut of the distributed execution?**
We prove consistency from the sequence numbers read at the cut and the witness log, and we fail
closed when the cut is inconsistent (an orphan receive).

**In scope:** 2 guest VMs + 1 witness relay (a host process or a third small VM) + controller;
FIFO per-direction message streams with monotonic sequence numbers; barrier-coordinated capture
(quiesce + drain + capture both) and uncoordinated capture (negative control); consistency proof
and fail-closed rejection; deterministic offline checker.

**Out of scope (must not be claimed):**

- **No arbitrary TCP continuity claim.** We do not claim that an arbitrary TCP connection survives
  a fork or that in-flight sockets continue across points (Multiverse's TCP-preserving eBPF socket
  virtualization is not implemented or claimed here). Messages are application-level sequenced
  records; anything in flight across a fork is not replayed or preserved.
- **No 65-VM scale.** Only 2 VMs + witness; no claim about N-VM clusters, multi-host, or
  performance at scale.
- No clock/timestamp-based ordering (sequence numbers only; VM clocks differ across forks).
- No Windows, no cross-host portability, no claim about production traffic.

### 4.2 Components and protocol

- **VM A app** and **VM B app** (benign stdlib Python; can be a small script written for the lab
  run, not shipped here): each keeps in memory and appends to a local disk journal:
  `sent_to_peer`, `recv_from_peer` counters and the last sequence numbers; every 200 ms (configurable)
  A sends `A->B:<seq>:<nonce>` to the witness relay and B replies `B->A:<seq>:<nonce>` after
  receiving; apps expose a control endpoint (or signal) to **pause** (stop sending after finishing
  the current message and drain in-flight receives) and **resume**, and a status endpoint returning
  counters `sent_to_peer`, `recv_from_peer`.
- **Witness relay** (external, on the host or a third VM): listens for A and B, forwards FIFO per
  direction, logs every message as JSONL:
  `{"from":"A","to":"B","seq":n,"nonce":"…","witness_recv_step":k,"forwarded":true}` (and B→A).
  The witness is not part of either cut; its log is the external record of which messages exist
  and in what order.
- **Controller** (host): orchestrates the run, pause/resume, captures, forks, counter reads, and
  runs the checker.

### 4.3 Capture protocols

**Coordinated (barrier) — the candidate consistent cut:**

1. Run A and B for K rounds (e.g. 12 messages each direction), witness logging.
2. Controller sends `pause` to both apps; each finishes the current message, drains receives, and
   acknowledges paused. (Optional strict barrier: wait until witness has no pending forward and
   both apps report `in_flight == 0`.)
3. Capture A point and B point back-to-back (`vx machine capture A`, `vx machine capture B`); the
   VMs are quiesced so no sends/receives occur between the two captures.
4. Resume A and B; stop the run.
5. Fork A's point and B's point (fresh egress-none networks) and read each app's counters from the
   fork (HTTP status endpoint; the fork starts from the exact cut state). Also read the apps'
   local journals from the forks for cross-check.
6. Consistency check with `cut_check.py check --counters counters.json --witness witness.jsonl`.

**Uncoordinated — the negative control:**

1. Run A and B continuously (messages every 200 ms).
2. Capture A at t1; wait ~1.5 s (≥ 5 message intervals); capture B at t2 > t1 without pausing.
3. Fork both points, read counters, run the checker. Because B's cut is later, B may have received
   a message A sent after A's cut → `b_recv_from_a > a_sent_to_b` → orphan receive → inconsistent.
   The checker decides; if by chance the cut is consistent (no message crossed in the window), the
   run is recorded as consistent and the negative control is repeated — the experimenter never
   forces the verdict.

### 4.4 Consistency rule and proof from sequence numbers

Counters at the cut (read from the forks, not from the live VMs after capture):
`a_sent_to_b`, `a_recv_from_b`, `b_sent_to_a`, `b_recv_from_a`.

A cut is **consistent** iff there is no receive in the cut whose send is not in the cut:

```
b_recv_from_a <= a_sent_to_b      (channel A -> B)
a_recv_from_b <= b_sent_to_a      (channel B -> A)
```

Messages in flight (send in the cut, receive not) are **allowed**: `in_flight = sent - recv >= 0`
is the channel state at the cut (e.g. `a_sent_to_b = k+1`, `b_recv_from_a = k` → one message in
flight, still consistent). An orphan receive (`recv > sent`) is **inconsistent**.

The **external witness** adds two fail-closed checks:

1. **Contiguity:** for each direction the witness log sequences are exactly `1..max` (no gaps).
2. **Coverage:** every receive claimed by the receiving VM is covered by a forwarded witness
   message (`b_recv_from_a <= max seq A->B forwarded`; symmetric).

Fail-closed: any orphan receive, missing counter, witness gap, or witness coverage shortfall →
`consistent: false`; the cut is **discarded** and never used for any cross-VM claim. Only when
`consistent: true` are the point ids, counters, witness log hash and checker result recorded in
the case ledger. Coordinated capture with quiesce + drain yields `recv == sent` both directions
(zero in flight) and is the strongest verifiable cut; coordinated capture with a message in flight
is still consistent and reported as such.

### 4.5 Interfaces and local validation

- `cut_check.py simulate --mode coordinated|coordinated_inflight|uncoordinated --messages N --seed S`
  produces a deterministic schedule, witness log, per-VM events and counters, runs `check_cut`, and
  exits 0 if consistent / 1 if inconsistent.
- `cut_check.py check --counters counters.json --witness witness.jsonl` is the same checker the lab
  controller runs on the real counters/witness log; output `twin-consistent-cut-check-v1` with
  `consistent`, `fail_closed`, `violations`, `in_flight`, `witness_messages`.
- Local tests (`test_cut.py`, 8 pass): coordinated consistent with zero in flight; coordinated with
  one in-flight message consistent; uncoordinated inconsistent with
  `orphan_receive_a_to_b:b_recv=…>a_sent=…`; deterministic simulation; missing counter fails
  closed; witness gap inconsistent; witness coverage shortfall inconsistent; CLI round-trip.

### 4.6 Lab runbook (measured in E-FIX-7 on twin-b EFI; witness as a third VM)

1. Bring up two guest VMs A and B on the lab network (twin-a OCI with python3 or twin-b EFI
   Debian 13), plus the witness relay on the host (or a third VM). Start the two benign sequence
   apps pointed at the witness and the controller.
2. **Coordinated run:** pause both at the barrier, capture A and B (`vx machine capture`/`twin
   capture`), resume; fork A/B points on fresh egress-none networks, read counters from the forks,
   write `counters.json`; copy the witness log; run
   `python3 scenario/fixtures/consistent_cut/cut_check.py check --counters counters.json --witness witness.jsonl`
   → must exit 0 with `consistent:true`, `in_flight` recorded.
3. **Uncoordinated run:** capture A, wait 1.5 s, capture B without pausing; fork both, read
   counters, run the checker → expected `consistent:false` (`orphan_receive_*`); record the
   rejection. Repeat until at least one inconsistent cut is observed (or record honest consistent
   outcomes if the schedule did not cross).
4. Record point ids, counters, witness log sha256, checker JSON, capture timestamps and verdicts
   in the case evidence/ledger.

**N / cost / time (estimate):** N=10 coordinated + N=10 uncoordinated captures; each capture pair
~10–30 ms capture + 2 forks (~1–2 s each) + counter reads + teardown ≈ 1–2 min including fork
startup and SSH/exec readiness; ~30–40 min on one boxd machine. No AVML required. Local model
tests $0.

**Run (E-FIX-7):** live 2-VM run on twin-b EFI (`p1-victim` + `efix7-b` + third-VM witness
`efix7-witness`), runner `scripts/fixtures-lab/efix7_cut.sh` (`efix7_cut.py`, `efix7_app.py`,
`efix7_witness.py`), results `results/boxd/fixtures/efix7/`. Ledger integration remains deferred.

## 5. Lab runbook summary (twin-a OCI / twin-b EFI)

Prerequisites (existing lab setup; see `docs/fresh-host-quickstart.md`, `docs/isolation.md`):

- Host with repo checkout, `vx` on `PATH`, `VIRTAX_API`/`VIRTAX_API_KEY`; for EFI: SSH key
  `~/.ssh/twin_efi` and guest `twin@<ip>` with passwordless `sudo`; tools `avml`, `vol`
  (Volatility 3 2.28.2 + ISF), `yara` for E-FIX-5.
- Guest `python3` for journal_app/hold_socket/client (EFI Debian 13 has it; for OCI use an image
  with python3 or run the journal experiments on the EFI guest). Sentinel generate/collect need
  only POSIX `sh` + `/proc`.
- Fresh network per twin with explicit `--egress eth0=none` and no public ports
  (`docs/isolation.md`); clean up forks/disks/points after each experiment.

| Experiment | Machines | Guest python3 | AVML/Vol3/YARA | Est. time | Est. cost |
|---|---|---|---|---|---|
| E-FIX-1 Uchron branches | 1 victim + 3 forks (×N seeds) | yes | no | ~30–45 min for N=10 | low (forks only) |
| E-FIX-2 cold vs warm | 1 victim + 2 forks (×N) | yes | no (optional dump) | ~30 min for N=10 | low |
| E-FIX-3 trace diff | 2 forks (×N) | yes | no | ~10 min for N=10 | negligible |
| E-FIX-4 causal reducer | host (or 1 fork) | host python3 | no | ~5–9 s/seed host-side | negligible |
| E-FIX-5 sentinels + truth | 1 victim + mock C2 + 1 acq fork (×N) | no (sentinel/observer); yes if journal/hold | yes | ~2–3 min/run; N=20 ≈ 1–1.5 h | ≈ $0.3–0.7 estimate |
| E-FIX-6 sibling isolation | 1 victim + 3 forks (×N) | yes | no | ~15–20 min for N=10 | negligible |
| Consistent cut 2-VM | 2 VMs + witness + 4 forks (×N) | yes | no | ~30–40 min for N=10+N=10 | low |

Cost figures are estimates from prior measured usage windows (twin-a/twin-b ~$0.34/h in
HOME-128/HOME-130), not quotes or measurements of these experiments. Local fixture tests cost $0
and need no boxd machine.

## 6. DEFERRED items (explicit)

1. All live boxd runs of E-FIX-1..7 (including the 2-VM consistent-cut experiment) are complete
   on twin-b EFI: E-FIX-1..6 in `results/boxd/fixtures/efix{1,2,3,4,5,6}/`, E-FIX-7 in
   `results/boxd/fixtures/efix7/`; see `docs/design/fixtures-lab-results.md`.
2. Guest-side validation of the exact `freeze_mid_connect.sh` script on a Linux guest (local
   validation: `bash -n`, `--selftest` hex conversions, `--resume`; the underlying SIGSTOP pattern
   was proven on twin-b `acq3`).
3. `linux.envars` plugin + sentinel YARA rule wired into `twin analyze`; writing new-suite rows to
   `results/boxd/fixtures/` (existing `results/boxd/analysis.csv` and `scenario/ground_truth.json`
   are not touched by this lane).
4. OCI image with `python3` for the journal fixtures (DVWA Debian 9 image may lack python3).
5. Live 2-VM consistent-cut apps + controller shipped in `scripts/fixtures-lab/efix7_*` and run
   in E-FIX-7; ledger integration for consistent cuts remains deferred.
6. Fork-per-candidate replay for the causal reducer (currently fresh journal_app instances; the
   reducer logic is fork-agnostic).
7. Any arbitrary-TCP-continuity or >2-VM scale claim (explicitly out of scope, §4.1).
8. Windows guest support (not supported or claimed).

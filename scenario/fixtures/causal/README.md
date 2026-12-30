# causal — seeded causal trace generator, replay driver and bounded reducer

Benign, synthetic, offline (Python 3 stdlib, loopback only). Reproduces the
RewindLens-style question on our own lab: given a recorded sequence of benign
events against `../journal_app/`, what is the minimal event set that causes a
typed failure — and can we prove the claim instead of guessing?

## Files

| File | Purpose |
|---|---|
| `gen_trace.py` | Seeded generator: 12–20 ordered events with dependency hints and a typed failure predicate |
| `replay.py` | Replay driver (`subset`) + bounded causal reducer (`reduce`) |
| `test_causal.py` | 13 tests: generator determinism/shape, subset outcomes, 1-minimal reduction, budget → inconclusive, not-reproduced, repeat disagreement |
| `run-tests.sh` | `python3 -m unittest -v test_causal` |

## Commands

```bash
# generate a deterministic trace (same seed+kind+events -> identical JSON)
python3 gen_trace.py --seed 42 --kind duplicate_id --events 14 --out /tmp/trace-dup.json
python3 gen_trace.py --seed 7  --kind lost_held    --events 13 --out /tmp/trace-held.json

# replay a chosen subset (order preserved; reports typed failure + outcome signature)
python3 replay.py subset --trace /tmp/trace-dup.json --events e04,e10 --repeats 3

# bounded reducer
python3 replay.py reduce --trace /tmp/trace-dup.json --repeats 3 --budget 200 --out /tmp/red.json

# tests (~30 s; spawns journal_app on loopback)
./run-tests.sh
```

Exit codes: `subset` 0 = repeats agree, 2 = disagreement, 3 = error; `reduce` 0 = verdict
`1-minimal`, 1 = any other verdict (`inconclusive`, `not_reproduced`, `unstable`), 3 = error.

## Trace schema (`twin-causal-trace-v1`)

```json
{
  "schema": "twin-causal-trace-v1",
  "seed": 42,
  "kind": "duplicate_id",
  "n_events": 14,
  "failure_predicate": {"kind": "duplicate_id", "id": "op-target-42"},
  "events": [
    {"event_id": "e04", "kind": "op", "request": {"id": "op-target-42", "key": "k-target-42", "op": "note:alpha"}, "deps": []},
    {"event_id": "e10", "kind": "op", "request": {"id": "op-target-42", "op": "note:alpha"}, "deps": ["e04"]}
  ],
  "intended_minimal_event_ids": ["e04", "e10"]
}
```

- Event kinds: `op` (POST /op; `key` omitted for a blind retry), `hold` (POST /hold),
  `flush` (POST /flush), `restart` (stop + start `journal_app` on the same journal file;
  RAM-only held replies are lost, journal + key index survive).
- `deps` point only to earlier events. A **valid candidate** is a dependency-closed
  subsequence (order preserved): if an event is included, all its `deps` are included.
- Failure kinds:
  - `duplicate_id`: the journal contains ≥ 2 records with `id == predicate.id`
    (the keyed op + the blind retry). Typed failure:
    `{"kind":"duplicate_id","id":"...","count":2}`.
  - `lost_held`: a `POST /hold` for `predicate.id` succeeded in the replay, and that id is
    absent from both the final journal and `GET /held` (lost across a restart before any
    flush). Typed failure: `{"kind":"lost_held","id":"..."}`.
- `intended_minimal_event_ids` is metadata for tests; `replay.py` never reads it.

## Outcome signature

`replay_once()` runs a candidate on a fresh `journal_app` (fresh temp journal file,
ephemeral loopback port), executes the selected events in trace order, then reads
`GET /journal` and `GET /held`. The **outcome** is the canonical JSON of:

```json
{"events": [{"event_id": "...", "kind": "...", "http_status": 200, "body": {...}}],
 "journal": [{"seq": 1, "id": "...", "key": "...", "op": "...", "result": {...}, "status": "ok"}],
 "held": ["..."],
 "failure": {"kind": "...", "id": "..."} | null}
```

`outcome_signature = "sha256:" + sha256(canonical_json(outcome))`. It excludes wall-clock
time, ports and paths, so a deterministic app yields identical signatures across repeats.
**Repeat-agreement**: a candidate is confirmed only if every repeat produces the same
signature and the same typed failure object; otherwise the result is `unstable`/disagreed.

## Bounded reducer specification

Inputs: trace, `repeats` R (default 3), `budget` B replays (default 200; each candidate
replay costs 1). Output JSON schema `twin-causal-reduction-v1`.

1. **Validate** the trace (deps earlier, schema) and evaluate the full trace with R repeats.
   - if repeats disagree → verdict `unstable`;
   - if the typed failure does not match `failure_predicate` → verdict `not_reproduced`;
   - if budget < R → verdict `inconclusive` (`budget_exhausted_before_full_trace`).
2. **Greedy shrink (dependency-preserving):** iterate events in trace order; for each event
   still in the candidate, remove it **and every event in the candidate that transitively
   depends on it** (cascade), yielding a dependency-closed candidate. Evaluate it with R
   repeats; if agreed and the typed failure matches, accept it and restart the scan. Repeat
   until no single cascade removal keeps the failure. If the budget runs out during this
   phase → verdict `inconclusive` (`budget_exhausted_during_greedy_shrink`).
3. **Minimality verification (the exact 1-minimal rule):** enumerate every dependency-closed
   **proper subset** of the candidate (all sizes, including the empty set, by size then trace
   order) and replay each with R repeats.
   - if any proper subset also reproduces the typed failure, take the smallest such subset as
     the new candidate and repeat step 3 on it (so a non-monotone failure cannot leave a
     larger candidate labelled minimal);
   - if the budget runs out before **all** proper subsets have been tested → verdict
     `inconclusive` (`budget_exhausted_before_all_smaller_valid_candidates_tested`), never
     `1-minimal`;
   - if every proper subset was tested and none reproduces the failure → verdict
     **`1-minimal`** (candidate reproduces on all R repeats AND every smaller valid
     candidate was tested and failed to reproduce).
4. The result reports `candidate`, `candidate_failure`, `candidate_signature`,
   `proper_valid_subsets_total`, `proper_valid_subsets_tested`, `smaller_failing_candidates`,
   `greedy_removals_tested`, `repeats`, `budget_replays`, `replays_used`, `budget_remaining`,
   `candidates_evaluated`, `verdict`, `uncertainty`.

Honest uncertainty: `inconclusive` means the reducer did not prove minimality within the
budget; it is never reported as 1-minimal. `not_reproduced` means the full trace did not
produce the target typed failure. `unstable` means repeats disagreed.

## Safety

Synthetic benign HTTP requests only; loopback; temporary journal files removed after each
replay; no external network, no secrets.

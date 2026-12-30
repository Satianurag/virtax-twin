# E-FIX-4 RewindLens bounded causal reducer (twin-b lab host)

- Generated: 2026-12-30T09:39:01Z
- Repeats R=2, budget=200; rows N=20, pass=20, fail=0; verdict **pass**
- Negative controls: 7/7 as expected

| Kind | Seed | Events | Reducer verdict | Candidate | Intended | subsets tested/total | Replays used | Row verdict |
|---|---:|---:|---|---|---|---:|---:|---|
| duplicate_id | 1 | 14 | 1-minimal | e01,e13 | e01,e13 | 2/2 | 42 | pass |
| duplicate_id | 2 | 12 | 1-minimal | e03,e11 | e03,e11 | 2/2 | 30 | pass |
| duplicate_id | 3 | 15 | 1-minimal | e07,e15 | e07,e15 | 2/2 | 40 | pass |
| duplicate_id | 4 | 15 | 1-minimal | e03,e13 | e03,e13 | 2/2 | 40 | pass |
| duplicate_id | 5 | 16 | 1-minimal | e03,e14 | e03,e14 | 2/2 | 52 | pass |
| duplicate_id | 6 | 13 | 1-minimal | e09,e13 | e09,e13 | 2/2 | 28 | pass |
| duplicate_id | 7 | 17 | 1-minimal | e01,e13 | e01,e13 | 2/2 | 54 | pass |
| duplicate_id | 8 | 15 | 1-minimal | e07,e10 | e07,e10 | 2/2 | 40 | pass |
| duplicate_id | 9 | 19 | 1-minimal | e03,e17 | e03,e17 | 2/2 | 54 | pass |
| duplicate_id | 10 | 12 | 1-minimal | e01,e12 | e01,e12 | 2/2 | 36 | pass |
| lost_held | 1 | 14 | 1-minimal | e08,e09 | e08,e09 | 3/3 | 38 | pass |
| lost_held | 2 | 12 | 1-minimal | e05,e06 | e05,e06 | 3/3 | 32 | pass |
| lost_held | 3 | 15 | 1-minimal | e08,e09 | e08,e09 | 3/3 | 38 | pass |
| lost_held | 4 | 15 | 1-minimal | e07,e08 | e07,e08 | 3/3 | 42 | pass |
| lost_held | 5 | 16 | 1-minimal | e07,e08 | e07,e08 | 3/3 | 42 | pass |
| lost_held | 6 | 13 | 1-minimal | e06,e07 | e06,e07 | 3/3 | 34 | pass |
| lost_held | 7 | 17 | 1-minimal | e05,e06 | e05,e06 | 3/3 | 50 | pass |
| lost_held | 8 | 15 | 1-minimal | e06,e07 | e06,e07 | 3/3 | 40 | pass |
| lost_held | 9 | 19 | 1-minimal | e07,e08 | e07,e08 | 3/3 | 54 | pass |
| lost_held | 10 | 12 | 1-minimal | e06,e07 | e06,e07 | 3/3 | 34 | pass |

## Negative controls

| Control | Verdict | Uncertainty | Expectation ok |
|---|---|---|---|
| budget_4_dup42 | inconclusive | budget_exhausted_during_greedy_shrink | True |
| budget_1_before_full_trace | inconclusive | budget_exhausted_before_full_trace | True |
| budget_3_greedy_shrink | inconclusive | budget_exhausted_during_greedy_shrink | True |
| predicate_mismatch | not_reproduced | full_trace_did_not_reproduce_target_failure | True |
| budget_4_lost_held_seed7 | inconclusive | budget_exhausted_during_greedy_shrink | True |
| blind_retry_alone_subset | None | False | True |
| full_trace_subset | {'kind': 'duplicate_id', 'id': 'op-target-42', 'count': 2} | True | True |

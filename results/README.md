# Results

Raw evidence committed to the repository. **Never commit memory dumps, API keys, tokens, signing-key
seeds, or real incident data here.**

## `local/` — real, measured on the dev machine (Apple M1 Pro, macOS arm64, rustc 1.98.1)

| File | What it is | Scope |
|---|---|---|
| `tamper-suite.txt` | raw output of `cargo test --test tamper -- --nocapture` (21/21 pass) | local, real |
| `demo-run.txt` | raw output of `./scripts/demo.sh` (19/19 checks: ledger + tamper + Python reference verifier) | local, real |
| `ledger-bench.txt` | `./scripts/bench.sh` — 1000 entries: append median 0.028 ms/entry, verify 0.044 ms/entry | **local microbenchmark only, NOT Tier-1 evidence** |

## `boxd/` — Tier-1 evidence measured on boxd machines (`twin-a`, `twin-b`)

Column definitions are in `docs/evidence-program.md` §3. Files present:

- `environment.txt`, `hour0.log` — twin-a environment, steal probe, capture/fork/acquire/analyze logs
- `capture_fork.csv` (N=100 + P0 rows), `acquisition.csv` (N=20 + P0/EFI rows), `analysis.csv`
  (N=20 + P0/EFI rows), `replay.csv` (N=20), `containment.csv` (N=20), `remediation.csv` (N=20)
- `failure_injection.log` (1 real fault with recovery + 4 mid-capture kill attempts)
- `controls.log` (22/22 negative/control checks), `summary.md` (generated headline table)
- `incident/inc-2/`, `incident/inc-3/` — committed `twin incident` case evidence (summary, ledger,
  checkpoint, verify, stage JSONs, tamper copies; `case.key` never copied)
- `quickstart.log` — clean-host (fresh `twin-a`) run log from zero to verified incident
- `quickstart/` — committed case evidence from the clean-host incident run (no `case.key`, no dumps)

Do not create placeholder rows with fake numbers; add real rows only after a run measures them.

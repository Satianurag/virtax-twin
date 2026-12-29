# Results

Raw evidence committed to the repository. **Never commit memory dumps, API keys, tokens, signing-key
seeds, or real incident data here.**

## `local/` — real, measured on the dev machine (Apple M1 Pro, macOS arm64, rustc 1.98.1)

| File | What it is | Scope |
|---|---|---|
| `tamper-suite.txt` | raw output of `cargo test --test tamper -- --nocapture` (21/21 pass) | local, real |
| `demo-run.txt` | raw output of `./scripts/demo.sh` (19/19 checks: ledger + tamper + Python reference verifier) | local, real |
| `ledger-bench.txt` | `./scripts/bench.sh` — 1000 entries: append median 0.028 ms/entry, verify 0.044 ms/entry | **local microbenchmark only, NOT Tier-1 evidence** |

## `boxd/` — Tier-1 evidence on the boxd machine (`TODO(evidence)` until Gate F / HOME-321)

Files and column definitions are specified in `docs/evidence-program.md` §3:

- `environment.txt`, `hour0.log`, `marker_check.log`
- `capture_fork.csv` (N ≥ 100), `acquisition.csv` (N ≥ 20), `analysis.csv` (N ≥ 20),
  `replay.csv` (N ≥ 20), `containment.csv` (N ≥ 20), `remediation.csv` (N ≥ 20)
- `failure_injection.log` (≥ 1 real fault with recovery)
- `controls.log` (negative/control tests), `quickstart.log` (one-command clean-shell repro)

No file in `boxd/` exists yet. Do not create placeholder rows with fake numbers; add real rows only
after Gate F measures them.

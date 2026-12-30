# scenario/fixtures — synthetic benign fixtures for the held-out oracle and competitor-technique experiments

Everything here is **synthetic, benign, offline** (Python 3 stdlib; loopback in local tests; no real
malware, no real C2, no external network, no secrets). These files are additive: they do not modify
the existing controlled scenario (`scenario/beacon`, `scenario/mock_c2`, `scenario/harness`,
`scenario/rules`, `scenario/ground_truth.json`). Design documents: `docs/design/ground-truth.md`
(held-out oracle) and `docs/design/fixtures.md` (interfaces, invariants, pass gates, lab runbook,
consistent-cut 2-VM spec, DEFERRED items).

## Inventory

| Folder | What it is | Local tests |
|---|---|---|
| `journal_app/` | Benign HTTP journal service implementing the Uchron/ForkProof contract (`/health`, `/op` idempotent by key / blind retry duplicates, RAM-only `/hold` + `/flush`, `/journal`), seeded `client.py` driver, Uchron `replay_oracle.py`, ForkDiff `trace_diff.py`, 18 tests, README | `./journal_app/run-tests.sh` (~4 s) |
| `causal/` | Seeded causal trace generator (12–20 ordered events with dependency hints + typed failure predicate) and bounded replay/reducer driver (dependency-preserving, repeat-agreement, typed outcomes, budget → inconclusive, exact 1-minimal rule), 13 tests, README | `./causal/run-tests.sh` (~30 s) |
| `sentinels/` | Seeded harmless sentinel generator (cmdline/env/tmpfs/file + decoy + YARA rule), external-observer collector (`snapshot`/`compare`, no Volatility/YARA), strict scorer (`PASS`/`FAIL`/`INCONCLUSIVE`), Vol3+YARA findings converter, 17 tests, README | `./sentinels/run-tests.sh` (~3 s) |
| `oracle/` | `freeze_mid_connect.sh` (SIGSTOP mid-`SYN_SENT` helper), `hold_socket.py` (ESTABLISHED hold-open helper), `score_legacy_analysis.py` (read-only legacy 20-row scorer: 15/20, failed rows kept), README | run via top-level `run-tests.sh` |
| `consistent_cut/` | Deterministic 2-VM consistent-cut model + checker (coordinated vs uncoordinated, witness contiguity, fail-closed), 8 tests, README | `python3 -m unittest -v test_cut` (~0.1 s) |

Run everything (loopback, ~35 s):

```bash
./scenario/fixtures/run-tests.sh
```

## Safety

- No real malware, exploit payloads, real C2, or third-party targets.
- Local tests bind loopback only and use temporary directories; sentinel sleepers are `sleep`/`time.sleep`
  processes and two nonce text files; `generate.py stop` removes only manifest-recorded processes
  (guarded by cmdline/env marker) and files.
- No secrets: the observer collects only `TWIN_SENTINEL_*` environment variables (never full env).
- Guest requirements: POSIX `sh`, `ps`, coreutils (`sha256sum`/`tr`/`awk`), `/proc` on Linux; the
  `vx`/`ssh` transports need `vx` on the host (OCI) or host→guest SSH (`~/.ssh/twin_efi`, EFI).
  Guest `python3` is not required for the sentinel generator/collector on the lab path.

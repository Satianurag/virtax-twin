# Held-out ground-truth oracle design

Status: **DESIGN + local offline validation** (2026-12-30, HOME-139/FIXTURES lane). The fixture
apps and scripts are real and tested on loopback (`scenario/fixtures/`); the boxd lab runs of the
new suite are **DEFERRED** to the lab wave. Nothing here changes the existing measured 15/20 rows.

This document specifies an external-observer ground-truth oracle for the controlled scenario and
the new fixture suite. Its purpose is to (a) score forensic findings against truth collected
independently of Volatility/YARA, (b) remove the timing flake that produced the only misses in the
current 20 analysis rows (5 × `linux.sockstat`), and (c) keep the old failed rows honest and
clearly separated from the new suite.

## 1. Why a held-out oracle

Today's ground truth (`scenario/ground_truth.json`, C4 in `docs/claims.md`) is a fixed expectation
table checked by `twin analyze`: banner, pslist, bash history, sockstat `SYN_SENT` to the mock C2,
malfind empty, YARA rule hit. On the 20 evidence-program rows (`results/boxd/analysis.csv`,
`ep-aa-001..020`) the full match is **15/20**; banner/pslist/bash/malfind/YARA are 20/20 and
`linux.sockstat` is 15/20 (2 runs showed the beacon socket in `CLOSE`, 3 runs had no beacon TCP
socket at dump time — `docs/evidence-program.md` §2 note).

Three weaknesses of a fixed expectation table:

1. **It is known to the detector.** A fixed marker string and fixed expectations can be matched by
   any tool that has seen the table; the oracle does not prove the detector found what was actually
   there in *this* run.
2. **The sockstat expectation is phase-sensitive.** The benign beacon's blocking `connect()` to the
   unreachable cross-network mock C2 cycles, and the dump lands ~33 s after a fork from a point
   taken at an arbitrary phase. `linux.sockstat` reported the true state; the fixed expectation was
   timing-sensitive.
3. **The analysis output is its own witness.** Comparing Volatility/YARA output to a table derived
   from the same scenario description is weaker than comparing it to an independent observer that
   reads the target's kernel/filesystem state.

The held-out oracle fixes all three without weakening the predicate:

- **Seeded, held-out truth.** Nonces are generated from a seed held by the fixture harness
  (`scenario/fixtures/sentinels/generate.py`), planted in the target, and never given to the
  analysis pipeline. The analysis sees only the memory dump and its own fixed tooling
  (Volatility 3 + YARA). Truth is collected by an **external observer**
  (`scenario/fixtures/sentinels/collect.py`) that reads the target's own kernel/filesystem state
  (processes + cmdlines, `TWIN_SENTINEL_*` env, file hashes, TCP socket states) and **never calls
  Volatility or YARA and never reads analysis output**.
- **Deterministic socket state.** Instead of relaxing `SYN_SENT`, freeze the beacon mid-connect
  (`SIGSTOP`) before capture so the socket is genuinely `SYN_SENT` at the point, or hold a
  connection open in a known `ESTABLISHED` state (§5).
- **Strict scoring.** Missing evidence is never a pass: `score.py` returns `PASS` only on positive
  matches with complete truth, `FAIL` on contradiction/missing-in-present-channel, and
  `INCONCLUSIVE` when evidence is missing/unusable (§4).

## 2. Independence and held-out guarantees

| Guarantee | How it is enforced |
|---|---|
| Observer independent of analysis | `collect.py` runs a POSIX `sh` probe on the target (Linux `/proc`, `ps`, `lsof`, `sha256sum`) and parses on the host. Its code path has no Volatility/YARA invocation; the truth JSON records `observer.independent_of: ["volatility3","yara"]`, `no_volatility: true`, `no_yara: true`, `forbidden_tools_called: []`, plus `probe_sha256`. |
| Truth not derived from findings | Truth is built by `collect.py compare` from `before`/`after` snapshots + manifest only; `score.py` is the only place findings are read, after truth is frozen. |
| Seed held out from the detector | `generate.py --seed S` derives all nonces deterministically; the seed lives in the manifest on the host/observer side. Analysis gets only the dump and a YARA rule file generated from the same manifest (`sentinels.yar`) at analysis time. |
| Nonces are unguessable and unique | `TWIN_SENTINEL_<KIND>_<32 hex>` from a seeded PRNG (`random.Random(seed).getrandbits(128)`), one per channel (cmdline, env, tmpfs, file) plus a **decoy** nonce that is never written to the target. |
| Truth complete before scoring | `compare` validates that every manifest sentinel is observed in the `after` snapshot (pid+cmdline nonce, exact env value, file hash + nonce presence, expected socket); any miss sets `complete:false`, exits 2, and scoring forces `INCONCLUSIVE` (§4). |
| No secret capture | The probe collects only environment variables starting with `TWIN_SENTINEL_` (never full environments); sentinel files are `0600` text files; no dumps or keys are read. |
| Fail-closed on transport | Probe output must contain `OBSERVER_PROBE_V1` and `OBSERVER_PROBE_END` and exit 0; otherwise `collect.py` errors and no truth is produced. |

## 3. What the observer collects (before/after truth)

### 3.1 Channels

| Channel | Observed truth | Collector implementation | Analysis channel it scores |
|---|---|---|---|
| Process list | `pid`, `comm` for all processes; full `cmdline` (Linux `/proc/<pid>/cmdline`; macOS `ps`) | probe `PROC` lines | `pslist` (+ `cmdline`/`psaux`) |
| Cmdline nonce | seeded nonce in the cmdline of a harmless `sh -c 'sleep TTL & wait' twin-sentinel-cmdline <nonce>` process | probe `PROC` | `cmdline` (Vol3 `linux.psaux`/`linux.cmdline`) |
| Env nonce | `TWIN_SENTINEL_ENV=<nonce>` in the environment of a harmless sleeper | Linux `/proc/<pid>/environ`; macOS `ps eww` (local tests use a Python sleeper because macOS `ps` does not expose `/bin/sh` env) | `envars` (Vol3 `linux.envars`) |
| File hashes | path, exists, size, sha256, nonce-present for a tmpfs file (`/dev/shm`, memory-backed) and a disk file (`<workdir>/files`) | probe `FILE` lines (`sha256sum`/`shasum`, `grep -F`) | tmpfs nonce → `yara`; disk file → `files` (only in `--scope full`) |
| Socket states | `pid`, `comm`, `local`, `remote`, `state` for TCP sockets mapped to pids | Linux `/proc/net/tcp{,6}` + `/proc/<pid>/fd` inode map; macOS `lsof -nP -a -p <pid> -iTCP` (local tests) | `sockstat` (Vol3 `linux.sockstat`) |
| Decoy nonce | `TWIN_SENTINEL_DECOY_<32 hex>` never written to the target | manifest only | `absent` across all findings (primary channel `yara`) |
| Malfind negative control | no injected code expected for benign userland fixtures | — | `malfind` must be empty |

The observer also records the exact `before`/`after` snapshots (processes, env, files, sockets) and
a diff: processes added/removed, files added/changed/removed, sockets added/removed and state
changes, and `nonces_observed_after` per channel.

### 3.2 Transports and exact commands

`collect.py` (and `generate.py`) support three transports; the same POSIX `sh` probe runs on the
target in all cases:

- **local** — loopback tests on the host: probe is fed on stdin (`/bin/sh -s`) so nonce strings never
  appear in a probe process cmdline.
- **vx** (OCI guests) — `vx machine exec <machine> -- sh -c "echo <base64-probe> | base64 -d | sh"`
  (base64 keeps nonces out of the exec cmdline). The host needs `vx` configured for the cluster
  (as in the P0/P1 scripts).
- **ssh** (EFI guests; EFI has no virtax guest channel) —
  `ssh -i ~/.ssh/twin_efi -o BatchMode=yes twin@<ip> sudo sh -s < probe.sh`.

Concrete host commands for a lab run (replace ids/ips):

```bash
# 1. plant sentinels on the victim (host side; artifacts written on the target)
python3 scenario/fixtures/sentinels/generate.py --seed 42 \
    --transport vx --machine "$VICTIM" \
    --workdir /var/tmp/twin-sentinel-42 --out "$CASE/sentinels.json"
#    EFI: --transport ssh --ssh-target twin@10.64.0.3 --ssh-key ~/.ssh/twin_efi

# 2. baseline snapshot BEFORE the incident step (after sentinel placement)
python3 scenario/fixtures/sentinels/collect.py snapshot \
    --manifest "$CASE/sentinels.json" --phase before --out "$CASE/before.json" \
    --transport vx --machine "$VICTIM"

# 3. incident step (existing benign harness / beacon / journal activity) + deterministic socket (§5)

# 4. snapshot AFTER the incident, AT capture time (socket pid/remote optional)
python3 scenario/fixtures/sentinels/collect.py snapshot \
    --manifest "$CASE/sentinels.json" --phase after --out "$CASE/after.json" \
    --transport vx --machine "$VICTIM" \
    --socket-pid "$BEACON_PID" --socket-remote 10.64.0.2:4444

# 5. freeze observer truth (fail-closed: exit 2 if any sentinel/socket was not observed)
python3 scenario/fixtures/sentinels/collect.py compare \
    --manifest "$CASE/sentinels.json" --before "$CASE/before.json" \
    --after "$CASE/after.json" --out "$CASE/truth.json" --scope memory

# 6. capture -> fork acq on fresh egress-none net -> AVML -> Vol3 + YARA (existing twin stages),
#    with the sentinel YARA rule added to the rule set:
#    yara -s -w "$CASE/sentinels.yar" dump.lime > "$CASE/analysis/yara.txt"
#    vol -s "$ISF" -f dump.lime linux.pslist  > "$CASE/analysis/pslist.txt"
#    vol -s "$ISF" -f dump.lime linux.psaux   > "$CASE/analysis/psaux.txt"
#    vol -s "$ISF" -f dump.lime linux.envars  > "$CASE/analysis/envars.txt"
#    vol -s "$ISF" -f dump.lime linux.sockstat> "$CASE/analysis/sockstat.txt"
#    vol -s "$ISF" -f dump.lime linux.malfind > "$CASE/analysis/malfind.txt"

# 7. convert analysis outputs -> findings JSON -> strict score
python3 scenario/fixtures/sentinels/findings_from_vol.py \
    --dir "$CASE/analysis" --fixture-id "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["fixture_id"])' "$CASE/truth.json")" \
    --out "$CASE/findings.json"
python3 scenario/fixtures/sentinels/score.py --truth "$CASE/truth.json" --findings "$CASE/findings.json"
```

`--scope memory` (used above for a Vol3+YARA memory-dump analysis) marks the disk-file hash
expectation optional because disk file content is not guaranteed to be memory-resident; `--scope
full` (default) requires a `files` findings channel (`findings_from_vol.py --files-json` or a disk
analysis) and otherwise scores `INCONCLUSIVE`, never `PASS`.

### 3.3 Snapshot and truth schemas

`twin-observer-snapshot-v1` (one per phase) contains: `fixture_id`, `phase`, `collected_utc`,
`transport`, `target` (`machine`/`ssh_target`/`hostname`/`uname`), `observer` (`tool`,
`independent_of`, `forbidden_tools_called`, `method`, `probe_sha256`), `manifest_sha256`, `focus`
(`manifest_pids`, `socket_pids`, `socket_remote`, `env_prefix`, `extra_files`), `processes`,
`env`, `files`, `sockets`.

`twin-observer-truth-v1` contains: `fixture_id`, `created_utc`, `scope`, `complete`, `errors`,
`observer`, `manifest` (`sha256`, `seed`, `nonces`, `yara_rule`), `before`, `after`, `diff`,
`expectations` (typed list), `verdict_rule`.

Expectation types produced by `compare`:

| `id` | `kind` | `channel` | Required |
|---|---|---|---|
| `cmdline-<pid>` | `process_cmdline` (pslist pid + cmdline nonce) | pslist + cmdline | yes |
| `env-<pid>` | `process_env` (pslist pid + envars nonce) | pslist + envars | yes |
| `file-tmpfs` | `string_in_memory` (tmpfs nonce in YARA matches) | yara | yes |
| `file-disk` | `file_hash` (path + sha256) | files | `--scope full` only |
| `socket-<pid>-<remote>-<state>` | `socket` (pid + remote + state) | sockstat | yes when `--socket-pid` is passed |
| `decoy-absent` | `absent` (decoy nonce nowhere in findings) | yara (+ all strings) | yes |
| `malfind-empty` | `empty` | malfind | yes |

## 4. Strict pass / fail / inconclusive rules

`scenario/fixtures/sentinels/score.py` compares a truth document with a
`twin-analysis-findings-v1` document. Findings declare a `channels` map (`ok` / `missing` /
`error`) and optional `incomplete_channels`.

**Per-expectation verdict:**

- **PASS** — the channel is `ok` and the expected item is positively matched: pid in `pslist` and
  nonce in the `cmdline`/`envars` row for that pid; nonce present in a YARA match string; socket row
  with matching pid, remote and normalized state (`SYN_SENT` = `SYN-SENT`); disk file path with
  exact sha256; decoy nonce absent from every string in the findings document; `malfind` list empty.
- **FAIL** — the channel is `ok` and the item is contradicted or missing: pid absent, nonce
  absent, channel present with an empty list, wrong socket state/remote, wrong file hash, decoy
  nonce found anywhere, `malfind` non-empty, wrong YARA rule.
- **INCONCLUSIVE** — the evidence cannot decide: channel `missing` or `error`, channel listed in
  `incomplete_channels`, findings declared the channel `ok` without rows, unknown expectation kind.

**Per-fixture verdict:**

1. If truth `complete` is `false` → `INCONCLUSIVE` (reasons include `observer_truth_incomplete`
   and the truth errors) — never `PASS`.
2. If findings `fixture_id` is present and differs → `INCONCLUSIVE`.
3. Otherwise evaluate expectations; optional expectations are reported but do not affect the
   verdict. Any required `FAIL` → `FAIL`; else any required `INCONCLUSIVE` → `INCONCLUSIVE`; else
   `PASS`.

**Batch exit codes:** `0` all fixtures `PASS`; `1` any `FAIL`; `2` no `FAIL` and any
`INCONCLUSIVE`; `3` error. Text output prints one block per fixture plus `SUMMARY fixtures=…
pass=… fail=… inconclusive=…`; `--json-out` writes the full result.

**Why this is strict enough:** missing evidence is never a pass (`missing` channel →
`INCONCLUSIVE`), an empty-but-present channel is a real miss (`FAIL`), a contradiction anywhere in
the findings fails the fixture (decoy), and incomplete observer truth can never pass. The test
suite (`scenario/fixtures/sentinels/test_sentinels.py`, 17 tests) exercises each branch, including
the real P0 analysis outputs through `findings_from_vol.py`.

## 5. Deterministic socket observation (without relaxing the oracle)

### 5.1 Root cause of the 15/20

In the 20 evidence-program rows (`results/boxd/analysis.csv`), 5 rows missed only
`linux.sockstat`: 2 rows showed the beacon's socket in `CLOSE` (`ep-aa-016`, `ep-aa-017`) and 3 rows
had no beacon TCP socket in the dump (`ep-aa-004`, `ep-aa-005`, `ep-aa-019`). On EFI, `acq1` and
`acq2` had 0 TCP rows for the beacon; `acq3` recovered the row
`beacon 13859 fd 3 TCP 10.64.0.5:49076 → 10.64.0.2:4444 SYN_SENT` only after the beacon was
`SIGSTOP`-frozen mid-connect (`results/boxd/p1-acq3-summary.txt`).

Cause: the benign beacon's blocking `connect()` to the unreachable cross-network mock C2 cycles
(`SYN_SENT → timeout/close → retry`), and the dump is taken ~33 s after the fork from a point
captured at an arbitrary phase of that cycle. `linux.sockstat` reported the true state; the
expectation `SYN_SENT` was phase-sensitive. The honest fix is to make the phase deterministic, not
to accept "any state" or drop the row.

### 5.2 Option A (primary): SIGSTOP-freeze the beacon mid-`SYN_SENT`

Exact sequence on the victim (before `vx machine capture`):

```bash
# On the victim (OCI: vx machine exec "$VICTIM" -- bash -s < scenario/fixtures/oracle/freeze_mid_connect.sh ...
#              EFI: ssh -i ~/.ssh/twin_efi twin@10.64.0.3 sudo bash -s < ...):
BEACON_PID=$(pgrep -x beacon | head -1)
# waits for pid+SYN_SENT toward 10.64.0.2:4444 (ss -Htanp, /proc fallback), SIGSTOPs, verifies
bash freeze_mid_connect.sh "$BEACON_PID" 10.64.0.2:4444 30
# -> {"frozen":true,"pid":13859,"local":"10.64.0.3:4xxxx","remote":"10.64.0.2:4444",
#     "state":"SYN_SENT","process_state":"T","fd":3,"method":"ss","attempts":..,
#     "elapsed_ms":..,"syn_retries":"6"}
# record freeze UTC + the JSON line in the run evidence; then capture immediately:
T0=$(date +%s%3N); vx machine capture "$VICTIM" --json > point.json; T1=$(date +%s%3N)
# record capture_ms = T1 - T0 (gate: <= 10000 ms; target < 1000 ms)
# fork acq on a fresh egress-none network, run AVML, copy out, analyze as usual
# after the point is captured, resume the original and verify it is running:
bash freeze_mid_connect.sh --resume "$BEACON_PID"
# -> {"resumed":true,"pid":13859,"process_state":"S"}
```

What the script does (`scenario/fixtures/oracle/freeze_mid_connect.sh`):

1. Polls every 50 ms (timeout 30 s) for `<pid>` having a TCP socket in `SYN_SENT` toward
   `<remote_host:port>`: `ss -Htanp` if available, else `/proc/<pid>/net/tcp` + `/proc/<pid>/fd`
   inode matching (no `ss` required).
2. Sends `SIGSTOP` to `<pid>`, waits 50 ms, re-verifies the process state starts with `T` and the
   socket is still `SYN_SENT`; prints one JSON line; exits 0 only if both hold.
3. `--resume <pid>` sends `SIGCONT` after the point is captured.

Oracle expectation for this run: a `linux.sockstat` row matching **pid = beacon pid**, **remote =
`<c2 ip>:4444`**, **state = `SYN_SENT`**. The match deliberately does **not** pin the local
address: the fork gets a new address on its fresh network (`acq3`: `10.64.0.5:49076`), so the
oracle matches on pid/remote/state and records the local address as informational. The observer
captures the socket truth at `after` snapshot time via `collect.py snapshot --socket-pid <beacon
pid> --socket-remote 10.64.0.2:4444`; if no such socket is observed the truth is incomplete and
the fixture is `INCONCLUSIVE` (never pass).

**Why this is still honest:**

- The freeze happens **before** the point is captured; the observer independently records the
  kernel's socket state (`ss` or `/proc/net/tcp`) and the process state (`T`) at that moment. The
  point then captures a process that is genuinely stopped while its kernel socket is genuinely in
  `SYN_SENT`.
- The oracle predicate is **not weakened**: it still requires the `SYN_SENT` row toward the mock
  C2. The 5 old failed rows were not frozen and stay failed under legacy oracle v1 (§6).
- The freeze is an operator action on a benign lab process, recorded with timestamps and the exact
  observed state in the evidence bundle; it does not modify memory contents, files, or the
  network configuration. `SIGSTOP`/`SIGCONT` are ordinary process states.
- Timing gates keep it meaningful: the socket's SYN retry window is bounded by
  `net.ipv4.tcp_syn_retries` (recorded; default 6 ≈ 127 s). Gates: freeze→point-captured ≤ 10 s
  (target < 1 s) and point→dump ≤ 90 s (the AVML wall was 30–52 s in measured runs). If a gate is
  exceeded, or `freeze_mid_connect.sh` exits non-zero, the run is `INCONCLUSIVE` and retried; it is
  never counted as a pass.
- The old timing-sensitive behavior remains visible as a negative control: an unfrozen run with
  no `SYN_SENT` socket at `after` snapshot time produces an incomplete truth → `INCONCLUSIVE`, not
  pass.

### 5.3 Option B (alternative): hold a connection open in `ESTABLISHED`

When a signal is undesirable, or when testing `ESTABLISHED` visibility rather than `SYN_SENT`:

```bash
# listener on the mock-C2 machine (or loopback for a local test)
python3 scenario/fixtures/oracle/hold_socket.py listen --host 0.0.0.0 --port 4444 \
    --log /var/log/hold_listener.jsonl
# on the victim: connect, send one benign marker line, sleep holding the socket ESTABLISHED
python3 scenario/fixtures/oracle/hold_socket.py connect --host 10.64.0.2 --port 4444 \
    --nonce TWIN_HOLD_<run-id> --ttl 3600 --log /var/log/hold_client.jsonl
# -> HOLD_CONNECT_READY pid=<pid> local=<ip:port> remote=10.64.0.2:4444 nonce=... ttl=3600
```

The listener accepts and never replies; the client sleeps holding the socket open, so it is
`ESTABLISHED` for the whole window. The observer snapshots with `--socket-pid <client pid>
--socket-remote 10.64.0.2:4444`; the oracle expectation is pid + remote + state `ESTABLISHED`.
This is honest because it is a real TCP connection in a known state, recorded before capture; it is
a **separate fixture variant** (expectation `ESTABLISHED`), not a relaxation of the `SYN_SENT`
expectation. Local loopback validation of the observer/score path is in
`test_sentinels.py::SocketTruthTests`.

## 6. Scoring the existing 20 rows and the new suite (old vs new, clearly separated)

### 6.1 Legacy oracle v1 — the existing 20 acquisition/analysis rows (kept unchanged)

The existing rows in `results/boxd/analysis.csv` (`trial_id` `ep-aa-001..020`) were measured with
the fixed expectation table and the unfrozen beacon. They are scored **as recorded** by
`scenario/fixtures/oracle/score_legacy_analysis.py` (read-only; the CSV is never rewritten):

```
LEGACY-ORACLE-V1 rows=20 full_match=15/20 (75.0%) banner=20/20 pslist=20/20 bash=20/20
  sockstat=15/20 malfind=20/20 yara=20/20
LEGACY-ORACLE-V1 failed_rows=ep-aa-004,ep-aa-005,ep-aa-016,ep-aa-017,ep-aa-019
```

- Failed rows are kept and reported with the failed check (`sockstat` only); the script also
  cross-checks the CSV's own `ground_truth_match` column against the computed predicate (0
  mismatches on the current CSV).
- Legacy rows outside the selection (`p0-home324`) are listed as excluded, not folded in.
- Legacy oracle v1 stays labelled **legacy-v1**; it is not re-scored under oracle v2 and its
  failed rows are not deleted.

### 6.2 Held-out oracle v2 — new suite (separate table)

The new suite uses sentinel truth + deterministic socket freeze (or hold-open) + strict scoring:

| Field | Legacy oracle v1 (existing) | Held-out oracle v2 (new suite) |
|---|---|---|
| Rows | `results/boxd/analysis.csv` `ep-aa-001..020` (kept) | new runs, separate output dir/CSV |
| Truth source | fixed expectation table (`scenario/ground_truth.json`) | external observer snapshots + seeded nonces (`twin-observer-truth-v1`) |
| Socket state | unfrozen beacon; `SYN_SENT` expectation timing-sensitive | `SIGSTOP`-frozen mid-`SYN_SENT` (or hold-open `ESTABLISHED`) recorded by observer |
| Scoring | legacy predicate (15/20; 5 failed rows kept) | strict `PASS` / `FAIL` / `INCONCLUSIVE` per fixture (`score.py`), incomplete truth never passes |
| Reported as | **Legacy v1: 15/20** (banner/pslist/bash/malfind/YARA 20/20; sockstat 15/20) | **Held-out v2: P/N pass, F/N fail, I/N inconclusive** with per-check breakdown |

Rules for reporting:

1. Never merge legacy and new rows into one rate; report both labelled tables side by side.
2. Never overwrite `results/boxd/analysis.csv` or `scenario/ground_truth.json` from this lane; the
   new suite writes to a new directory (e.g. `results/boxd/fixtures/`) owned by the lab-wave run.
3. Any `INCONCLUSIVE` in the new suite is reported as inconclusive, never as pass and never
   silently dropped; any `FAIL` is reported with the failed expectation id and detail.
4. The oracle version, truth file hash, manifest seed, sentinel rule hash, freeze JSON and timing
   gates are recorded alongside each new row.

### 6.3 Suggested new-suite size and cost

- **N ≥ 20** frozen-socket runs (one sentinel fixture per run with a fresh seed) is the minimum to
  compare like-for-like with the 20 legacy rows; N=20 at ~2–3 min per full capture→fork→AVML→
  analyze cycle is ~40–60 min of lab time on one boxd machine (estimate; the existing evidence
  program measured 130–155 s per acquisition/analysis run on twin-a and ~4.5–6.5 min for a full
  incident loop on twin-b). Local fixture tests cost $0 (~35 s total) and require no boxd machine.
- Recommended first lab pass: N=5 frozen-socket (`SYN_SENT`) + N=5 hold-open (`ESTABLISHED`) to
  validate the oracle end to end before spending N=20.

## 7. Honest limits and DEFERRED items

- **Observer view is guest-level.** Truth comes from the target's kernel/filesystem (`/proc`,
  `ps`, `lsof`, file reads) over `vx machine exec` or host→guest SSH — not from the hypervisor. It
  does not prove the memory dump is complete or bit-exact; it proves what existed in the guest at
  the `after` snapshot and that the analysis findings match (or fail to match) it.
- **Timing of the `after` snapshot.** The observer records the `after` snapshot at capture time;
  between the snapshot and the point capture only the freeze (no state change) happens. The
  freeze JSON and snapshot timestamps are recorded so the sequence is auditable.
- **Page-cache caveat.** The disk-file nonce is not guaranteed to be in RAM; it is required only
  under `--scope full` (disk/files analysis). The tmpfs nonce lives in memory (`/dev/shm`) and is
  expected in YARA matches; a tmpfs file could theoretically be swapped, but the lab guest has no
  swap configured.
- **Volatility plugin coverage.** `findings_from_vol.py` maps `linux.psaux`→`cmdline`,
  `linux.envars`→`envars`, `linux.sockstat`→`sockstat`, `linux.malfind`→`malfind`, and
  `yara -s`→`yara`. If a plugin was not run, its channel is `missing` → `INCONCLUSIVE` (not pass).
  The OCI LA57 path still needs `vol5.py`; the EFI path uses stock Vol3 + the Debian ISF.
- **Freed-page copies.** YARA can hit stale copies of strings; the sentinel nonces are planted
  before capture and the decoy is never written, so any decoy hit is a contradiction/false
  positive. The disk-file hash check is not a memory check.
- **Freeze limits.** `freeze_mid_connect.sh` requires permission to signal the beacon (root on the
  guest via `vx exec`/`sudo`), and the point must be captured within the SYN retry window
  (`tcp_syn_retries`, recorded). If the socket is not observed, the script exits 1 and the run is
  inconclusive. The live freeze path was proven on twin-b EFI (`acq3`); the exact script is
  validated locally for syntax/hex-conversion/resume and is a lab-wave re-run item.
- **Local macOS differences (tests only).** No `/dev/shm` (manifest records `storage:
  dir-fallback`), `ps`/`lsof` fallback instead of `/proc`, env sentinel uses a Python sleeper
  because macOS `ps` does not expose `/bin/sh` environments. Lab guests are Linux and use `/proc`.
- **DEFERRED to the lab wave:** N≥20 boxd runs of the new suite on twin-a (OCI) and twin-b (EFI);
  fresh `SIGSTOP` freeze via this exact script; `linux.envars` + sentinel YARA rule in the
  `twin analyze` plugin set; writing `results/boxd/fixtures/` rows; OCI image packaging; any
  change to `scenario/ground_truth.json` (owned by the hardening thread).

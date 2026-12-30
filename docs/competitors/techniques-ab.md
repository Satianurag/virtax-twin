# Technique specs — lanes A (causal replay / application correctness) and B (forensics / privacy / isolation)

_HOME-333 (report HOME-136). Companion to [`registry-ab.json`](registry-ab.json) and [`registry-ab.md`](registry-ab.md). Research and specs only: **nothing in this document has been run on twin-a or twin-b**; every experiment is `NOT REPRODUCED YET`. This thread was device-only and did not wake or spend any boxd machine._

## 0. Rules for every experiment

- **No unmeasured claim.** A technique enters `docs/claims.md` only after its lab experiment meets every pass gate on the named host with the stated N, raw rows committed under `results/boxd/` (or `results/local/` for local-only, explicitly labelled), and host + CPU steal recorded. Until then, wording stays `TODO(evidence)` or `DESIGN`.
- **Failures stay in the table.** Failed rows are kept and counted (the existing C4 `linux.sockstat 15/20` precedent). Never round a failed trial away; never call an N=1 run a median/p95.
- **Pass / fail / inconclusive.** Pass = every gate met at N. Fail = any gate or invariant violated. Inconclusive = infrastructure failure, timeout/budget exhaustion before N, or conflicting strict replays; report observed N and reason, never extrapolate and never count as pass.
- **Hosts.** `twin-a` = boxd 16 vCPU / 32 GiB, OCI Linux primary path (`vx machine exec` transport; AVML 0.21.0 in fork; Volatility 3 2.28.2 via LA57 `vol5.py`; YARA 4.5.0; analysis currently runs on the boxd host, not an isolated analyst machine — keep that honest limit in every result). `twin-b` = boxd EFI Debian 13 (host→guest SSH transport; stock Vol3 + Debian dbgsym ISF). Controlled benign scenario only (DVWA, benign beacon, local mock C2, YARA rule; never real malware/C2).
- **Isolation.** Every experiment fork uses a fresh network with explicit `--egress eth0=none` and no public ports. Same-network reachability is a **negative control**, not isolation: egress rules are outbound-internet only and per net device (`docs/claims.md` N6). Cleanup returns the cluster to 2 base machines / 0 points / 1 network / 6 disks (or the scenario's recorded baseline).
- **Secrets and dumps.** Never commit keys, dumps, or raw secret values. Dumps stay off the repo and are deleted after hashing/analysis unless explicitly retained in a private case dir; reports use redaction (T7).
- **Licensing.** Twin is Apache-2.0 (`LICENSE`, `NOTICE`). No code is copied from any competitor repo. MIT/Apache-2.0 repos would allow reuse with attribution in `NOTICE`; **RewindLens is UNLICENSED (all rights reserved)** and **PointSafe has no LICENSE file at the pinned commit** — for both, concept only, independent implementation. Rewind's `guard/guard.bpf.c` and `test/server/guard.bpf.c` are GPL-2.0-only and must never be copied. All proposed changes below are new/edited Rust or shell in this repository.
- **Experiment IDs** map 1:1 to the registry rows:

| Lab ID | Competitor row | Technique (this doc) | Priority | Status |
|---|---|---|---|---|
| LAB-A1 | A1 Uchron | T6 quiesce barrier + never-attacked vs patched response equivalence | P1 | NOT REPRODUCED YET |
| LAB-A2 | A2 RewindLens | T5 bounded dependency-aware causal reduction + strict confirmations + multi-mark provenance | P1 | NOT REPRODUCED YET |
| LAB-A3 | A3 ForkProof | T3 cold-restored disk-only control + lost-reply / blind-vs-idempotent retry | P1 | NOT REPRODUCED YET |
| LAB-A4 | A4 ForkDiff | T2 canonical response diff + first divergence + isolation marker | P0 | NOT REPRODUCED YET |
| LAB-A5 | A5 Fission | T11 actual-vs-logical memory accounting (scale/consistent-cut DEFERRED) | P2 | NOT REPRODUCED YET |
| LAB-A6 | A6 Multiverse | multi-VM TCP cut ledger | defer | NOT REPRODUCED YET — DEFERRED |
| LAB-B1 | B1 Rewind | T4 multi-mark fork fidelity + sibling pairwise isolation matrix + 100-save retention/reopen | P0 | NOT REPRODUCED YET |
| LAB-B2 | B2 Plainsight | T1 randomized harmless sentinel guest-truth validation + strict/between scoring | P0 | NOT REPRODUCED YET |
| LAB-B3 | B3 Underglass | T8 damaged-dump negative controls (host-side reader DEFERRED) | P2 | NOT REPRODUCED YET |
| LAB-B4 | B4 Shade | ML classifier / 30–40 µs / zero-inspection telemetry | defer | NOT REPRODUCED YET — DEFERRED |
| LAB-B5 | B5 PointSafe | T7 redaction engine + SARIF/HTML reports + fail-on | P1 | NOT REPRODUCED YET |
| LAB-B6 | B6 Kiln | T9 in-toto v1 Statement + DSSE export/verify | P2 | NOT REPRODUCED YET |
| LAB-B7 | B7 Mitosis | T10 RFC 3161 timestamp over ledger checkpoint/head | P1 | NOT REPRODUCED YET |

**Top-5 by value for the deadline (2027-01-02 23:59 CET):** T1 (LAB-B2) → T2 (LAB-A4) → T4 (LAB-B1) → T3 (LAB-A3) → T5 (LAB-A2). T6/T7/T10 are cheap P1 follow-ups; T8/T9/T11 are P2. Everything else is deferred.

---

## T1 — Randomized harmless sentinel guest-truth validation

**Source:** Plainsight (`arasakaxx/plainsight`, pinned `0450ee17d3ce5f0ece31d12073b9a71c127bc37b`, Apache-2.0; concept only / independent implementation). **Lab:** LAB-B2. **Priority:** P0. **Registry:** A/B row B2.

### Algorithm and interface
Inside the disposable acquisition fork, immediately before AVML:
1. Plant harmless randomized sentinels: a process with a random name (`TWINSENT_<8 hex>`, script `sleep 100000 & wait`), a random listening TCP port in 20000–29999 (and optionally one UDP port, one loopback-only port, one process under `nobody`, one `SIGSTOP`-ped process, one zombie — Plainsight's `sentinel.sh` shape, trimmed to what Vol3 plugins read).
2. Read the guest's own truth from `/proc` **before** and **after** AVML: process table lines `pid ppid uid state threads name`, sockets per netns (`tcp tcp6 udp udp6` with local port and inode), modules, command lines (base64, bounded 4096 B). Hash each truth file.
3. Run AVML and copy out as today (`twin acquire`), verify sha256 + provenance marker as today.
4. Run `twin analyze` (Vol3 `linux.pslist`, `linux.psaux`, `linux.sockstat`, `banners`, `linux.bash`, `linux.malfind` + YARA). Compare:
   - `sentinel_process` must appear in `linux.pslist`/`linux.psaux` with the right PID/name;
   - `sentinel_port` must appear in `linux.sockstat` as LISTEN;
   - `strict_match` = Vol3 agrees with **both** before and after truth on the sentinel (and on the scenario's stable ground-truth lines);
   - `between_match` = agrees with at least one of before/after;
   - existing static expectations (banner, beacon pslist, bash history, malfind empty, YARA) remain, and the timing-sensitive beacon `SYN_SENT` expectation stays recorded separately as measured, not silently dropped.

Proposed interface:
```
twin truth --fork <fork-id> --plant [--processes 1] [--port-range 20000-29999] --out <truth-before.json>
twin acquire --fork <fork-id> ... --out <mem.lime>
twin truth --fork <fork-id> --read --out <truth-after.json>
twin analyze --dump <mem.lime> --isf ... --rules ... --guest-truth-before <truth-before.json> --guest-truth-after <truth-after.json> --out <analysis-dir>
```
New payload fields in the `analysis` ledger entry: `guest_truth_before_sha256`, `guest_truth_after_sha256`, `sentinel_process`, `sentinel_port`, `sentinel_pid`, `strict_match`, `between_match`, `pslist_truth_match`, `sockstat_truth_match`, `truth_missing_lines` (bounded).

### Inputs / outputs
- **Inputs:** acquisition fork id; sentinel count/range; truth JSON files; dump; ISF; YARA rules; existing scenario expectations.
- **Outputs:** before/after truth JSON (hashed), `analysis` payload fields above, per-run CSV columns, ledger entry, updated summary.md.

### Invariants
- Sentinel is harmless: `sleep`/`wait` only, no network egress, random name/port from the kernel RNG; planted only in the disposable fork, never on the original.
- Truth is read from the guest's own `/proc` before and after the dump; a missing answer counts as a miss, never as a pass.
- `strict_match` requires both before and after; `between_match` requires at least one.
- Failed/missing rows are kept in the CSV; `linux.sockstat` beacon `SYN_SENT` timing behaviour is still reported as measured.
- Dump never committed; sentinel processes killed with the fork cleanup.

### Pass gates
- `twin-a` OCI, N=20: 20/20 acquisition hash-match + provenance marker; 20/20 sentinel process present in Vol3 pslist/psaux; 20/20 sentinel listening port present in Vol3 sockstat; `strict_match` and `between_match` counts reported exactly (no target hidden); banner/bash/malfind/YARA 20/20 as today.
- 5 deliberately wrong truth answers (wrong name or wrong port) are scored as miss 5/5.
- `twin-b` EFI optional N=5 with the same harness over SSH (stock Vol3 + Debian ISF).

### Negative controls
- Wrong-answer controls (5/5 caught) prove the scorer can fail.
- Sentinel killed before AVML in 3 control runs: truth must show it absent and Vol3 must not show it; scorer must mark the sentinel expectation miss (not silently pass).
- A control run with no sentinel planted: `sentinel_process=null` and the run is excluded from the sentinel gate (reported separately).

### Lab experiment (LAB-B2)
- **Fixture:** existing `dvwa-beacon` OCI scenario on `twin-a`; new `scenario/guest/sentinel.sh` and `truth.sh` (independently written; Plainsight is Apache-2.0 but we do not copy); optional 5-image sweep (busybox/alpine/nginx/redis/python) only if time allows — not required for the gate.
- **Commands sketch:** `twin fork --point $POINT --name acq-truth-$i --network twin-truth-$i --egress eth0=none` → `twin truth --fork ... --plant` → `twin acquire --fork ...` → `twin truth --fork ... --read` → `twin analyze ... --guest-truth-before/after` → cleanup.
- **N:** 20 runs + 5 wrong-answer controls + 3 killed-sentinel controls on `twin-a`; optional 5 on `twin-b` EFI.
- **Pass/fail/inconclusive:** pass = all gates met at N=20 with exact counts; fail = any wrong-answer control passes, sentinel reaches the original, hash/marker fails, or sentinel process/port missing from Vol3 in a run where guest truth shows it present; inconclusive = fewer than 20 valid runs due to infra/timeouts (report N and reason, do not extrapolate).
- **Cost/time:** ~35–45 min sequential on `twin-a` (AVML ~31 s + analyze ~71 s per run) plus ~0.5 day code/tests. Pool fits one 2 GiB fork at a time comfortably.
- **Risks:** sentinel changes timing slightly (record it); random port collisions (retry port bind); procfs `st_size=0` pitfalls for environ (not used here); Vol3 sockstat may not list a socket in a netns edge case (record miss, investigate, do not tune away); avoid claiming host-module reading.

---

## T2 — Canonical response diff + first divergence + isolation marker

**Source:** ForkDiff (`Eren-dotcom/forkdiff-virtax`, pinned `a5704d54d6a24a76dd214e948dfd2be9583bcb19`, MIT) + Uchron response-equivalence idea (`Shenhan01-sys/uchron`, pinned `d0578661597e3d55e40a955b405511570f9a53f0`, Apache-2.0). Independent Rust implementation. **Lab:** LAB-A4. **Priority:** P0. **Registry:** A4.

### Algorithm and interface
```
canonicalize(value): recursively sort object keys; drop keys in VOLATILE = {timestamp, request_id, trace_id, duration_ms} (configurable per scenario); keep array order.
diff(a, b, path, out): objects → recurse over sorted union of keys (missing key = null); arrays → length diff at path.length + per-index; scalars → {path, a, b}.
compare_runs(run_a, run_b, isolation_suffixes):
  for each step i: diff(canonicalize(sa.response), canonicalize(sb.response))
  identical = diffs empty
  diff_count = len(diffs)
  first_divergence_step = diffs[0].step; first_divergence_name = diffs[0].step_name; first_divergence_path = diffs[0].path
  seeded_diff_isolated = diff_count > 0 and all(d.path ends with any isolation suffix)   # not vacuously true
  return {identical, diff_count, first_divergence_*, seeded_diff_isolated, isolation_suffixes, diffs (bounded)}
```
Run record per branch: `{trace, steps: [{step, name, request:{method,path,body}, response:{status, body}}]}`.
Integration:
- `src/diff.rs` (new): canonicalize, diff, compare_runs, unit tests.
- `src/p1.rs` `replay`: each branch runs a deterministic HTTP trace against the branch's service (or mock C2 HTTP control endpoint); store records under the stage dir; compare R2 vs R1b (and optionally R1 vs R2) and emit `response_diffs`, `first_divergence_step`, `first_divergence_path`, `seeded_diff_isolated`.
- `src/p1.rs` `remediate`: compare never-attacked baseline twin vs patched proof twin (with T6) and patched vs unpatched; same fields.
- `src/main.rs`: `twin diff <a.json> <b.json>` standalone.

### Inputs / outputs
- **Inputs:** deterministic HTTP trace JSON (fixed catalogue, integer cents, sequential IDs, no timestamps/random/version strings in traced responses); run records from two branches; volatile field list; isolation suffixes (e.g., seeded field names or expected attack-artifact field names).
- **Outputs:** diff JSON (`identical`, `diff_count`, first divergence step/name/path, `seeded_diff_isolated`, bounded diffs); payload fields in `replay`/`remediate`; ledger entry; tests.

### Invariants
- Canonicalization is deterministic and key-order-insensitive; volatile-field changes alone never count as a behavioural diff.
- Diff ordering is stable (step order, sorted keys, index order).
- `seeded_diff_isolated` is `false` when `diff_count == 0` (avoid ForkDiff's vacuous `all([]) == True`).
- Full response bodies are not sealed into the ledger — only hashes and diff summaries; previews pass through redaction (T7).

### Pass gates
- Unit tests: shuffled keys → identical; changed volatile field → identical; changed non-volatile field → exact path; array length change → `.length`; nested path; isolation true only when all paths end in allowed suffixes; `diff_count=0` → `seeded_diff_isolated=false`.
- `twin-a` OCI, N=20: fixed 6-step trace on 3 forks from one point; v1/v1 control → 0 diffs 20/20; seeded v1/v2 regression → 6 diffs, first divergence at step 3 `apply_save10`, expected paths, `seeded_diff_isolated=true` 20/20; branch isolation marker (write in one branch absent in other) 20/20; cleanup zero.
- `twin-b` EFI optional N=5 if the fixture app is available there; otherwise record OCI-only scope.

### Negative controls
- v1/v1 control must be identical (otherwise trace is nondeterministic → inconclusive, not pass).
- Mutate a field outside the isolation suffixes → `seeded_diff_isolated` must be `false` (test fixture).
- Nondeterministic fixture (inject random field not in VOLATILE) → must produce diffs and be reported as inconclusive/nondeterministic, not silently pass.
- Verify a branch-isolation write in one branch is absent in the other.

### Lab experiment (LAB-A4)
- **Fixture:** a small deterministic JSON HTTP service in the guest (e.g., `scenario/http_app/` v1/v2 seeded bug or extend the existing scenario app with fixed `/cart` JSON endpoints); 6-step trace `scenario/http_trace.json`; reuse `dvwa-beacon` point + mock C2 only for the replay branch context.
- **Commands sketch:** `twin fork ...` three branches (v1a, v1b, v2) → run trace in each (guest exec/SSH) → `twin diff out/v1a.json out/v1b.json` (expect identical) → `twin diff out/v1a.json out/v2.json` (expect 6 diffs, first divergence step 3, isolated) → `twin replay ... --trace scenario/http_trace.json --diff`.
- **N:** 20 runs on `twin-a`; unit tests unlimited (CI).
- **Pass/fail/inconclusive:** pass = all unit tests + 20/20 control 0 diffs + 20/20 regression 6 diffs with expected first divergence and isolation true + cleanup; fail = any control diff, wrong first divergence, isolation marker wrong, or non-volatile nondeterminism hidden; inconclusive = fixture nondeterminism or <20 valid runs (report).
- **Cost/time:** ~3–4 h code/fixture; ~10–15 min for 20 runs (3 forks × ~0.1–0.3 s + 6 local HTTP steps each).
- **Risks:** DVWA responses include CSRF tokens/timestamps (use a dedicated deterministic fixture, not DVWA, for the trace); volatile list incomplete; body secrets in reports (redact); ForkDiff's README/SUBMISSION test-count discrepancy (11/12 vs 12/12) is a reminder to record exact counts.

---

## T3 — Cold-restored disk-only control + lost-reply / blind-vs-idempotent retry

**Source:** ForkProof (`ledondev520/ForkProof`, pinned `a9486711236504fa83d1e2f5f7f008577b3bf6b2`, MIT). Independent implementation. **Lab:** LAB-A3. **Priority:** P1. **Registry:** A3.

### Algorithm and interface
Guest fixture (`scenario/ledger/`): SQLite (or JSON+fsync) ledger with `orders(request UNIQUE, n, remaining)`, `responses(request, n)`, `pending_reply` in RAM (tmpfs file or process memory), `seq_counter`, `nonce`. On checkout commit: insert order #1, decrement stock 10→9, queue receipt #1 in RAM, wait for explicit event. Events:
- `deliver`: send queued receipt → orders 1, stock 9, receipt #1.
- `drop`: discard queued receipt; `legacy`: retry without request key → duplicate order #2, stock 8 (at-most-once + logical-conservation violated); `safe`: retry with unique request key (`BEGIN IMMEDIATE`/idempotency lookup) → returns receipt #1, orders 1, stock 9.
- `probe`: report state.
Twin branch plan from one pre-checkout point (or point with queued reply): A `[probe, deliver, probe]`; B `[probe, drop, probe, legacy, probe]`; C `[probe, drop, probe, safe, probe]`; **cold** = boot copies of both disks **without `--point`** (fresh init) and run B's events; source stays waiting and is rechecked (N checks) unchanged.
Proposed interface:
```
twin fork --point $POINT --name branch-A ...   # warm
twin fork --point $POINT --name branch-B ...   # warm
twin fork --point $POINT --name branch-C ...   # warm
twin fork --disk-copy $BOOT --disk-copy $DATA --name branch-cold --network ... --egress eth0=none   # NEW: no --point
twin replay --point $POINT --scenario ledger --runs 10 --cold-control
```
Payload fields: `cold_control {fork_id, nonce_changed, seq_counter, pending_queue_len, ledger_preserved, lost_pending_reply}`, `blind_retry_duplicated`, `idempotent_retry_ok`, per-branch `{orders, stock, receipt, violations}`, `source_unchanged`.

### Inputs / outputs
- **Inputs:** pre-fix/incident point; guest image with ledger fixture; branch event lists; samples (2–5); max trials (≤60).
- **Outputs:** per-branch state/outcome JSON, cold-control evidence, invariant violations, `replay` ledger payload fields, summary.

### Invariants
- Cold branch never passes `--point`; each branch gets a fresh network with `--egress eth0=none`; no branch reaches another or the internet.
- Source is untouched and still waiting; transport failures abort the experiment (not counted as duplicate/clean).
- Invariants: at-most-once (unique request keys), physical-ledger (units + orders = 10, sequential n/remaining), logical-conservation (units + distinct requests = 10), request-index (responses exactly one per request).
- The fixture is benign and synthetic; no real payment data.

### Pass gates
- `twin-a` OCI, N=10: A delivered 10/10 (orders 1, stock 9, receipt #1); B duplicated 10/10 (orders 2, stock 8, at-most-once + logical-conservation violations); C recovered 10/10 (orders 1, stock 9, receipt #1); cold 10/10 loses the pending reply (nonce changed, seq_counter reset, pending queue 0, ledger order #1 preserved); source unchanged 10/10 (24 rechecks each or equivalent); cleanup zero 10/10.
- `twin-b` EFI optional N=5 if the OCI path is not representative.

### Negative controls
- Cold branch on the same B events must **not** duplicate (no queued reply to drop) — this is the evidence that memory-warm fork matters.
- `safe` retry on cold must still be idempotent (no duplicate).
- Invalid event order (e.g., `legacy` before `drop`) must be classified `invalid`, not duplicate.
- A transport failure must abort and be recorded, not counted as clean.

### Lab experiment (LAB-A3)
- **Fixture:** `scenario/ledger/` guest app + SQLite/JSON; image built locally for OCI or embedded in EFI seed; 5-event trace; cold branch via disk copies without `--point`.
- **Commands sketch:** set up victim with fixture → `twin capture` → fork A/B/C warm + cold (disk-only) → run events via guest transport → collect states → cleanup → repeat N=10. New flag `--disk-copy`/`--cold` on `twin fork` (or a small script using `vx machine create` without `--point`).
- **N:** 10 runs on `twin-a` (5 branches per run = 50 forks); optional 5 on `twin-b`.
- **Pass/fail/inconclusive:** pass = all gates at N=10; fail = cold branch duplicates, B fails to duplicate, C fails idempotency, source mutated, cleanup leftovers, or invariant check wrong; inconclusive = <10 valid runs (report).
- **Cost/time:** ~1–1.5 days (fixture + cold fork path + tests); ~10 runs × 5 branches × ~2–4 s ≈ 3–5 min plus setup.
- **Risks:** SQLite WAL on block disk vs tmpfs queue (keep pending reply in tmpfs/RAM, ledger on disk so cold boot preserves ledger and loses queue); init/startup timing; branch execution serial; scope creep toward ForkProof's full 23-VM matrix (do not).

---

## T4 — Multi-mark fork fidelity + sibling pairwise isolation matrix + 100-save retention/reopen

**Source:** Rewind (`helenn-szn/Rewind`, pinned `408295527313b1d7a4bdee87ff76fb4312165b09`, MIT; GPL-2.0 eBPF files not used) + ForkProof invariants (`ledondev520/ForkProof`, MIT). Independent implementation. **Lab:** LAB-B1. **Priority:** P0. **Registry:** B1.

### Algorithm and interface
1. **Multi-mark fidelity:** at capture, plant/record a concrete mark set (adapt to the scenario; 8 marks is enough, not 17):
   `marker_token` (existing provenance marker), `beacon_pid`, `beacon_socket_port` (or app listener port), `cron_sha256`, `bash_history_line`, `boot_id`/`machine_id` (or uptime/clock), `la57_flag`, and `pending_reply`/nonce if T3 fixture is present.
   At fork, verify all marks before first action; record `fidelity_marks: {name: bool}`, `marks_ok`, `marks_total`; any missing mark → fork refused for evidence use (recorded, not silently accepted).
2. **Sibling pairwise isolation matrix:** from one point, fork K=5 concurrent siblings, each on its own fresh network with `--egress eth0=none`; each runs a tiny identity TCP service (e.g., port 7777 returning its fork id). Positive control: two machines placed on ONE shared network must reach each other (proves the probe works). Each sibling tries to reach the other K−1 siblings (K·(K−1)=20 directed tries), IPv4/IPv6 internet and DNS; all must be blocked. (No eBPF guard needed: the isolation under test is virtax's fresh network + egress-none; same-network peers remain reachable by design — `docs/claims.md` N6.)
3. **100-save retention/reopen:** 100 consecutive `twin capture` calls on one running machine; check all 100 points ready; reopen points 1, 51, 100 by forking and probing the expected state (e.g., a counter/note written before each capture); record medians of first ten vs last ten capture latency.
4. **Source immutability / interruption atomicity:** before/after `vx machine get` canonical subset, PID, file hashes, HTTP 200, C2 hits unchanged; a machine stopped during capture must leave a whole point or none (extend existing E10); source rechecked after every sibling matrix run.

### Inputs / outputs
- **Inputs:** machine/point; K=5; N matrix runs; save count 100; mark definitions per scenario.
- **Outputs:** `fidelity_marks`, `marks_ok/marks_total`; `pairwise_matrix {K, tries, through, blocked, positive_control_reachable, internet_negatives}`; `retention {saves, refused, reopened:[1,51,100] results}`; `source_unchanged`; ledger `fork.created`/`point.captured` payload fields.

### Invariants
- Each sibling on a distinct fresh network with explicit `--egress eth0=none`; positive control must succeed or the whole run is inconclusive.
- Pairwise tries = K·(K−1); zero through; internet/DNS blocked; source never modified; cleanup zero.
- Marks are read from the fork before any test action; a failed mark fails the run (kept in table).

### Pass gates
- `twin-a` OCI, N=5 sibling-matrix runs: 5/5 positive controls reachable; 5×20 = 100/100 pairwise tries blocked; internet/DNS blocked 5/5; marks 5/5 complete on all 25 sibling forks; source unchanged 5/5; cleanup zero 5/5.
- Retention: 100/100 captures ready; points 1, 51, 100 reopen with expected state 3/3 (or exact count, failures kept); capture latency medians recorded (first ten vs last ten).
- `twin-b` EFI optional N=2 sibling matrix (5 forks each).

### Negative controls
- Positive control (two machines on one shared network) must reach each other; if it fails, matrix is inconclusive.
- One deliberate control run with two siblings on the same network → they MUST reach each other (proves the matrix detects a leak).
- R2 `--egress eth0=all` on the control network reaches the mock C2 (existing C5 control).
- Stop a machine during capture (existing E10 style) → no half point in `vx point list`.

### Lab experiment (LAB-B1)
- **Fixture:** existing `dvwa-beacon` OCI victim on `twin-a`; tiny identity service via `vx machine exec`/guest script (e.g., `python3 -m http.server 7777` returning hostname or `nc`); 100-save loop on the same victim (write a counter/marker before each capture); positive-control network with two forks.
- **Commands sketch:** `twin capture`/`twin fork` with `--fidelity-marks`; `scripts/sibling-matrix.sh --point $POINT --copies 5 --runs 5`; `scripts/retention.sh --machine $VICTIM --saves 100 --reopen 1,51,100`; cleanup and `vx machine list`/`vx point list`/`vx network list`/`vx disk list` counts.
- **N:** matrix 5 runs (25 siblings + controls); retention 1×100 saves; optional EFI N=2.
- **Pass/fail/inconclusive:** pass = all gates; fail = any pairwise through, positive control fail with same-network control still leaking, missing mark, source mutation, leftover resource, or half point; inconclusive = positive control fails (test invalid) or <5 runs.
- **Cost/time:** ~0.5–1 day (payload fields + scripts); ~20–30 min run (100 captures at ~0.1–1.1 s wall each plus pinned waits; matrix ~5×5 forks ≈ 25 × ~0.3 s + probes).
- **Risks:** 5 concurrent forks fit 48 GiB pool (2 GiB each) but check pool headroom; `vx machine exec` channel concurrency; port 7777 bind race; retention latency dominated by point-pin wait (~2.3 s median in C1) — report wall and pause separately; do not claim lateral isolation from egress-none.

---

## T5 — Bounded dependency-aware causal reduction + strict confirmations + multi-mark provenance

**Source:** RewindLens (`alexandrubala/RewindLens`, pinned `247d301b7676caf03c00a9c82db0a9d1023148d1`, **UNLICENSED — concept only, independent implementation**). **Lab:** LAB-A2. **Priority:** P1. **Registry:** A2.

### Algorithm and interface
```
Event = {id, deps: [ids]}                     # i depends on j if i cannot happen without j
admissible(S) = for all i in S: deps(i) subset of S
evaluate(S, phase, signal) -> {verdict in {reproduces, clean, other-failure, invalid, inconclusive},
                               fingerprint: digest | null, reason}
strict confirmations c = 2 (allowed 2..5): every verdict used for a claim needs c agreeing replays
  (agree on verdict and fingerprint); disagreement -> inconclusive
Oracle memoises by sorted selection; budget maxRuns / maxMs charged in deterministic question order
  (4 questions together), independent of concurrency (1..4)
search(events, evaluate, exact=false):
  1. baseline: confirm empty/captured state clean c times; full trace reproduces c times (else no search)
  2. ddmin: parts = 2; try subsets (with deps) and complements (without dependents) via firstReproducing;
     on success reduce witness, reset parts; else increase parts until parts > len(witness)
  3. recheck: replay witness c times; try every single deletion (with dependents) c times;
     1-minimal proven iff every deletion is non-reproducing (and no missing/inconclusive)
  4. exact (optional, events <= MOST_EVENTS_EXACT): enumerate all admissible selections shorter than witness,
     shortest first, each c replays; globalMinimum iff all ruled out and 1-minimal proven and no unresolved
  5. result: witness, reductions, deletions, oneMinimal{proven, missing}, exact{exhaustedThrough, evaluated,
     unresolved, globalMinimum, lengths}, runs, charged, remembered
```
Proposed files: `src/reduce.rs` (deps, oracle, ddmin, exact, budget, unit tests vs brute force), `src/p1.rs` (step-level trace model + `twin reduce` integration), `src/main.rs` (`twin reduce --point ... --trace ... --max-runs 40 --confirmations 2 [--exact]`), `scenario/reduce/` fixture (6–8 events over the T3 ledger fixture or beacon probe events).

### Inputs / outputs
- **Inputs:** ordered events with dependencies; evaluate callback (fork from immutable base point, run selection, observe verdict + fingerprint); concurrency 1–4; `maxRuns` (default 40); `maxMs`; `confirmations` (default 2); `exact` flag; out dir.
- **Outputs:** witness event ids; reductions; deletions with verdicts/runs; `oneMinimal`; optional `exact`; runs/charged/remembered; ledger entry `reduction`; report file.

### Invariants
- Dependencies respected: never replay an inadmissible order; `invalid` is a verdict, not a finding.
- Strict confirmations: a claim rests only on c agreeing replays; disagreement → inconclusive; one replay cannot disagree with itself.
- Budget is deterministic in question order and never exceeded; budget/time/cancel stops are reported, not hidden.
- `globalMinimum` only with exhaustive proof; otherwise only `1-minimal` is claimed.
- Every replay fork passes the T4 multi-mark fidelity check; base point immutable; cleanup after every replay.

### Pass gates
- Unit tests: reducer matches brute force on all synthetic traces n≤6 (including dependencies and non-monotone failures); budget exhaustion returns partial with `oneMinimal.proven=false`; disagreeing oracle returns inconclusive; invalid order handled.
- `twin-a` OCI, N=5 reduction runs on the same point/trace (6–8 events, e.g., probe/drop/legacy/safe/deliver): 5/5 witness reproduces 2/2; baseline clean 2/2; every single deletion ruled out 2/2 (1-minimal proven); expected minimal witness reached; runs ≤40; wall ≤10 min per run; cleanup zero.
- One `--exact` run on a 5-event trace: all shorter admissible selections ruled out 2/2, `globalMinimum=true`; if any unresolved → inconclusive with what holds.
- `twin-b` EFI optional N=2.

### Negative controls
- Inject an intermittent failure (e.g., fixture fails 1 in 2 replays) → strict confirmations must produce disagreement → inconclusive, no witness claim.
- Budget `--max-runs 4` → stops without claiming 1-minimal (matches RewindLens `INCONCLUSIVE` behaviour).
- Unrelated event deletion must not change verdict; removing a dependency must be rejected as inadmissible.
- Wrong fixture expectation (clean baseline actually reproduces) → search refuses to start.

### Lab experiment (LAB-A2)
- **Fixture:** T3 ledger fixture or beacon scenario trace with 6–8 events (e.g., `probe → drop → probe → legacy → probe` + `safe`/`deliver`); deterministic state/verdict; 5 independent runs; 1 exact run on 5-event subset.
- **Commands sketch:** `twin reduce --point $POINT --trace scenario/reduce/ledger.json --runs 5 --confirmations 2 --max-runs 40 --out case/reduce`; unit tests in `cargo test`.
- **N:** 5 reduction runs + 1 exact + unit tests; optional 2 EFI.
- **Pass/fail/inconclusive:** pass = unit tests + all 5 runs reach expected 1-minimal witness with 2/2 confirmations and budget/time bounds; exact run proves global minimum or reports unresolved; fail = wrong witness, single-replay claim, budget overrun, dependency violation, or cleanup leftover; inconclusive = replay disagreement/infra <N (report).
- **Cost/time:** ~1–1.5 days code/tests; each run ≤40 replays × ~2–4 s ≈ 2–3 min; total ~15–20 min.
- **Risks:** fork/probe nondeterminism (strict confirmations catch, but may yield inconclusive — honest); dependency model wrong → invalid results; budget charged ordering; do not copy UNLICENSED code; exact search exponential — cap events ≤8 for lab (MOST_EVENTS_EXACT 24 is for tiny mock traces).

---

## T6 — Quiesce barrier + never-attacked vs patched response equivalence

**Source:** Uchron (`Shenhan01-sys/uchron`, pinned `d0578661597e3d55e40a955b405511570f9a53f0`, Apache-2.0; concept only, no code copied). **Lab:** LAB-A1. **Priority:** P1. **Registry:** A1.

### Algorithm and interface
1. **Quiesce hook:** before `vx machine capture`, run an optional scenario command that stops app writes (e.g., `SIGSTOP` the beacon or quiesce the fixture app) and waits for in-flight writes to finish; capture point; record `quiesced=true`, app counter/state hash before/after quiesce, and `writes_during_capture` (must be 0 for pass); resume after point ready.
2. **Never-attacked baseline:** in scenario setup, capture a clean baseline point **before** the attack fixture is injected (or from the clean image). In `twin remediate`, fork three branches from their respective points: unpatched (incident point), patched (incident point + patch script), never-attacked (clean baseline point). Run the same deterministic HTTP trace (T2) on never-attacked and patched; canonical diff must be identical (or differ only on scenario-declared expected fields); unpatched vs never-attacked must show the attack differential.
3. Payload fields: `quiesced`, `writes_during_capture`, `never_attacked_point_id`, `never_attacked_fork_id`, `response_equivalence {identical, diff_count, first_divergence_step, first_divergence_path}`, `attack_differential`.

### Inputs / outputs
- **Inputs:** clean baseline point (pre-attack), incident point, patch script, deterministic trace, isolation suffixes; quiesce command.
- **Outputs:** quiesce evidence; never-attacked/patched/unpatched response diff records; ledger entries; summary.

### Invariants
- Never patch the original; never-attacked fork comes only from a point captured before attack injection (record the point id and scenario timeline); if no clean baseline point exists, mark the experiment inconclusive — never fabricate a never-attacked twin.
- Quiesce command is scenario-specific and benign; it must not alter evidence; writes_during_capture measured from app state hash, not assumed.
- Canonical diff rules from T2 (volatile fields stripped; isolation marker non-vacuous).

### Pass gates
- `twin-a` OCI, N=10: 10/10 quiesced capture with 0 writes during capture (state hash unchanged); 10/10 never-attacked vs patched response equivalence (0 diffs); 10/10 unpatched vs never-attacked shows expected attack differential; 10/10 original untouched; cleanup zero.
- `twin-b` EFI optional N=3.

### Negative controls
- Skip quiesce in 3 control runs → `writes_during_capture` may be >0 and replay mismatch is recorded (not hidden); if no mismatch occurs, say so.
- Compare patched vs unpatched must show the expected differential (patch actually changed the probe/trace outcome).
- Nondeterministic trace → inconclusive, not pass.
- A clean baseline point captured **after** attack injection must be rejected as never-attacked (scenario timeline check).

### Lab experiment (LAB-A1)
- **Fixture:** `dvwa-beacon` scenario with a pre-attack `twin capture` of the clean victim (before beacon/persistence install), plus the T2 deterministic HTTP fixture/trace; patch script removes beacon; probe script checks beacon present/absent.
- **Commands sketch:** `twin capture --machine $VICTIM --name pre-attack ...` → inject benign attack fixture → `twin capture --machine $VICTIM --name incident --quiesce-cmd '...'` → `twin remediate --point $INCIDENT --never-attacked-point $PRE --trace scenario/http_trace.json --runs 10`.
- **N:** 10 runs on `twin-a`; optional 3 on `twin-b`.
- **Pass/fail/inconclusive:** pass = all gates at N=10; fail = writes during quiesced capture, response diff between never-attacked and patched, missing attack differential, original mutated, or cleanup leftover; inconclusive = no clean baseline point / nondeterministic trace / <10 valid runs.
- **Cost/time:** ~0.5 day (quiesce flag + remediate extension + fixture); ~15–20 min run.
- **Risks:** capturing pre-attack baseline changes scenario setup (document timeline and hashes); quiesce may miss async writes; DVWA nondeterminism (use deterministic fixture); scope is response equivalence + quiesce only — **not** Uchron's full journal/clock-hold/swap/blame.

---

## T7 — Redaction engine + SARIF 2.1.0 / HTML / Markdown reports + fail-on

**Source:** PointSafe (`Pranav1632/pointsafe`, pinned `58e47cce36bad6015389197a1fb5a67bb075ec67`; **no LICENSE file at pinned commit** — concept only, independent implementation). **Lab:** LAB-B5. **Priority:** P1. **Registry:** B5.

### Algorithm and interface
- `redact(text) -> {redacted, findings:[{rule, fingerprint_sha256, masked_preview, offset}]}`:
  - rules: GitHub tokens (`gh[pousr]_`, `github_pat_`), AWS access key ids, OpenAI/Anthropic keys, PEM blocks (including PGP/encrypted/unterminated), `Authorization: Bearer ...`, URL credentials `scheme://user:pass@`, CLI flags (`--password/--token/--secret`), quoted assignments (`"api_key": "..."`), generic high-entropy assignments (Shannon entropy threshold + placeholder exclusion);
  - replacement-safe index/splice (never `String.replace` with `$` patterns); mask with `***` or `first4…last4` + per-match SHA-256 fingerprint; strip control/bidi characters.
- Reports: `text | json | markdown | html | sarif`:
  - HTML: escape every field, self-contained CSP (`default-src 'none'`), no external URLs, no `innerHTML`;
  - SARIF 2.1.0: `runs[0].tool.driver`, rules with ids/severities, results with `logicalLocations` for non-file findings, percent-encoded URIs, sanitized properties;
  - Markdown: escape HTML/pipes/backticks; bounded fences;
  - `--fail-on high|medium` exits 1 when findings at/above threshold, 0 otherwise; exit 2 usage/IO.
- Interface: `twin analyze ... --format sarif|html|markdown --out <dir> [--fail-on high]`; `src/redact.rs`, `src/report.rs` (new); `analyze` payload includes `redaction_summary {rules_hit, count, fingerprints}` only.

### Inputs / outputs
- **Inputs:** analysis findings (Vol3/YARA), fixture finding text/previews, format, out dir, fail-on threshold.
- **Outputs:** report files (SARIF/HTML/MD/JSON/text), `redaction_summary`, exit code, tests with canaries.

### Invariants
- No raw canary secret in any output format, log line, or ledger payload; fingerprints are SHA-256 (one-way); masked preview bounded.
- Escaping prevents HTML/JS/Markdown/SARIF injection; control characters are shown escaped, not emitted raw.
- Redaction runs before ledger sealing and before stdout; `--fail-on` is deterministic.

### Pass gates
- Unit tests: 5 canary secret shapes (GitHub token, PEM block, Authorization header, URL credentials, quoted assignment) × 5 formats → 0 raw leaks; XSS/format-injection payloads neutralized; SARIF schema validation passes; Markdown/HTML escaping; entropy placeholder exclusions.
- `twin-a` (or local) N=10 real analyze outputs: 0 leaks after redaction, findings preserved (counts match), `--fail-on high` exits 1 on the beacon/YARA high finding, 0 on clean control; reports parse/validate.
- Ledger payload check: no raw canary in `ledger.jsonl`.

### Negative controls
- Canary inserted into path, key name, quoted value, URL, PEM, CLI flag → all redacted 5/5.
- Remove/disable a redaction rule in a test build → canary test must fail (guard against silent regression).
- HTML with `<script>`/`"><img onerror>` in a finding field → escaped, no executable markup.
- Clean output → `--fail-on high` exits 0 (no false gate).

### Lab experiment (LAB-B5)
- **Fixture:** existing `dvwa-beacon` analysis outputs + a fixture findings JSON containing 5 canary secrets (benign dummy values, not real credentials); 5 formats.
- **Commands sketch:** `twin analyze --dump ... --format sarif --out case/sarif --fail-on high`; `twin analyze ... --format html`; `grep -R <canary> case/` must be empty (canaries passed via env/test file, never committed).
- **N:** 10 runs + unit tests.
- **Pass/fail/inconclusive:** pass = all unit tests + 0 leaks across 5 formats + fail-on behaviour correct; fail = any leak, broken escape, SARIF invalid, or wrong exit code; inconclusive = tooling unavailable (report).
- **Cost/time:** ~1 day code/tests; run minutes.
- **Risks:** regex misses/false positives (keep masked preview + fingerprint; document best-effort, never claim "all secrets removed"); entropy threshold tuning; large outputs (bounded previews); PointSafe license ambiguity — no code copied.

---

## T8 — Damaged-dump negative controls (analysis pipeline robustness)

**Source:** Underglass (`caelum0x/underglass`, pinned `1b950bb26d60cabe1096999943dd3b498b300f4d`, Apache-2.0; concept only, independent implementation). **Lab:** LAB-B3. **Priority:** P2. **Registry:** B3.

### Algorithm and interface
Take one real acquisition dump (private, not committed) and derive N=20 mutated copies in a scratch dir: random bit flips (1–100 bytes), truncate to 0 B / 4 KiB / 1 MiB / half, overwrite the first 4 KiB header, append random garbage, zero a middle block. For each: run `twin analyze` under a hard timeout (180 s) and memory cap (4 GiB via `ulimit -v` or cgroup), record exit code, wall ms, peak RSS, last error line. Pass if the process terminates within timeout, does not crash/panic (Rust panic or Vol3 traceback is a fail), and either exits non-zero or records a bounded error — never hangs/OOMs silently. Also run the unmutated base dump as control.

Proposed: `scripts/damaged-dump.sh` (mutations + timeout wrapper), `src/stages.rs` `analyze` — ensure malformed input yields non-zero exit + recorded `error`/`bounded` fields (no partial pass), output `results/local/damaged-dump.txt` (labelled local) or `results/boxd/` rows.

### Inputs / outputs
- **Inputs:** base dump path (scratch), mutation seed, N=20, timeout 180 s, memory cap 4 GiB.
- **Outputs:** per-case `{case, mutation, exit_code, wall_ms, peak_rss_kb, bounded, error}`; summary; base control result.

### Invariants
- Base dump never modified; mutated copies live in scratch and are deleted; no dump committed.
- A timeout kill is recorded as fail/inconclusive, not pass; a Rust panic/Vol3 traceback is a fail.
- The base control must still analyze successfully (same hashes/ISF/rules).

### Pass gates
- Base control passes; 20/20 mutated cases terminate within 180 s, no panic, peak RSS under cap, non-zero exit or bounded error recorded; no hang/OOM.
- Any hang/OOM/panic is a fail with the exact mutation recorded and fixed or documented.

### Negative controls
- Base dump control passes; zero-length and truncated dumps fail cleanly (non-zero, bounded); a known-good analyze run confirms harness works; timeout wrapper tested with a synthetic `sleep 300` (must be killed and reported).

### Lab experiment (LAB-B3)
- **Fixture:** one existing `acq` dump (e.g., from P0/P1 evidence, private copy) + 20 mutations; no new scenario needed.
- **Commands sketch:** `scripts/damaged-dump.sh --dump ~/scratch/mem.lime --cases 20 --timeout 180 --out results/local/damaged-dump.txt`; `twin analyze --dump ...` inside wrapper.
- **N:** 20 mutated + 1 base control (local/twin-a); optional 5 more with a different seed.
- **Pass/fail/inconclusive:** pass = base passes + 20/20 bounded clean failures; fail = any panic/hang/OOM or base regression; inconclusive = harness/timeout unavailable.
- **Cost/time:** ~2–3 h script/tests; run 20–60 min (some truncated dumps may run until timeout; cap total).
- **Risks:** Vol3 may consume CPU/memory on malformed input (timeout/memory cap mandatory); 2 GiB × 20 copies disk usage (sparse/delete each after run); do not claim "rootkit-proof" or hostile-guest robustness — this is random damage only (Underglass's own limit).

---

## T9 — In-toto v1 Statement + DSSE export/verify

**Source:** Kiln (`kabirrajsingh/kiln`, pinned `65aa9a9242dbc371c3ca6d92682205bce784027d`, Apache-2.0). Independent Rust implementation. **Lab:** LAB-B6. **Priority:** P2. **Registry:** B6.

### Algorithm and interface
- Statement JSON: `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"mem.lime","digest":{"sha256":"..."}},{"name":"patch","digest":{"sha256":"..."}},{"name":"scenario","digest":{"sha256":"..."}}],"predicateType":"https://virtax-twin.dev/attestation/v1","predicate":{case_id, tool versions: avml/volatility/yara, isf_sha256, rules_sha256, ledger:{entries, head_hash, root, tree_size}, stages:{...measured results...}, key_fp, generated_at}}`.
- DSSE envelope: `payloadType = "application/vnd.in-toto+json"`; `payload = base64(statement canonical bytes)`; PAE = `DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>`; signature = Ed25519 over PAE with existing case key (`src/crypto.rs`); `keyid` = key fingerprint.
- Verify: `twin attest verify --file attestation.json --pub-key <pinned>`: reject embedded `public_key_pem` by default (no `--allow-self-signed`); recompute statement digest; verify signature; check subjects match files if given; exit 0/1/2.

### Inputs / outputs
- **Inputs:** case directory (ledger, checkpoint, stage JSON, artifact hashes), signing key, out path.
- **Outputs:** `attestation.json` (statement + DSSE), verification report, `statement_sha256`; optional ledger entry `attestation.exported`.

### Invariants
- Deterministic canonical statement bytes; signature covers exact payload; verify requires pinned key; any tamper (payload/signature/subject) fails; missing checkpoint → refuse or explicitly unanchored warning (never silent).
- No secret key or raw dump content in attestation; only hashes and measured metadata.

### Pass gates
- Unit tests: sign/verify OK; tamper 1 byte payload/signature → fail; wrong key → fail; embedded-key-only without flag → fail; missing subject → fail; canonical bytes deterministic across runs.
- `twin-a` N=2 existing incident cases (or N=1 new): export + verify OK with pinned key; `statement_sha256` recorded; ledger head/root match case; `openssl`/independent Python check agrees (optional).
- `twin-b` optional N=1.

### Negative controls
- Tampered payload, wrong key, self-signed embedded key without `--allow-self-signed`, truncated signature, altered subject digest → all fail closed 5/5.
- Case with no checkpoint → refuse or explicit unanchored result (no pass).

### Lab experiment (LAB-B6)
- **Fixture:** existing `results/boxd/incident/inc-2` and `inc-3` case directories (already on repo/boxd) or N=1 fresh `twin incident`; keys generated for test only, never committed.
- **Commands sketch:** `twin attest export --case results/boxd/incident/inc-2 --out /tmp/att.json --key /tmp/test.key`; `twin attest verify --file /tmp/att.json --pub-key $(cat /tmp/test.pub)`; tamper tests in `cargo test`.
- **N:** 2 cases + unit tests.
- **Pass/fail/inconclusive:** pass = all unit tests + both cases verify; fail = any tamper passes, wrong key passes, or statement mismatches ledger; inconclusive = no case dir available.
- **Cost/time:** ~0.5 day code/tests; run seconds.
- **Risks:** canonicalization mismatch (use existing TCJ canonical JSON `src/canonical.rs`); DSSE PAE length bytes (UTF-8 byte lengths, not chars); key handling/0600; don't claim full in-toto conformance beyond Statement v1 + DSSE.

---

## T10 — RFC 3161 timestamp over ledger checkpoint/head

**Source:** Mitosis (`zalana28/mitosis`, pinned `3f0d892de24b1f81e4e68c25445663827396f644`, MIT). Independent shell/Rust integration with `openssl`. **Lab:** LAB-B7. **Priority:** P1. **Registry:** B7.

### Algorithm and interface
1. `openssl ts -query -data checkpoint.json -sha256 -cert -out checkpoint.tsq` (hash only; no evidence content leaves the machine).
2. Send the query to a TSA (e.g., `http://timestamp.digicert.com`, `Content-Type: application/timestamp-query`) and save the response `checkpoint.tsr`; or use `openssl ts -reply` flow if required by the TSA.
3. Save `timestamp.json`: `{kind:"rfc3161_timestamp", tsa_url, checkpoint_sha256, query_sha256, response_sha256, gen_time, serial, policy, verified_locally, ca_bundle}` (no secrets).
4. Verify: `openssl ts -verify -in checkpoint.tsr -queryfile checkpoint.tsq -CAfile <ca-bundle>` → OK/fail; record result; optional `twin ledger stamp --checkpoint ... --tsa <url> --out stamp/` and `twin verify --tsr ... --tsq ... --ca-bundle ...` (or document external verify command).
5. Scope note in docs: attests the checkpoint digest existed at gen_time, **not** that observations are true; timestamp never replaces Ed25519 + Merkle checkpoint; if TSA unreachable, record `skipped` (never fake).

### Inputs / outputs
- **Inputs:** `checkpoint.json`, TSA URL, CA bundle, out dir.
- **Outputs:** `.tsq`, `.tsr`, `timestamp.json`, verification result (OK/fail), optional ledger entry.

### Invariants
- Only the checkpoint digest is sent; no dump, payload, or secret content leaves the host.
- Offline verify works with saved `.tsq`/`.tsr`/CA bundle; tampered checkpoint/tsr/tsq fails; wrong CA fails.
- Timestamp absence never blocks the existing anchored ledger verify; presence adds an independent time anchor.

### Pass gates
- N=2 `twin-a` incident checkpoints (or local device if boxd has no TSA egress, recorded honestly): stamp + `openssl ts -verify` OK; offline verify OK; tampered checkpoint fails; wrong CA fails; TSA unreachable case recorded skipped.
- Documentation includes the Mitosis-style scope note and exact commands.

### Negative controls
- Tampered checkpoint after stamping → `openssl ts -verify` fails.
- Tampered `.tsr`/`.tsq` → fails.
- Wrong CA bundle → fails.
- Network disabled → offline verify of saved artifacts still OK; fresh stamp recorded skipped, not pass.

### Lab experiment (LAB-B7)
- **Fixture:** existing `inc-2`/`inc-3` `checkpoint.json` (or one fresh checkpoint); DigiCert or another public TSA; CA bundle `/etc/ssl/certs/ca-certificates.crt`.
- **Commands sketch:** `twin ledger stamp --checkpoint results/boxd/incident/inc-2/checkpoint.json --tsa http://timestamp.digicert.com --out /tmp/stamp`; `openssl ts -verify -in /tmp/stamp/checkpoint.tsr -queryfile /tmp/stamp/checkpoint.tsq -CAfile /etc/ssl/certs/ca-certificates.crt`; `twin verify --ledger ... --pubkey ... --checkpoint ...` (existing, unchanged).
- **N:** 2 checkpoints; negative controls 4.
- **Pass/fail/inconclusive:** pass = both stamped and verified OK + offline verify + all tamper controls fail; fail = verification OK on tampered/wrong CA or raw evidence sent; inconclusive = TSA unreachable (record environment).
- **Cost/time:** ~1–2 h; network call seconds.
- **Risks:** TSA network/rate limits; privacy of TSA request (digest only, but TSA sees request IP/time — note it); CA bundle trust; `openssl` version differences; don't claim legal admissibility.

---

## T11 — Actual-vs-logical memory accounting

**Source:** Fission (`sameerbandaru/fission`, pinned `a5a21452d97bf50247e249be10b86898111ecea4`, MIT; concept only). **Lab:** LAB-A5. **Priority:** P2. **Registry:** A5.

### Algorithm and interface
At capture/fork, parse available counters without guessing:
- `guest_logical_mem_bytes`: configured guest RAM (scenario/config or `vx machine get` memory field);
- `pool_used_bytes`, `pool_total_bytes`: from `vx` cluster/worker output if exposed (existing capture_fork notes already show `pool_before/after` strings — parse to structured fields);
- `linux_mem_available_bytes`: from host `/proc/meminfo` before/after fork (or guest `/proc/meminfo` for guest-level);
- `memory_sharing_ratio = logical_delta_bytes / real_delta_bytes` (null if real delta ≤ 0).
Record in `capture`/`fork` payloads and aggregate median/p95 in `scripts/bench_emit.py`.

### Inputs / outputs
- **Inputs:** vx machine/cluster info, host `/proc/meminfo`, guest `/proc/meminfo` (optional), before/after samples.
- **Outputs:** structured fields in CSV/ledger; summary table; `unavailable` with reason when a counter is missing.

### Invariants
- Never invent a counter: missing → `null` + `accounting_unavailable_reason`; units bytes; same host comparison only.
- Baseline (no fork) delta recorded; no cross-host comparison to Fission's 4.2× (different workload/guest size).

### Pass gates
- `twin-a` N=20 (reuse existing capture/fork trial harness): 20/20 rows have either non-null accounting or explicit `unavailable`; pool delta positive on fork; ratio computed when both deltas >0; capture/fork success unchanged 20/20; summary emitted.
- No new claims beyond measured accounting.

### Negative controls
- Simulate missing `vx` field → `unavailable` (not 0); baseline idle sample delta ~0; two consecutive fork measurements recorded separately (variance visible).

### Lab experiment (LAB-A5)
- **Fixture:** existing `dvwa-beacon` OCI victim on `twin-a`; 20 capture/fork trials (same harness as `scripts/bench-evidence.sh`), extended parsing.
- **Commands sketch:** `./scripts/bench-evidence.sh` subset capture/fork N=20; `python3 scripts/bench_emit.py summary`; inspect CSV columns.
- **N:** 20 capture/fork trials.
- **Pass/fail/inconclusive:** pass = all rows structured/explicit unavailable + summary; fail = wrong/missing accounting silently zeroed or capture regression; inconclusive = vx CLI exposes no counters (document `unavailable`).
- **Cost/time:** ~2 h code; ~5–10 min run.
- **Risks:** `vx` output format drift; host MemAvailable noisy; pool semantics differ from Linux RSS; don't overclaim sharing ratios.

---

## Explicit DEFERRED list (do not implement for the deadline)

| # | Competitor / row | Technique deferred | Lab ID | Reason | Revisit condition |
|---|---|---|---|---|---|
| D1 | B4 Shade | ML two-head classifier, 30–40 µs inference, PMU/eBPF zero-inspection telemetry, sinkhole detonation | LAB-B4 | Detection, not IR; accuracy self-reported on 96 VM runs + 3 public datasets; latency on AMD Ryzen 7 7700 bare metal, not comparable to boxd; UNSW-NB15 F1 0.3153; cannot reproduce on 2-host lab; adds host eBPF/PMU requirements | A detection stage is in scope and matching hardware + labelled dataset exist |
| D2 | A5 Fission | 65-VM density run, multi-VM consistent cut/barrier, framed TCP relay, 4.2× memory sharing claim | LAB-A5 (full) | Needs 65 concurrent VMs on 32 GiB host and a multi-VM PostgreSQL coordinator; out of scope for single-VM loop and 2-host lab; Twin's 2 GiB guest vs Fission 256 MiB guest makes ratios non-comparable | Multi-VM incident scope and a larger host are available |
| D3 | A6 Multiverse | TCP-preserving fork, in-guest eBPF `CUT_LEDGER`, paused/running/apart multi-VM capture | LAB-A6 | Requires an in-guest eBPF guest service in every member; not available through stock virtax 0.1.26 API / EFI guests; multi-VM cluster cut is out of scope | virtax exposes a cut/guest-service API or a multi-VM lab exists |
| D4 | A1 Uchron (full) | HTTP gate + journal, clock-hold helper, hot traffic swap, undo, blame, audit, agent hiring | LAB-A1 (full) | Live-takeover product, not incident-response containment; large implementation; Twin only adopts quiesce + never-attacked/patched response equivalence (T6) | Product scope adds live traffic takeover/undo |
| D5 | B3 Underglass (full) | `/dev/virtax-control` host-module live memory reader, hidden-process/module views, seccomp daemon | LAB-B3 (full) | Kernel-module ABI coupling; contradicts Twin's stock-API / in-fork AVML design and EFI support; only damaged-dump negative controls adopted (T8) | virtax exposes documented host-memory read API and host-module ABI stability |
| D6 | B7 Mitosis (full) | PRECOG/SENTINEL/EVOLVE speculative futures, three-way merge, live 22-tab dashboard | LAB-B7 (full) | Speculative-futures research on toy workloads, not IR; dashboard nice-to-have; only RFC 3161 timestamp adopted (T10) | Time remains after core loop and evidence |
| D7 | B6 Kiln (full) | eBPF fail-closed zero-egress, host-service proxy, in-guest eBPF syscall/file/signal forensics, fork-tree CI sharding | LAB-B6 (full) | Twin relies on virtax egress-none and does no kernel/eBPF work; only DSSE/in-toto export adopted (T9) | Twin adds an in-guest telemetry sensor or CI sharding product |
| D8 | B5 PointSafe (full) | Disk + `/proc` baseline collector, config/SUID/cron drift, package diff | LAB-B5 (full) | Disk/config baseline is adjacent to memory IR; Twin's loop is memory forensics + replay; only redaction/reports adopted (T7) | Disk-baseline inspection becomes a requested stage |
| D9 | A3 ForkProof (full) | Full 23-VM SQLite checkout app + 18-trial reducer matrix | LAB-A3 (full) | Adopt cold control + lost-reply fixture (T3); full app/matrix is redundant with T3/T5 and costs time | T3 proves insufficient |
| D10 | A2 RewindLens (full) | Exhaustive exact search over >24 events, 200-replay strict runs | LAB-A2 (full) | Exponential; bounded reducer (T5) with ≤8 events and ≤40 replays gives the forensic value within deadline; UNLICENSED code | A small-event fixture needs global-minimum proof (exact ≤8 events is included in T5) |

**Also explicitly not adopted / not claimed:** Shade's accuracy percentages or microsecond latency; Fission's 65-VM/4.2× numbers; Multiverse's consistent-cut rates; Uchron's swap/clock-hold/blame; Underglass's host-side reader or hostile-guest robustness; PointSafe's live receipt as independent verification; Kiln's eBPF policy engine; Mitosis's speculative futures. None of these appears in Twin's claims until an experiment above passes on the named host.

---

## Suggested implementation order (if time is short)

1. **T1 (LAB-B2)** — `scenario/guest/{sentinel,truth}.sh`, `src/stages.rs` analyze fields, `scenario/ground_truth.json`, `docs/claims.md` C4 update. ~0.5 day + 40 min run. Highest credibility gain: replaces static expectations with guest-verified before/after truth and reports strict/between honestly.
2. **T2 (LAB-A4)** — `src/diff.rs`, `src/p1.rs` replay/remediate fields, deterministic HTTP fixture/trace, `twin diff`. ~0.5 day + 15 min run. Enables T6 nearly for free.
3. **T4 (LAB-B1)** — multi-mark fidelity in `src/stages.rs`, `scripts/sibling-matrix.sh`, `scripts/retention.sh`. ~0.5–1 day + 30 min run. Hardens the isolation/fidelity claims a forensic reviewer will attack first.
4. **T3 (LAB-A3)** — `scenario/ledger/` fixture + cold fork path + branch events. ~1–1.5 days + 5 min run. Proves memory-warm vs cold-restored difference.
5. **T5 (LAB-A2)** — `src/reduce.rs` bounded reducer + strict confirmations. ~1–1.5 days + 20 min run. Minimal attack-event witness.
6. **T6/T7/T10** — quick P1s as time allows: quiesce + never-attacked equivalence (~0.5 day), redaction + SARIF/HTML (~1 day), RFC 3161 stamp (~1–2 h).
7. **T8/T9/T11** — P2 polish only after the above and after the existing claims/CI stay green.

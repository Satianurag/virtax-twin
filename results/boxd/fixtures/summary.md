# Fixtures lab — measured results (twin-b EFI lab, 2026-12-30)

Host: boxd `twin-b` (16 vCPU / 32 GiB, kernel 6.18.0-boxd6, virtax 0.1.26 single-node,
worker-0), EFI Debian 13 guests (`6.12.122+deb13-cloud-amd64`), fixtures at `/opt/fixtures`.
Everything synthetic and benign (`scenario/fixtures/journal_app` + `causal` + `sentinels` +
`consistent_cut`). Runner scripts: `scripts/fixtures-lab/` (E-FIX-1..4/6 committed on
`swarm/lab-fix`; E-FIX-5 on `swarm/lab-t1`; E-FIX-7 + `score.py` local-port fix on
`swarm/lab-t2`). Raw per-run JSON/CSV/logs:
`results/boxd/fixtures/{efix1,efix2,efix3,efix4,efix5,efix6,efix7}/`; cleanup records:
`cleanup.json` (E-FIX-1..4/6), `efix5/cleanup.json` + `efix5/cleanup_session.json`, and
`efix7/cleanup.json`. Run windows: E-FIX-1..4/6 2026-12-30 08:58–10:29 UTC; E-FIX-5
11:03–12:40 UTC (final dataset 11:17–12:40 UTC); E-FIX-7 13:48–14:22 UTC (smoke 13:48–13:50,
final dataset 14:13–14:22 UTC). All rows below are measured on this lab; failures are kept
(there were none in the main rows; every negative control behaved as specified, and the one
honest scorer gap found under E-FIX-5 was fixed and re-checked under E-FIX-7).

## Headline

| Experiment | What was run | N | Pass | Fail | Inconclusive | Verdict |
|---|---|---:|---:|---:|---:|---|
| **E-FIX-2** ForkProof warm vs cold | pairs (warm + warm-restart + cold from live-disk copy) | 10 | 10 | 0 | 0 | **pass** |
| E-FIX-2 negative controls | hold + flush BEFORE capture | 3 | 3 | 0 | 0 | **pass** |
| **E-FIX-1** Uchron three-branch oracle | witness / never-attacked / patched per seed | 10 | 10 | 0 | 0 | **pass** |
| E-FIX-1 negative controls | 5 checks per seed (unpatched-vs-benign, witness-vs-benign `--check-requests`, request tamper ±`--check-requests`, omitted step, tampered journal) | 50 | 50 | 0 | 0 | **pass** |
| **E-FIX-3** ForkDiff trace diff | fork pairs A/B identical + preseeded C + patched D | 10 | 10 | 0 | 0 | **pass** |
| E-FIX-3 cross-seed control | different request sequence per adjacent seed pair | 9 | 9 | 0 | 0 | **pass** |
| **E-FIX-4** RewindLens bounded reducer | 10 seeds × {duplicate_id, lost_held}, R=2, budget 200 | 20 | 20 | 0 | 0 | **pass** |
| E-FIX-4 negative controls | budget 1/3/4, predicate mismatch, lost_held budget 4, blind-only subset, full-trace subset | 7 | 7 | 0 | 0 | **pass** |
| **E-FIX-6** Rewind sibling isolation | triples A (mutator) / B (observer) / C (after A+B) | 10 | 10 | 0 | 0 | **pass** |
| E-FIX-6 negative controls | A2/B2 on the SAME network | 3 | 3 | 0 | 0 | **pass** |
| E-FIX-6 identity sub-claim | distinct hostnames / machine-ids | 10 | 0 | 10 | 0 | **fail (measured deviation: copied unchanged)** |
| **E-FIX-5** sentinels + external truth + strict score | 20 seeds (1001–1020), full-zero twin-memcap, Vol3 + YARA 4.6.0 + YARA-X 1.25.0 | 20 | 20 | 0 | 0 | **pass (strict 20/20, between 20/20)** |
| E-FIX-5 wrong-answer controls | wrong sentinel pid/name/nonce or wrong port fed to score.py | 5 | 5 | 0 | 0 | **pass (5/5 FAIL)** |
| E-FIX-5 killed-sentinel controls | sentinel killed before dump (seeds 3001–3003) | 3 | 3 | 0 | 0 | **pass (truth incomplete, Vol3 absent, score != pass, expected-present FAIL)** |
| E-FIX-5 no-sentinel control | no sentinel planted (seed 4001), excluded from sentinel gate | 1 | 1 | 0 | 0 | **control_ok (sentinel_process=null)** |
| **E-FIX-7** consistent-cut 2-VM (coordinated barrier) | A=`p1-victim`, B=`efix7-b`, witness=`efix7-witness` (third EFI VM); 12 rounds/direction, pause/drain + `vx machine pause` + back-to-back capture, fork both points | 10 | 10 | 0 | 0 | **pass (consistent 10/10, zero in flight 10/10)** |
| E-FIX-7 uncoordinated negative control | capture A, wait 1.5 s, capture B while traffic flows | 10 | 10 | 0 | 0 | **pass (inconsistent 10/10, fail-closed 10/10, `orphan_receive_a_to_b` 10/10)** |
| E-FIX-7 checker fail-closed controls | missing counter, orphan receive, witness gap, coverage shortfall, missing direction on real coordinated cut | 5 | 5 | 0 | 0 | **pass (5/5 caught, exit 1)** |
| **score.py LISTEN local-port fix** | fixed scorer re-checked on E-FIX-5 artifacts + wrong-local-port negative control | 20 + 1 | 20 + 1 | 0 | 0 | **pass (20/20 main PASS; wrong local port FAIL)** |

## E-FIX-2 — ForkProof cold-restored vs memory-warm

Per pair: victim journal_app with 3 keyed ops on disk → `POST /hold` (RAM only) → capture
`P_hold` → warm fork from `P_hold` + warm-restart fork from `P_hold` + cold machine created
from copies of the victim's **live** boot/seed disks with **no `--point`**, each on its own
fresh egress-none network.

- **10/10 pairs pass**; all 18 checks true on every pair (180/180 check evaluations).
- Warm `/held == ["hold-e2-<seed>"]` 10/10; cold `/held == []` 10/10.
- Cold `/journal` == warm pre-flush journal (record list) 10/10 and **byte-identical** to the
  baseline journal sha256 (`journal_sha` equal) 10/10 (3 records, seq 1–3).
- Warm keyed retry: `duplicate:true`, original result, no new record, journal sha unchanged
  10/10. Warm `/flush`: `flushed:1`, `ids:[hold]`, journal 4 records with record 4
  `{"seq":4,"id":"hold-e2-<seed>","key":null,"op":"hold","result":{"kind":"hold","token":…},"status":"ok"}` 10/10.
- Cold keyed retry: `duplicate:true`, original result, journal sha unchanged, count 3 10/10.
- Cold blind retry (`op-1`, no key): `duplicate:false`, original deterministic result, exactly
  one new record seq 4 with the same id, count 4 10/10.
- `POST /hold` never touched disk: journal sha unchanged after hold and the hold token absent
  from the journal file 10/10.
- Warm-restart in place: `/held` `[hold]` → `[]` after restart, journal still byte-identical
  baseline 10/10 (difference is memory state, not the boot mechanism).
- Fork memory/disk identity: warm forks keep the victim's `boot_id` 10/10; cold boot gets a
  fresh `boot_id` 10/10.
- Original victim untouched: journal sha unchanged, `/held == [hold]`, HTTP 200, same
  journal_app pid 10/10.
- **Negative controls 3/3 pass** (hold + flush before capture): warm and cold `/held == []`,
  both journals equal the 4-record flushed journal (including the hold record), cold sha
  byte-identical to the flushed journal — the cold loss is specifically RAM-only + unflushed,
  not a broken cold restore.
- Timings (measured): capture 86–204 ms (median 101.5), point ready 67–188 ms (median 85),
  warm fork ready 1601–1764 ms (median 1636), warm-restart fork ready 1575–1748 ms (median
  1641.5), cold boot SSH+HTTP ready 11744–12841 ms (median 12237.5).
- Implementation finding (kept): a machine created **without `--point` from a copy of a point's
  frozen disk** did not boot (machine phase `running`, SSH `Connection refused` for 13+ min;
  selftest machine `mch_de48a661cdd2876a2389` removed). Cold restore must copy the victim's live
  disks (journal was fsynced before `/hold`; `/hold` writes nothing to disk), which booted
  10/10 (median 12.2 s to SSH+HTTP).

## E-FIX-1 — Uchron exact record-ID/response oracle (witness / never-attacked / patched)

Per seed: empty-journal baseline point `P0`; `client.py --seed S --scenario full --ops 3`
against the original (`J_attack`, 12 steps, 6 records incl. duplicate id from blind retry);
three forks from `P0` (witness, never-attacked, patched) on fresh egress-none networks;
witness replays `J_attack`; never-attacked replays `J_benign` (blind retry replaced by the
keyed retry with the original key); patched runs `journal_app --dedupe-by-id` and replays
`J_attack`.

- **10/10 seeds pass** (all 20 checks per seed true; 200/200).
- Witness vs original: `compare --check-requests` **pass** 10/10, `steps_compared=12`,
  `journal_match=true`, `held_match=true`; witness final 6 records = original 6 records.
- Never-attacked reference: final 5 records, all ids unique 10/10; blind-retry step (step
  index 5, 6th step) is a keyed retry with `duplicate:true`, `new_record_ids: []`,
  journal count unchanged 10/10.
- Patched vs never-attacked: `compare` **pass** 10/10, `steps_compared=12`,
  `journal_match=true`, `held_match=true`; patched final 5 records, unique ids 10/10; patched
  process cmdline contains `--dedupe-by-id` 10/10.
- Negative controls (5 × 10 seeds = 50/50 as expected):
  - Unpatched (witness) replaying `J_attack` vs never-attacked reference → **fail** 10/10,
    first divergence at step index 5 (`blind-retry-*`), field `response` (`duplicate:false`
    vs `true`), `journal_match=false` 10/10.
  - Witness vs never-attacked with `--check-requests` → **fail** 10/10 at step index 5.
  - Request-body tamper (step 1 key changed): detected **with** `--check-requests` 10/10
    (step index 1, field `request`); **invisible without** `--check-requests` (verdict `pass`
    10/10) — proves the request check is not vacuous.
  - Omitted step (op-0 removed): **fail** 10/10 at step index 1.
  - Tampered final journal record: **fail** 10/10 with `journal_match=false` and a
    `journal_divergence`.
- Original victim untouched: journal sha unchanged (6 records), `/held == []`, HTTP 200,
  same pid 10/10.
- Timings: capture 98–458 ms (median 256.5), 3 forks ready 2989–4591 ms (median 3242.5).

## E-FIX-3 — ForkDiff deterministic trace comparison and first divergence

Per seed: `P0` → four forks A, B, C, D on fresh egress-none networks; same seeded
`client.py --seed S --scenario full --ops 3` sequence.

- **10/10 seeds pass**; A vs B **identical** 10/10 (`first_divergence=null`,
  `journal_identical=true`, `held_identical=true`, equal trace sha256 digests).
- Preseeded C (one extra op before the sequence): **divergent** at step index 0 (`health`),
  field `journal_count_before`, left 0 vs right 1, 10/10.
- Patched D (`--dedupe-by-id`): **divergent** at step index 5 (`blind-retry-*`), field
  `response`, `duplicate:false` vs `true`, 10/10.
- Cross-seed different request sequences: run-A(S) vs run-A(S+1) **divergent** at step index 1,
  field `request`, **9/9** adjacent pairs (keys differ by seed).
- Original victim untouched 10/10 (journal sha unchanged, HTTP 200).
- Timings: capture 94–316 ms (median 103.5), 4 forks ready 3019–3929 ms (median 3725).

## E-FIX-4 — RewindLens bounded causal reducer

Host-side on twin-b with the shipped driver (`gen_trace.py` + `replay.py`, fresh loopback
`journal_app` per candidate replay; `--repeats 2 --budget 200`).

- **20/20 rows pass** (10 seeds × `duplicate_id` and `lost_held`, 12–19 events each;
  deterministic traces: regenerated trace bytes identical).
- Every row verdict **`1-minimal`**; candidate == `intended_minimal_event_ids` 20/20;
  `proper_valid_subsets_tested == proper_valid_subsets_total` 20/20
  (`duplicate_id` 2/2; `lost_held` 3/3); typed failure matches the predicate 20/20
  (`{"kind":"duplicate_id","id":"op-target-<seed>","count":2}` or
  `{"kind":"lost_held","id":"hold-target-<seed>"}`); `uncertainty=null` 20/20.
- Replays used 28–54 of 200 (candidate size always 2); total reducer wall time 171.9 s
  (~8.6 s per reduction).
- Negative controls 7/7 as expected:
  - budget 4 (R=2) on seed 42 `duplicate_id` → **`inconclusive`**
    (`budget_exhausted_during_greedy_shrink`), never `1-minimal`.
  - budget 1 (R=2) → **`inconclusive`** (`budget_exhausted_before_full_trace`).
  - budget 3 (R=2) → **`inconclusive`** (`budget_exhausted_during_greedy_shrink`).
  - mismatched predicate (`op-does-not-exist`) → **`not_reproduced`**
    (`full_trace_did_not_reproduce_target_failure`), no candidate claimed.
  - budget 4 on seed 7 `lost_held` → **`inconclusive`**.
  - blind retry alone (`e10`) → `dependency_closed=false`, failure `null`, 1 journal record
    (no duplicate failure without its dependency).
  - full trace subset → `dependency_closed=true`, failure `duplicate_id`
    `op-target-42` `count:2`.

## E-FIX-6 — Rewind sibling isolation and source immutability

Per seed: victim baseline journal (2 keyed ops) → `P_base` → fork A (mutator) and B (observer)
on separate fresh egress-none networks; A mutates (new op, hold + flush, marker file), then a
hold + in-place restart; B observes; fork C from `P_base` **after** A and B ran; cross-network
probes; original checks.

- **10/10 triples pass**; 9/9 core checks true on every triple.
- A: journal baseline 2 → 4 records (`op-0`, `op-1`, `sib-a-op`, `sib-a-hold-<seed>`), marker
  file exists, held `[]` after flush; hold + restart loses only the RAM-only held reply, journal
  unchanged 10/10.
- B: journal == baseline (2 records), `/held == []`, marker absent, HTTP 200 10/10.
- C (forked from `P_base` after A and B ran): journal == baseline, `/held == []`, marker absent,
  HTTP 200 10/10 — source point immutable.
- Cross-network isolation: B→A HTTP 0, C→A HTTP 0, A→B HTTP 0, B→self HTTP 200 10/10.
- Original victim untouched: journal sha unchanged, `/held == []`, HTTP 200, same pid 10/10.
- **Same-network negative controls 3/3 pass**: B2 reaches A2's HTTP endpoint (200) and sees
  A2's mutated 3-record journal, while B2's own journal stays baseline (2 records), held `[]`,
  marker absent — network placement is separate from fork state isolation.
- Identity observations (measured, honest deviation from the fixture doc wording "distinct
  addresses/MACs/hostnames"): addresses distinct 10/10, MACs distinct 10/10 (per-fork
  `02:00:0a:40:00:0N`), **hostnames distinct 0/10** (all `twin-efi`), **machine-ids distinct
  0/10** (`f5f07e6ff62985058167d3a42b7511f2` copied unchanged by the disk fork). This matches
  `docs/isolation.md` §6's table for machine-id but contradicts its "hostname new" wording.
- Timings: capture 97–670 ms (median 114), A+B ready 2198–2539 ms (median 2358.5), C ready
  1600–1764 ms (median 1700).

## E-FIX-5 — Plainsight-style randomized harmless sentinels + external before/after truth

Run on the same twin-b EFI lab with the hardened `twin` built from worktree commit
`193976ad59b19055a220561224ff2b7c2fc7dbfa` (`~/virtax-twin-labt1/target/release/twin`, sha256
`d7e86713000cc5e5ee4497a08fdb26baf250c012d999dbe19c3d6732056f8874`, `--full-zero` + `--yara-x`).
Victim `p1-victim` (`mch_f2803f3e902f7cb7a5de`, 10.64.0.3); point
`pnt_d993dbdb1dc9b734d5ce` (capture_pause_ms 9, point_ready_ms 79, marker pid 22170, victim HTTP
200 before/after capture). Tools: twin-memcap 1.0.0 (`1507377d…`), AVML 0.22.0 (`8da12698…`,
not used for acquisition), YARA 4.6.0 (`ddb0887c…`), YARA-X 1.25.0 (`5f50312c…`), Volatility 3
2.28.2 + ISF `6.12.122+deb13-cloud-amd64.json`. Raw evidence: `results/boxd/fixtures/efix5/`
(`run-01..run-20/`, `control-killed-01..03/`, `control-nosentinel/`, `control-wrong-01..05/`,
`control-wrong-extra-local-port/`, `results.json`, `summary.csv`, `summary.md`, `run.log`,
`cleanup.json`, `cleanup_session.json`).

Per main run (N=20, seeds 1001–1020, each a fresh sentinel fixture):
1. `twin fork` from `pnt_d993…` on a fresh network `efix5-net-run-NN` with `--egress eth0=none`:
   `network_fresh=true` 20/20, `network_members=1` 20/20, `public_port_count=0` 20/20,
   `egress=eth0=none` 20/20, `control_plane_eth0_egress=false` 20/20 (fork wall 15,263–15,482 ms,
   median 15,347.5 — includes the twin isolation probes).
2. `generate.py --seed S --ttl 1800 --transport ssh` inside the fork: cmdline sleeper, env sleeper
   (`TWIN_SENTINEL_ENV`), tmpfs file `/dev/shm/...`, disk file `/var/tmp/twin-sentinels-<seed>/files/...`,
   decoy nonce, `sentinels.yar`; per-run seed + manifest sha256 + yara sha256 recorded in
   `summary.csv`/`run.json` (manifest differs per invocation because it records `created_utc`).
   Plus a randomized harmless TCP listener `TWINSENT_<6hex>` on a random port 20000–29999
   (`prctl PR_SET_NAME` so `comm` = the name; pid/port recorded) for the LISTEN sockstat gate.
3. `collect.py snapshot --phase before` (external POSIX-sh observer over SSH; no Vol3/YARA):
   cmdline, env, tmpfs file hash+nonce, and LISTEN socket (`0.0.0.0:<port>`, `0.0.0.0:0`, LISTEN)
   all observed in the before snapshot 20/20.
4. `twin acquire --fork <id> --tool memcap --full-zero` (full-zero twin-memcap default on this
   binary): `hash_match` 20/20, `provenance_marker_ok` 20/20 (marker occurrences 4–6, other
   markers 0), `coverage_ok` 20/20, coverage `every_byte_of_system_ram_including_zero_pages`
   (0 omitted ranges, 3 LiME records, system RAM 2,143,334,400 B, dump 2,143,334,496 B,
   headers 96 B), 20 distinct dump sha256; acquire wall 45,268–47,299 ms (median 46,074),
   copy-out 9,019–11,049 ms (median 9,664).
5. `collect.py snapshot --phase after` (after the dump): all four sentinel channels + LISTEN
   socket observed 20/20; `collect.py compare --scope memory`: truth `complete=true` 20/20
   (7 expectations each: cmdline, env, tmpfs, socket, decoy-absent, malfind-empty required;
   file-disk optional under memory scope; 0 errors).
6. `twin analyze` (stock Vol3 EFI path, plugins `banners,linux.pslist,linux.psaux,linux.envars,linux.bash,linux.sockstat,linux.malfind`,
   rules = per-run `sentinels.yar`; YARA 4.6.0 + YARA-X 1.25.0 dual scan):
   - `banner_match` 20/20 (`Linux version 6.12.122+deb13-cloud-amd64…`);
   - `pslist_match` 20/20 (sentinel cmdline nonce in psaux; pslist 118 rows, bash 8 rows,
     sockstat 232 rows, malfind 0 rows 20/20);
   - `bash_match` 20/20 (`wget -qO /tmp/beacon` in the 8 bash rows);
   - `sockstat_match` 20/20 (listener name in a LISTEN row);
   - `malfind_match` empty 20/20 (0 rows);
   - `yara_match` 20/20 and `yara_x_match` 20/20: rule `Twin_Sentinel_Nonces` 1 rule hit,
     5–9 string hits in both engines, identical counts; `yara_agreement` 20/20;
     `ground_truth_match` 20/20; analyze wall 77,228–83,453 ms (median 79,346).
7. `findings_from_vol.py` → `findings.json`; `score.py --scope memory`: **PASS 20/20**
   (pass 6 / fail 0 / inconclusive 0 required; optional `file-disk` inconclusive
   "files channel missing" as expected for a memory-only analysis).
8. Per-channel measured counts: sentinel process pid in `pslist` 20/20; cmdline nonce in
   `psaux` 20/20; env nonce in `envars` 20/20; tmpfs nonce in YARA strings 20/20; LISTEN row
   with listener pid + remote `0.0.0.0:0` + state `LISTEN` 20/20 and **local port matches the
   planted port 20/20**; decoy absent 20/20; `strict_match` (matched in both before and after
   truth) **20/20**; `between_match` (at least one) **20/20**.
   Per-run wall 159,770–168,539 ms (median 162,793, ~2.7 min).

**Controls (all kept):**
- **Wrong-answer controls 5/5 caught (FAIL)**: truth-side wrong answers scored against the real
  findings (`run-01..05`): wrong cmdline pid, wrong cmdline nonce, wrong env nonce, wrong socket
  remote port, wrong socket pid → `score.py` verdict `fail` (exit 1) 5/5.
- **Extra scorer probe (honest gap found in LAB-T1, fixed in E-FIX-7)**: changing the LISTEN
  expectation's `local` port to a wrong port (`0.0.0.0:20022` → `0.0.0.0:21047`) scored `PASS`
  (exit 0) with the LAB-T1 scorer because `score.py`'s socket evaluator compared pid + remote +
  state only, and a LISTEN socket's remote is `0.0.0.0:0`; the run-level `strict_match` checker
  did compare the local port (`sockstat_listen_port`). **Fixed in E-FIX-7** (`score.py` now
  compares the normalized local port when the expectation carries one; unit test added; 18
  sentinel tests pass): re-checked on the E-FIX-5 artifacts — 20/20 main runs still PASS, and
  the wrong-local-port probe now FAILS (exit 1) as a negative control
  (`efix7/score_fix_recheck.json`). The historical probe file under `efix5/` is kept as the
  LAB-T1 measurement with the old scorer.
- **Killed-sentinel controls 3/3 pass** (seeds 3001–3003): sentinels + listener killed after the
  before snapshot and before the dump. Before observed all true 3/3; after observed all false
  3/3; `collect.py compare` exit 2, truth `complete=false` with errors
  `sentinel_cmdline_missing`, `sentinel_env_missing`, `expected_socket_missing` 3/3; Vol3 shows
  no sentinel (pslist pid / psaux nonce / envars nonce / sockstat LISTEN all false) 3/3; YARA
  still matches the tmpfs nonce 3/3 (the file remains; freed-page copies can persist — control 3
  also matched the disk-file nonce; cmdline/env nonces not matched by YARA in these 3); standard
  score (after truth) **INCONCLUSIVE** (`observer_truth_incomplete`) 3/3 — never pass;
  expected-present truth built from the pre-kill snapshot scores **FAIL** 3/3 (sentinel
  expectations miss) — scorer marks miss, not pass.
- **No-sentinel control 1/1** (seed 4001, no sentinels planted): acquire ok, analyze rc 0 with
  the scenario `twin_beacon.yar` rule (`Twin_Benign_Beacon_Strings` 1 rule hit / 14,800 string
  hits in both YARA and YARA-X; banner/bash/pslist/malfind/ground_truth_match true);
  `sentinel_process=null`, `sentinel_port=null`, excluded from the sentinel gate, reported
  separately.

**Legacy oracle v1 (kept separate, never merged):** `results/boxd/analysis.csv`
`ep-aa-001..020` remains **15/20** full match (banner/pslist/bash/malfind/YARA 20/20;
`linux.sockstat` 15/20; failed rows `ep-aa-004`, `ep-aa-005`, `ep-aa-016`, `ep-aa-017`,
`ep-aa-019`). E-FIX-5 rows are a separate table and do not re-score or merge with them.

**E-FIX-5 cleanup and spend:** final dataset 24 runs (20 main + 3 killed + 1 no-sentinel) each
created and removed 1 machine, 2 disk copies and 1 fresh network (24 machines / 48 disks /
24 networks); the shared point `pnt_d993…` was removed at final cleanup; the provenance marker
(pid 22170, `/dev/shm/twin-provenance-TWINPROV_…`) was killed/removed; **0 efix5-* resources
remain** (`efix5/cleanup.json`, `efix5/cleanup_session.json`). Preserved: `p1-victim` running
(HTTP 8080 → 200, beacon pid 13461), `p1-c2` running, network `p1-open`, point `cold-point`;
twin-b left running. Earlier smoke/aborted-restart artifacts were cleaned (fresh start removed
1 machine, 2 disks, 1 network, 1 point; smoke fork/point removed). Pool free 34.41 GiB before →
34.36 GiB after (pool.img 48 GiB logical); host disk 60.6 GiB free. `boxd machine usage twin-b`
at 12:56:04Z: **$3.21** estimated (window 2026-12-29T20:00Z → 12:56:04Z) vs $2.62 at 11:00:21Z
→ **+$0.59** estimated for this thread (~1h53m window; active lab 11:03–12:40 UTC); no subagents.

**E-FIX-5 limits:** observer truth is guest-level `/proc` (not hypervisor) collected over SSH;
analysis ran on the twin-b host, not an isolated analyst machine; one EFI guest type (Debian 13
6.12.122); the TCP listener sentinel is added by the runner (fixture `generate.py` itself plants
no port); `freeze_mid_connect.sh` was not used (the sentinel suite uses its own deterministic
LISTEN socket; legacy `SYN_SENT` timing rows remain separate); `score.py` LISTEN local-port gap
above; killed controls leave tmpfs/file nonce strings findable by YARA (Vol3 absent, as gated).

## E-FIX-7 — consistent-cut 2-VM experiment (Fission/Multiverse-style)

Spec: `docs/design/fixtures.md` §4. Components: A=`p1-victim` (10.64.0.3, running, python3
3.13.5), B=`efix7-b` (created from the same EFI base image/disk `p1-efi-base` +
`p1-efi-seed-base` on `p1-open` with `--egress eth0=none`, 10.64.0.4), witness=`efix7-witness`
(third EFI VM from the same base image on `p1-open` with `--egress eth0=none`, 10.64.0.5).
**Host-process witness was measured unreachable from the guests on virtax 0.1.26** (preflight
HTTP probe from `p1-victim` to gateway `10.64.0.1:18999` and host eth0 `10.44.85.84:18999`
returned `000`/timeout; matches `docs/isolation.md` gateway probes), so the witness runs as a
third VM on the same network (allowed by §4.2 "on the host or a third VM"; guest→witness HTTP
200 from A and B 2/2).

Apps (benign stdlib Python, `/opt/efix7/efix7_app.py`): A sends one `A->B:<seq>:<nonce>` every
200 ms; B replies `B->A:<seq>:<nonce>` after each receive; each app keeps in-memory
`sent_to_peer`/`recv_from_peer`/last sequence numbers, appends fsynced JSONL events to
`/var/lib/efix7/journal-{A,B}.jsonl`, exposes HTTP `/status` `/pause` `/resume` `/journal`,
and advances `sent_to_peer` only when the witness acknowledges a sent message (the witness logs
and forwards it). Witness (`/opt/efix7/efix7_witness.py`) logs every message as JSONL with
`from,to,seq,nonce,witness_recv_step,forwarded:true`, forwards FIFO per direction, and exposes
`/health` `/status` `/log` `/reset`. Each run warms up 12 round trips (A sent ≥12, B replied ≥12)
before the cut; `cut_check.py check --counters <from forks> --witness <snapshot>` decides the cut.

**Coordinated barrier (N=10, seeds 7001–7010) — all consistent:**
- App pause/drain barrier: pause A (112–159 ms, median 126; `in_flight=0`, `paused_ack=true`),
  then pause B (19–21 ms, median 20; `in_flight=0`, `paused_ack=true`); witness
  `pending_forward=0`, both connections present; live counters `12/12/12/12` (A sent 12, A recv
  12, B sent 12, B recv 12) 10/10; witness log snapshot at barrier 24 lines (12 A→B + 12 B→A),
  contiguous `1..12` per direction, 10/10.
- VM quiesce + back-to-back captures: `vx machine pause --wait` on A and B worked 10/10
  (mode `vx_machine_pause`; pause ~9–12 ms each); capture A 4–7 ms (median 5.5), capture B
  5–12 ms (median 7), gap between captures 0–1 ms (median 0; 9×0 ms, 1×1 ms); `vx machine
  resume --wait` 25–30 ms each 10/10. No fallback to app-pause-only was needed.
- Fork A and B points on fresh `--egress eth0=none` networks: forks ready 3290–8177 ms (median
  3381); counters read from fork HTTP `/status` endpoints **12/12/12/12 10/10** and equal the
  live barrier counters 10/10 (A and B); fork journals match status counters 10/10 (A and B)
  and HTTP journal bytes equal the on-disk journal sha256 10/10; fork status stable across
  350 ms 10/10; fork→witness TCP probe `BLOCKED` 10/10; after resetting the witness before
  forking, witness stayed quiet after forks (`step=0`, `pending_forward=0`, no connections)
  10/10.
- `cut_check.py check`: exit 0, `consistent:true`, `fail_closed:false`, `violations:[]`,
  `in_flight {a_to_b:0,b_to_a:0}`, witness messages 12/12 **10/10**.

**Uncoordinated capture (negative control, N=10, seeds 7101–7110) — all inconsistent:**
- Capture A while traffic flows, wait 1500 ms (≥5 intervals at 200 ms), capture B without
  pausing (gap 1500 ms 10/10; capture A/B 4–8 ms).
- Fork A and B points and read counters: A `12/12`, B `19/19` (A captured at 12, B later
  received A→B seq 13–19) 10/10.
- `cut_check.py check`: exit 1, `consistent:false`, `fail_closed:true`, violation
  `orphan_receive_a_to_b:b_recv=19>a_sent=12` **10/10**; `in_flight {a_to_b:-7,b_to_a:7}`;
  witness snapshot 38 lines (19 A→B + 19 B→A) contiguous and covering the claimed receives.
  The checker flagged every cut; no consistent outcome occurred, so no repeat was needed.
- Journal matches status 10/10 (A and B); journal HTTP==disk 10/10; fork status stable 10/10;
  fork→witness `BLOCKED` 10/10; witness quiet after forks 10/10.

**Checker fail-closed controls (5/5 caught, on real coordinated run-01 counters/witness):**
`missing_counter` → exit 1 `missing_counter:b_recv_from_a`; `orphan_receive` (b_recv 12→13) →
exit 1 `orphan_receive_a_to_b:b_recv=13>a_sent=12` + coverage shortfall; `witness_gap` (drop
A→B seq 3) → exit 1 `witness_gap:A->B:[1, 2, 4, …]`; `witness_coverage_shortfall` (keep only
seq ≤1) → exit 1 `witness_does_not_cover_receives:A->B:claimed=12>witness=1` and B→A;
`witness_missing_direction` (drop A→B lines) → exit 1 `witness_missing_direction:A->B`.
Every control `consistent:false`, `fail_closed:true`, exit 1.

**score.py LISTEN local-port fix (LAB-T1 gap closed):** `eval_socket` now compares the
normalized local port when the expectation carries one (e.g. `0.0.0.0:20022` vs
`0.0.0.0:020022` match; wrong port fails; a row with no local port cannot satisfy a local-port
expectation). Unit test `test_socket_evaluator_compares_normalized_local_port` added; all 18
sentinel tests pass. Re-checked on the E-FIX-5 artifacts with the fixed scorer
(`efix7/score_fix_recheck.json`): **20/20 main runs still PASS** (fail 0, inconclusive 0), and
the wrong-local-port probe (`0.0.0.0:20022` → `0.0.0.0:21047` on run-01) now scores **FAIL**
(exit 1, detail shows observed `22288 0.0.0.0:20022->0.0.0.0:0:LISTEN`), so it is a negative
control that must fail. `efix5_sentinels.py`'s probe now records `expected: fail` / `caught`.
The historical LAB-T1 probe result (`efix5/control-wrong-extra-local-port/result.json`, PASS
under the old scorer) is left unchanged as the measurement that found the gap.

**E-FIX-7 timings / cleanup / spend:** wall per run 20,995–28,667 ms (median 24,008); final
dataset 14:13:09–14:21:57 UTC (~8m48s for 20 runs + controls; smoke 13:48–13:50 UTC). Created
42 machines (2 persistent lab VMs + 40 per-run forks), 84 disks (4 + 80 fork disk copies), 40
networks, 40 points; removed all per-run forks/disks/networks/points plus final cleanup 2
machines / 4 disks → **0 efix7-* resources remain**; `p1-victim` `/opt/efix7` and
`/var/lib/efix7` removed. Preserved: `p1-victim` running (HTTP 8080 → 200, beacon pid 13461),
`p1-c2` running, network `p1-open`, point `cold-point`, all `p1-*` disks. Pool free 60.66 →
60.45 GiB; host disk 60.66 → 60.45 GiB free. `boxd machine usage twin-b` at 14:42:49Z:
**$3.62** estimated (window 2026-12-29T20:00Z → 14:42:49Z) vs $3.42 at 13:38:51Z → **+$0.20**
estimated for this thread (~1h30m window; active lab 13:48–14:22 UTC); no subagents. twin-b
left running.

**E-FIX-7 limits (no overclaim):** no arbitrary TCP continuity claim — messages are
application-level sequenced records; the witness is external to both cuts; an in-flight TCP
socket is not preserved across a fork (fork apps inherit memory but their old witness socket is
invalid/unreachable: TCP probe `BLOCKED` 10/10, counters ack-gated and frozen); no 65-VM scale
(2 VMs + witness only); no clock/timestamp-based ordering (sequence numbers only); one EFI
guest type; witness ran as a third VM because a host-process witness was unreachable from
guests on this lab; counters read from forks via HTTP status (not live VMs); controller on the
twin-b host; no OCI/twin-a runs; no ledger integration.

## Cleanup and lab state — E-FIX-1..4/6 (twin-b left running)

- Per-seed teardown removed every fork, disk copy, point and fresh network in `finally`
  blocks; `cleanup.py --prefix efix` then removed the reusable victim: **1 machine, 0 points,
  2 disks, 1 network removed; 0 efix-* resources remaining** (`cleanup.json`).
- Preserved untouched: `p1-c2` (10.64.0.2), `p1-victim` (10.64.0.3, HTTP 8080 → 200),
  network `p1-open`, point `cold-point` + its 2 frozen disks, all `p1-*` disks, `~/p1`,
  `~/bin`, `~/twin`, `~/cases` (inc-2..inc-5), `~/hard`. Pool free returned to 41.3 GiB
  (6.7 GiB used). twin-b remains **running** (not hibernated).
- `boxd machine usage twin-b` at 10:29:33Z: $2.53 estimated for window 2026-12-29T20:00Z →
  10:29:33Z (running 8h29m). This thread's active window 08:58–10:29 UTC (~1.5 h) at the
  observed ~$0.22–0.30/h rate ≈ **$0.35–0.45** estimated increment (prior HOME-128 read at
  01:09Z was $1.63; other threads ran 07:17–08:30 UTC). No subagents, no other paid resources.

## Not run / limits (no overclaim)

- E-FIX-5 ran separately in the LAB-T1 lane (see the E-FIX-5 section above; 11:03–12:40 UTC);
  E-FIX-7 (consistent-cut 2-VM + score.py fix) ran in the LAB-T2 lane (see the E-FIX-7 section
  above; 13:48–14:22 UTC).
- E-FIX-4 ran host-side (fresh loopback `journal_app` per candidate), not fork-per-candidate.
- N=10 per E-FIX-1..4/6 experiment and N=20 main (+ controls) for E-FIX-5 on one EFI guest type
  (Debian 13, kernel 6.12.122) and one boxd host; no OCI twin-a runs; no multi-host / scale
  claims.
- Fork identity caveat above (hostname/machine-id copied unchanged) is measured, not assumed.

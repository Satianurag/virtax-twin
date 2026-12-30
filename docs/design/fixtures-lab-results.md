# Fixtures lab results — E-FIX-1..6 on the twin-b EFI lab (2026-12-30)

Live lab runs of the fixture experiments specified in
[`docs/design/fixtures.md`](fixtures.md), executed on boxd `twin-b` (virtax 0.1.26
single-node, EFI Debian 13 guest `6.12.122+deb13-cloud-amd64`) with the synthetic benign
fixtures in `scenario/fixtures/`. Runner scripts: `scripts/fixtures-lab/` (E-FIX-1..4/6 on
`swarm/lab-fix`; E-FIX-5 on `swarm/lab-t1`). Raw per-run evidence:
`results/boxd/fixtures/{efix1,efix2,efix3,efix4,efix5,efix6}/` and
`results/boxd/fixtures/summary.md`. Run windows 2026-12-30: E-FIX-1..4/6 08:58–10:29 UTC,
E-FIX-5 11:03–12:40 UTC (final dataset 11:17–12:40 UTC). twin-b left running; all `efix-*`
and `efix5-*` resources removed afterwards (`results/boxd/fixtures/cleanup.json`,
`results/boxd/fixtures/efix5/cleanup*.json`).

## What was proven (measured, N=10 each unless noted)

| Experiment | N | Result | Key measured facts |
|---|---|---|---|
| **E-FIX-2** ForkProof warm vs cold | 10 pairs + 3 controls | **10/10 pass, 3/3 controls** | Warm fork from `P_hold`: `/held == [hold]`, `/flush` persists the hold record, keyed retry `duplicate:true` no new record, warm-restart in place loses `/held` while keeping the journal. Cold boot from copies of the victim's live disks with **no `--point`**: `/held == []`, journal **byte-identical** to baseline (3 records), keyed retry idempotent, blind retry `duplicate:false` + exactly one new record. Hold token never on disk. Warm forks keep the victim `boot_id`; cold gets a fresh `boot_id`. Original untouched. Flush-before-capture controls: cold `/held == []` but the hold record is on disk. |
| **E-FIX-1** Uchron three-branch oracle | 10 seeds × 5 negative controls | **10/10 pass, 50/50 controls** | Witness replaying `J_attack` matches the recorded original exactly (`compare --check-requests` pass, 12/12 steps, same 6 record IDs, same journal/held). Never-attacked replaying `J_benign` has 5 unique records and a keyed retry `duplicate:true`; patched (`--dedupe-by-id`) replaying `J_attack` matches it exactly (12/12 steps, 5 records, unique ids). Unpatched vs never-attacked fails at step 5 (`blind-retry-*`, field `response`, `duplicate` false vs true); witness vs never-attacked `--check-requests` fails; request tamper is caught only with `--check-requests`; omitted step and tampered journal fail. Original untouched. |
| **E-FIX-3** ForkDiff trace diff | 10 pairs + 9 cross-seed | **10/10 pass, 9/9 controls** | Two forks from `P0` replaying the same seeded sequence → `identical` (equal trace digests, journal/held identical). Preseeded fork diverges at step 0 (`journal_count_before` 0 vs 1). Patched fork diverges at step 5 (`blind-retry-*`, `response`). Different request sequences diverge at step 1 (`request`). Original untouched. |
| **E-FIX-4** RewindLens bounded reducer | 20 reductions (10 seeds × 2 kinds) + 7 controls | **20/20 pass, 7/7 controls** | Every row `1-minimal`, candidate == intended minimal pair, `proper_valid_subsets_tested == proper_valid_subsets_total` (2/2 for `duplicate_id`, 3/3 for `lost_held`), typed failure matches predicate, replays used 28–54 of budget 200. Budget 1/3/4 → `inconclusive` (never `1-minimal`); mismatched predicate → `not_reproduced`; blind retry alone is not dependency-closed and does not fail; full trace reproduces the typed failure. |
| **E-FIX-5** Sentinels + external truth + strict score | 20 runs + 5 wrong-answer + 3 killed + 1 no-sentinel control | **20/20 pass (strict 20/20, between 20/20), 5/5 wrong controls caught, 3/3 killed controls pass, 1/1 no-sentinel control** | Hardened `twin` (commit `193976a`, sha256 `d7e86713…`, `--full-zero` + `--yara-x`) on `pnt_d993…` of `p1-victim`; per-run fresh egress-none fork + `generate.py --seed 1001..1020 --transport ssh` (cmdline/env/tmpfs/file nonces + decoy + `sentinels.yar`) + randomized TCP listener `TWINSENT_<6hex>` port 20000–29999; observer snapshots before/after over SSH (no Vol3/YARA) → truth `complete=true` 20/20; `twin acquire --tool memcap --full-zero` (twin-memcap 1.0.0): hash+marker 20/20, coverage `every_byte_of_system_ram_including_zero_pages` 20/20 (0 omitted, 3 LiME records, 2,143,334,496 B dump, 20 distinct hashes); `twin analyze` (Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0): banner 20/20, pslist/psaux 20/20, envars 20/20, bash 20/20, sockstat LISTEN pid+port 20/20, malfind empty 20/20, YARA 1 rule/5–9 strings both engines agreement 20/20, ground_truth_match 20/20; `score.py`: PASS 20/20; strict_match 20/20, between_match 20/20. Wrong answers (wrong pid/nonce/port) FAIL 5/5; extra probe: `score.py` ignores a LISTEN expectation's local port (PASS on wrong local port) while strict_match checks it; killed controls: truth incomplete (cmdline/env/socket missing), Vol3 absent, standard score INCONCLUSIVE, expected-present score FAIL 3/3; no-sentinel: `sentinel_process=null`, excluded. Legacy 15/20 sockstat rows kept separate. |
| **E-FIX-6** Rewind sibling isolation | 10 triples + 3 same-net controls | **10/10 pass, 3/3 controls** | A's mutations (new op, hold+flush, marker file, restart losing only RAM-held) are invisible to B (baseline journal/held/no marker) and to C forked from `P_base` after A and B ran (source point immutable). Cross-network HTTP probes B→A, C→A, A→B fail; B→self 200. Original untouched. Same-network control: B2 reaches A2's HTTP endpoint and sees A2's mutated journal while B2's own journal stays baseline. |

## What was not proven / honest limits

- **E-FIX-5 ran in the LAB-T1 lane** (`swarm/lab-t1`, 2026-12-30 11:03–12:40 UTC; see
  `results/boxd/fixtures/efix5/` and `results/boxd/fixtures/summary.md`): 20/20 main pass
  (strict 20/20, between 20/20), wrong-answer controls 5/5 caught, killed-sentinel controls
  3/3, no-sentinel control 1/1 (`sentinel_process=null`). Honest limits: guest-level `/proc`
  observer over SSH; analysis on the twin-b host; one EFI guest type; the TCP listener sentinel
  is added by the runner; `freeze_mid_connect.sh` was not used (deterministic LISTEN socket
  instead; legacy `SYN_SENT` rows stay separate); `score.py` compares pid+remote+state for
  socket expectations and therefore ignores a LISTEN expectation's local port (extra probe
  scored PASS on a wrong local port; the run-level strict checker compares the local port);
  YARA still finds tmpfs/file nonce strings after the sentinel processes are killed (Vol3 does
  not show them). **The 2-VM consistent-cut live experiment was not run.**
- **E-FIX-4 ran host-side** on the twin-b host with fresh loopback `journal_app` instances per
  candidate (the runbook's host-side mode). Fork-per-candidate replay inside virtax forks was
  not run; the reducer is fork-agnostic.
- **Fork identity: hostnames and machine-ids are not distinct.** Addresses and MACs are new per
  fork (10/10), but `/etc/hostname` (`twin-efi`) and `/etc/machine-id`
  (`f5f07e6ff62985058167d3a42b7511f2`) are copied unchanged from the source disk in every fork
  (0/10 distinct). `docs/isolation.md` §6 already lists machine-id/SSH host keys as copied;
  its table wording "hostname … new values" does not hold on this lab path and should be
  corrected in claims/docs (this lane does not edit `docs/claims.md`/`README.md`).
- **Cold restore mechanics:** a machine created without `--point` from a copy of a point's
  *frozen* disk did not boot (SSH connection refused for 13+ min in the initial selftest).
  Cold restore in E-FIX-2 copies the victim's **live** boot+seed disks instead (the journal is
  fsynced before `/hold` and `/hold` writes nothing to disk), which booted 10/10 with a fresh
  `boot_id` in ~12 s. This is an implementation constraint, not a virtax guarantee.
- **Scope:** N=10 per E-FIX-1..4/6 experiment and N=20 main (+ controls) for E-FIX-5, one EFI
  Debian 13 guest on one single-node boxd host; no OCI (twin-a) runs, no multi-host/scale
  claims, no Windows, no arbitrary TCP continuity claim.
- Negative controls behaved as specified in every seed; there were no failed or inconclusive
  main rows to keep (the hostname/machine-id identity observation is recorded as a failed
  sub-claim in `results/boxd/fixtures/summary.md` and E-FIX-6 rows).

## Reproduce

On the boxd host (see `scripts/fixtures-lab/README.md` for prerequisites and result layout):

```bash
# copy scripts/fixtures-lab/* -> ~/fixtures-lab/ and scenario/fixtures/* -> ~/fixtures-lab/fixtures/
cd ~/fixtures-lab
python3 -u efix2_forkproof.py --seeds 10 --controls 3
python3 -u efix1_uchron.py --seeds 10
python3 -u efix3_forkdiff.py --seeds 10
python3 -u efix4_rewindlens.py --seeds 10 --repeats 2 --budget 200
python3 -u efix6_rewind.py --seeds 10 --same-net-controls 3
python3 -u cleanup.py --prefix efix

# E-FIX-5 (hardened twin built from the worktree commit, e.g. ~/virtax-twin-labt1/target/release/twin)
bash efix5.sh --runs 20 --killed-controls 3 --no-sentinel-controls 1 --wrong-controls 1 \
    --fresh --commit 193976ad59b19055a220561224ff2b7c2fc7dbfa
```

All runners are idempotent, parameterized (`--seeds`, `--seed-start`, `--controls`,
`--repeats`, `--budget`, `--cleanup-victim`, `--fresh`, `--runs`, `--killed-controls`,
`--no-sentinel-controls`, `--wrong-controls`) and only touch `efix*` / `efix5-*` resources.

E-FIX-5 cleanup: 24 final runs (20 main + 3 killed + 1 no-sentinel) created and removed 24
machines / 48 disk copies / 24 fresh networks; the shared point `pnt_d993…` and the provenance
marker (pid 22170) were removed at final cleanup; 0 `efix5-*` resources remained; `p1-victim`
(HTTP 200, beacon pid 13461), `p1-c2`, `p1-open` and `cold-point` were preserved; twin-b was
left running. Pool free 34.41 GiB before → 34.36 GiB after; `boxd machine usage twin-b`
$2.62 at 11:00:21Z → $3.21 at 12:56:04Z = **+$0.59** estimated for the thread (~1h53m window).

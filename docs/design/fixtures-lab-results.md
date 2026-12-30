# Fixtures lab results — E-FIX-1..4/6 on the twin-b EFI lab (2026-12-30)

Live lab run of the fixture experiments specified in
[`docs/design/fixtures.md`](fixtures.md), executed on boxd `twin-b` (virtax 0.1.26
single-node, EFI Debian 13 guest `6.12.122+deb13-cloud-amd64`) with the synthetic benign
fixtures in `scenario/fixtures/`. Runner scripts: `scripts/fixtures-lab/` (branch
`swarm/lab-fix`). Raw per-run evidence: `results/boxd/fixtures/{efix1,efix2,efix3,efix4,efix6}/`
and `results/boxd/fixtures/summary.md`. Run window 2026-12-30 08:58–10:29 UTC; twin-b left
running; all `efix-*` resources removed afterwards (`results/boxd/fixtures/cleanup.json`).

## What was proven (measured, N=10 each unless noted)

| Experiment | N | Result | Key measured facts |
|---|---|---|---|
| **E-FIX-2** ForkProof warm vs cold | 10 pairs + 3 controls | **10/10 pass, 3/3 controls** | Warm fork from `P_hold`: `/held == [hold]`, `/flush` persists the hold record, keyed retry `duplicate:true` no new record, warm-restart in place loses `/held` while keeping the journal. Cold boot from copies of the victim's live disks with **no `--point`**: `/held == []`, journal **byte-identical** to baseline (3 records), keyed retry idempotent, blind retry `duplicate:false` + exactly one new record. Hold token never on disk. Warm forks keep the victim `boot_id`; cold gets a fresh `boot_id`. Original untouched. Flush-before-capture controls: cold `/held == []` but the hold record is on disk. |
| **E-FIX-1** Uchron three-branch oracle | 10 seeds × 5 negative controls | **10/10 pass, 50/50 controls** | Witness replaying `J_attack` matches the recorded original exactly (`compare --check-requests` pass, 12/12 steps, same 6 record IDs, same journal/held). Never-attacked replaying `J_benign` has 5 unique records and a keyed retry `duplicate:true`; patched (`--dedupe-by-id`) replaying `J_attack` matches it exactly (12/12 steps, 5 records, unique ids). Unpatched vs never-attacked fails at step 5 (`blind-retry-*`, field `response`, `duplicate` false vs true); witness vs never-attacked `--check-requests` fails; request tamper is caught only with `--check-requests`; omitted step and tampered journal fail. Original untouched. |
| **E-FIX-3** ForkDiff trace diff | 10 pairs + 9 cross-seed | **10/10 pass, 9/9 controls** | Two forks from `P0` replaying the same seeded sequence → `identical` (equal trace digests, journal/held identical). Preseeded fork diverges at step 0 (`journal_count_before` 0 vs 1). Patched fork diverges at step 5 (`blind-retry-*`, `response`). Different request sequences diverge at step 1 (`request`). Original untouched. |
| **E-FIX-4** RewindLens bounded reducer | 20 reductions (10 seeds × 2 kinds) + 7 controls | **20/20 pass, 7/7 controls** | Every row `1-minimal`, candidate == intended minimal pair, `proper_valid_subsets_tested == proper_valid_subsets_total` (2/2 for `duplicate_id`, 3/3 for `lost_held`), typed failure matches predicate, replays used 28–54 of budget 200. Budget 1/3/4 → `inconclusive` (never `1-minimal`); mismatched predicate → `not_reproduced`; blind retry alone is not dependency-closed and does not fail; full trace reproduces the typed failure. |
| **E-FIX-6** Rewind sibling isolation | 10 triples + 3 same-net controls | **10/10 pass, 3/3 controls** | A's mutations (new op, hold+flush, marker file, restart losing only RAM-held) are invisible to B (baseline journal/held/no marker) and to C forked from `P_base` after A and B ran (source point immutable). Cross-network HTTP probes B→A, C→A, A→B fail; B→self 200. Original untouched. Same-network control: B2 reaches A2's HTTP endpoint and sees A2's mutated journal while B2's own journal stays baseline. |

## What was not proven / honest limits

- **E-FIX-5 (sentinels + external truth + `freeze_mid_connect.sh`) and the 2-VM consistent-cut
  live experiment were not run** in this lane (out of scope; their offline tests remain the
  only validation for now).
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
- **Scope:** N=10 per experiment, one EFI Debian 13 guest on one single-node boxd host; no OCI
  (twin-a) runs, no multi-host/scale claims, no Windows, no arbitrary TCP continuity claim.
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
```

All runners are idempotent, parameterized (`--seeds`, `--seed-start`, `--controls`,
`--repeats`, `--budget`, `--cleanup-victim`) and only touch `efix*` resources.

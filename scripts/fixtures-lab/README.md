# scripts/fixtures-lab — live fixture experiments E-FIX-1..7 on the twin-b EFI lab

Runners for the fixture experiments specified in `docs/design/fixtures.md`, executed on the
boxd host `twin-b` (virtax 0.1.26, EFI Debian 13 guest). Everything is synthetic and benign:
`scenario/fixtures/journal_app` + `causal`, no real malware/C2/network. Results from the
2026-12-30 run are committed under `results/boxd/fixtures/` and summarized in
`docs/design/fixtures-lab-results.md`.

## Layout

| File | What it runs |
|---|---|
| `efix_common.py` | Host-side helper library: `vx` JSON wrappers, host→guest SSH (`~/.ssh/twin_efi`), victim lifecycle (`efix-victim` on `efix-net`, fixtures installed at `/opt/fixtures`, systemd units `journal-fixture.service` / `journal-fixture-patched.service`), capture/fork/cold-boot helpers, teardown. All resources are named `efix*`. |
| `efix1_uchron.py` | **E-FIX-1** Uchron witness / never-attacked / patched three-branch exact record-ID/response oracle (`client.py` + `replay_oracle.py`) + negative controls (unpatched vs benign fails at blind-retry step; witness vs never-attacked `--check-requests`; request tamper detected only with `--check-requests`; omitted step; tampered journal). N seeds (default 10). |
| `efix2_forkproof.py` | **E-FIX-2** ForkProof memory-warm vs cold-restored (disk copy, no `--point`) pair: `/held` RAM-only, `/flush`, `/journal` equality, keyed retry idempotent, blind retry duplicates, warm in-place restart loses `/held`; negative controls hold+flush before capture. N pairs (default 10) + M controls (default 3). |
| `efix3_forkdiff.py` | **E-FIX-3** ForkDiff deterministic trace diff: two forks from the same point replaying the same seeded `client.py` sequence → identical; preseeded fork diverges at step 0 (`journal_count_before`); patched fork diverges at the blind-retry step (`response`); cross-seed different request sequences diverge at step 1 (`request`). N pairs (default 10). |
| `efix4_rewindlens.py` | **E-FIX-4** RewindLens bounded causal reducer: 10 seeds × {`duplicate_id`,`lost_held`} 12–20 event traces, `replay.py reduce --repeats 2 --budget 200`; 1-minimal only if `proper_valid_subsets_tested == proper_valid_subsets_total`; negative controls budget 1/3/4 → `inconclusive`, mismatched predicate → `not_reproduced`, blind retry alone not dependency-closed, full trace reproduces the typed failure. Runs host-side. |
| `efix6_rewind.py` | **E-FIX-6** Rewind sibling isolation + source immutability: A mutator, B observer, C forked after A/B ran; baseline journals/held/marker; cross-network unreachable; original untouched; same-network negative control (B sees A's mutation over HTTP while its own state stays at baseline). N triples (default 10) + M same-net controls (default 3). Also measures fork identity (addresses/MACs distinct; hostname/machine-id copied unchanged). |
| `efix7_app.py` / `efix7_witness.py` | **E-FIX-7** guest-side pieces: benign stdlib sequence app (role A/B; witness client, fsynced disk journal, HTTP `/status` `/pause` `/resume` `/journal`) and the external witness relay (TCP ingest + FIFO forward + JSONL log with `witness_recv_step`, HTTP `/health` `/status` `/log` `/reset`). Installed to `/opt/efix7` on the guests by the controller. |
| `efix7_cut.sh` + `efix7_cut.py` | **E-FIX-7** consistent-cut 2-VM experiment: A=`p1-victim`, B=`efix7-b` (created from the same EFI base image), witness=`efix7-witness` (third EFI VM on `p1-open`; a host-process witness was measured unreachable from guests on virtax 0.1.26). N=10 barrier-coordinated captures (app pause/drain barrier A then B, witness `pending_forward==0`, `vx machine pause` quiesce, back-to-back `vx machine capture` A/B, resume; fork both points on fresh egress-none networks; read counters + disk journals from forks; `cut_check.py check`) and N=10 uncoordinated captures (capture A, wait 1.5 s, capture B; expected orphan receive). Checker fail-closed controls (missing counter, orphan receive, witness gap, coverage shortfall, missing direction) + re-check of the `score.py` LISTEN local-port fix against E-FIX-5 artifacts. Results: `results/boxd/fixtures/efix7/`. |
| `efix5.sh` + `efix5_sentinels.py` | **E-FIX-5** Plainsight-style randomized harmless sentinels + external before/after guest truth + strict scoring: per run `twin fork` from the victim's point on a fresh `--egress eth0=none` network → `sentinels/generate.py --seed S --transport ssh` (cmdline/env/tmpfs/file nonces + decoy + `sentinels.yar`) + randomized TCP listener `TWINSENT_<6hex>` port 20000–29999 → `collect.py snapshot before/after` → `twin acquire --tool memcap --full-zero` (coverage manifest) → `twin analyze` (Vol3 + YARA 4.6.0 + YARA-X 1.25.0) → `findings_from_vol.py` → `score.py` → per-run JSON/CSV + strict/between match. Controls: 5 wrong-answer controls (score.py must FAIL), 3 killed-sentinel controls, 1 no-sentinel control (`sentinel_process=null`). N=20 main + controls; only `efix5-*` resources are touched. |
| `cleanup.py` | Removes only resources whose names start with `efix` (machines → points → disks → networks) and writes `cleanup.json` counts. Safe/idempotent. |
| `run_all.sh` | Convenience wrapper to run E-FIX-2 → E-FIX-1 → E-FIX-3 → E-FIX-4 → E-FIX-6 → cleanup on the host. |

## Prerequisites on the boxd host (twin-b)

- virtax 0.1.26 single-node cluster running, `vx` at `~/.local/bin/vx`,
  `VIRTAX_API` = host primary IP (auto-detected with `hostname -I`), API key at
  `~/.virtax-api-key`.
- EFI base disks from the existing scenario (`p1-efi-base`, `p1-efi-seed-base`; override with
  `EFIX_BASE_DISK`/`EFIX_BASE_SEED`), and `~/.ssh/twin_efi` matching the seed's `twin` user.
- `python3` on the host (3.12) and in the guest (Debian 13 has 3.13).
- The fixture tree copied to `~/fixtures-lab/fixtures` (from `scenario/fixtures/`).
- For E-FIX-5: the hardened `twin` binary built from the worktree commit (default
  `~/virtax-twin-labt1/target/release/twin`, override `EFIX5_TWIN`; must have `--full-zero` and
  `--yara-x`), `~/bin/{twin-memcap,avml,yara,yr}`, Vol3 at `~/tf5/venv/bin/vol`, ISF at
  `~/tf5/isf`, and `~/p1/rules/twin_beacon.yar` for the no-sentinel control.
- For E-FIX-7: `cut_check.py` copied to `~/fixtures-lab/cut_check.py` (from
  `scenario/fixtures/consistent_cut/`), the fixed `score.py` in
  `~/fixtures-lab/fixtures/sentinels/`, `p1-victim` running on `p1-open`, and the EFI base
  disks (`p1-efi-base`/`p1-efi-seed-base`) so the controller can create `efix7-b` and
  `efix7-witness` on `p1-open` with `--egress eth0=none`. Both new VMs and all `efix7-*`
  forks/points/disks/networks are removed at cleanup; `p1-victim`'s `/opt/efix7` and
  `/var/lib/efix7` are removed after the run.

The runners never touch `p1-*` machines/disks/cases (`~/p1`, `~/bin`, `~/twin`, `~/cases` are
preserved); they create only `efix-*` resources (one reusable victim + per-seed forks, disk
copies, points and fresh networks) and clean every per-seed resource up in `finally` blocks.

## Run

```bash
# on the laptop: copy runners + fixtures to the host
tar czf - -C scripts/fixtures-lab . | ssh twin-b.boxd 'tar xzf - -C ~/fixtures-lab'
tar czf - -C scenario/fixtures . | ssh twin-b.boxd 'mkdir -p ~/fixtures-lab/fixtures && tar xzf - -C ~/fixtures-lab/fixtures'

# on the host (each script is idempotent; reuses ~/fixtures-lab/fixtures and efix-victim)
ssh twin-b.boxd 'cd ~/fixtures-lab && python3 -u efix2_forkproof.py --seeds 10 --controls 3'
ssh twin-b.boxd 'cd ~/fixtures-lab && python3 -u efix1_uchron.py --seeds 10'
ssh twin-b.boxd 'cd ~/fixtures-lab && python3 -u efix3_forkdiff.py --seeds 10'
ssh twin-b.boxd 'cd ~/fixtures-lab && python3 -u efix4_rewindlens.py --seeds 10 --repeats 2 --budget 200'
ssh twin-b.boxd 'cd ~/fixtures-lab && python3 -u efix6_rewind.py --seeds 10 --same-net-controls 3'
ssh twin-b.boxd 'cd ~/fixtures-lab && python3 -u cleanup.py --prefix efix'   # removes victim + any leftover efix-* resources

# E-FIX-5 (hardened twin built from the worktree commit; ~50 min for 20 runs + controls)
ssh twin-b.boxd 'bash ~/fixtures-lab/efix5.sh --runs 20 --killed-controls 3 \
    --no-sentinel-controls 1 --wrong-controls 1 --fresh --commit <git-sha>' 

# E-FIX-7 consistent-cut 2-VM (N=10 coordinated + N=10 uncoordinated + controls; ~8-10 min)
ssh twin-b.boxd 'bash ~/fixtures-lab/efix7_cut.sh --coordinated 10 --uncoordinated 10 --fresh'

# pull results back into the repo (run on the laptop)
ssh twin-b.boxd 'tar czf - -C ~/fixtures-lab/results .' | tar xzf - -C results/boxd/fixtures
```

Every script accepts `--seeds`, `--seed-start`, `--cleanup-victim`; E-FIX-4 accepts
`--repeats`/`--budget`/`--kinds`; E-FIX-2 accepts `--controls`; E-FIX-6 accepts
`--same-net-controls`. Results land in `$EFIX_RESULTS/<experiment>/` (default
`~/fixtures-lab/results/<experiment>/`): per-seed JSON with raw responses/records/hashes/IDs,
`results.json`, `summary.csv`, `summary.md`, `run.log`.

## Honest notes

- `create_cold` copies the victim's **live** boot+seed disks (`vx disk copy`) and creates an EFI
  machine without `--point`; a copy of a point's *frozen* disk does not boot (measured: SSH
  connection refused), which is why the cold branch uses the live-disk copy (the journal was
  fsynced before `/hold`, and `/hold` writes nothing to disk).
- Forks from a point continue the captured process in memory (boot_id identical to the victim);
  cold-booted machines get a fresh boot_id (measured).
- Fork identity: addresses and MACs are new per fork; `/etc/hostname` and `/etc/machine-id` are
  copied unchanged from the source disk (measured in E-FIX-6 and recorded as a deviation from the
  fixture doc wording "distinct hostnames").
- E-FIX-4 runs on the host (fresh loopback `journal_app` per candidate), matching the runbook's
  "host-side reduction"; fork-per-candidate is still deferred.
- E-FIX-5 uses full-zero `twin-memcap` (default on the hardened binary) rather than AVML; the
  TCP listener sentinel is added by the runner (fixture `generate.py` plants no port);
  `collect.py` snapshots run over SSH (guest `/proc`, no Vol3/YARA). The LAB-T1 `score.py` gap
  (a LISTEN socket expectation's local port was not compared) is fixed in E-FIX-7: `score.py`
  now compares the normalized local port when the expectation carries one; the wrong-local-port
  probe is a negative control that must FAIL, and the fix is re-checked against the E-FIX-5
  artifacts (`results/boxd/fixtures/efix7/score_fix_recheck.json`). Results:
  `results/boxd/fixtures/efix5/`.
- E-FIX-7 measured that a witness process on the host is **not reachable** from the guests on
  this virtax 0.1.26 lab (HTTP probe from `p1-victim` to gateway `10.64.0.1` and host eth0 both
  time out; matches `docs/isolation.md` gateway probes), so the witness runs as a third EFI
  guest (`efix7-witness`) on the same network — allowed by `docs/design/fixtures.md` §4.2
  ("on the host or a third VM"). The coordinated barrier is app-level pause/drain (A then B,
  `in_flight==0`, witness `pending_forward==0`) plus `vx machine pause` quiesce and back-to-back
  `vx machine capture`; fork counters are read from the forked points, not the live VMs. No
  arbitrary-TCP-continuity or >2-VM scale claim is made (§4.1).

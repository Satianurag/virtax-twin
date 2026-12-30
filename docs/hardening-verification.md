# Independent hardening verification checklist — fresh virtax v0.1.27 lab

_Thread HOME-337 / report HOME-140 · prepared 2026-12-30 UTC · to be executed by an independent
lab thread **after HOME-332's hardening lands** on a **fresh virtax v0.1.27 isolated lab**
([v0.1.27-lab.md](v0.1.27-lab.md), provisioned by [`scripts/v127-lab.sh`](../scripts/v127-lab.sh))._

This checklist re-proves the owner's §2 list independently on v0.1.27:

1. capture/fork on the fresh lab (pause, point ready incl. pin wait, fork ms, isolation probes,
   memory-marker guard);
2. complete System-RAM coverage manifest (full-zero and AVML 0.22.0 coverage mode, every LiME
   record inside System RAM, zero-elided chunks listed and verified all-zero, full-zero size ==
   sum(System RAM) + 32 × records, fidelity limits stated);
3. lateral isolation matrix + negative controls, and original containment (egress-only negative
   control; unplug both directions fail, machine running);
4. externally timestamped evidence (RFC 3161 token over `checkpoint_hash`, offline verify with
   pinned root, independent `openssl ts -verify`, tamper cases);
5. clean-memory remediation on an independent test copy (cold boot from patched disk, no
   `--point`; marker-zero; YARA 4.6.0 + YARA-X 1.25.0 0 hits; pslist 0; probe differential;
   original untouched; rollback) N≥20;
6. tool/artifact version and hash pinning (AVML 0.22.0, YARA 4.6.0, YARA-X 1.25.0, Vol3 2.28.2 +
   `vol5.py`, ISF, `twin` binary, rules, hashes in ledger/summary);
7. ledger + tamper suite + `twin incident` end-to-end on 0.1.27 + `check_claims`;
8. unsupported guest profiles fail closed;
9. old vs new results kept separate (old v0.1.26 rows preserved; new results only under
   `results/boxd/v127/`).

**Status (updated 2026-12-30):** HOME-332's hardening is committed on main and the checklist was
executed on two fresh v0.1.27 labs: `twin-a` (HOME-144 / LAB-V127; P0 + Items A/B/C/D/E/F/H/I PASS,
Item G FAIL on that code; `results/boxd/v127/`) and `twin-b` on final main `6f259c1` (HOME-369 /
final-audit: fresh-lab provisioning 894 s, 9-entry incident 338 s, doc-literal quickstart 334 s,
tamper 33/33 on Debian 13 OpenSSL 3.0.13 — Item G fixture fixed by `227bdc4`;
`results/boxd/final-audit/`). The flags/fields below are the ones the runs confirmed; the saved
CLI help is in `results/boxd/v127/lab-preflight/cli.txt` (map any renamed flag in
`lab-preflight/cli-mapping.md`). If a field required by a pass rule is missing, that item is
**INCONCLUSIVE** until the code records it — do not infer or fill in numbers.

## 0. Evidence rules (read before running)

- **Independent means fresh.** Every trial runs on the fresh v0.1.27 lab (wiped host, fresh
  cluster, fresh networks, fresh disks/images, fresh case keys, new case names). No old case,
  point, network, disk, ledger, checkpoint or `.tsr` is reused or appended to. Old v0.1.26
  results stay untouched and labelled historical (§9).
- **N is the number of completed trials, not the number of successes.** Every attempted trial
  gets a row. Failed trials stay in the CSV with `pass=false` and the failure reason; never drop
  a failed row, never rerun a failed trial and delete the failure. If a trial could not complete
  because of infrastructure (host reboot, boxd outage), record it as `inconclusive` with the
  reason; rerun only missing trial numbers and keep both rows (`trial_id` unique).
- **Pass / fail / inconclusive:**
  - **PASS** = all required checks pass on every one of the N trials (e.g., 20/20), with raw
    artifacts committed.
  - **FAIL** = any required check fails on any trial (keep the row; investigate root cause; a
    fixed rerun is a new trial, not a deletion).
  - **INCONCLUSIVE** = fewer than N trials completed, a required field/command/artifact is
    missing, the lab precondition was violated (not fresh / not 0.1.27 / borrowed-point warning
    present), or an external dependency (TSA reachability) blocked a check. Do not claim the
    item; state the gap.
- **Statistics:** report min / median / p95 / max and success count from the CSV rows (use the
  same method as `scripts/bench_emit.py` or `results/boxd/hardening/*/summary.json`). Never
  call N=1 a median. Never pool v0.1.26 and v0.1.27 rows into one statistic.
- **Labels:** `[M]` measured in this lab, `[V]` read directly from a committed artifact, `[L]`
  limitation/caveat. Stamp UTC times. Record host name, boxd machine id, kernel, virtax version,
  cluster build, rules, host module source, tool versions and hashes in
  `results/boxd/v127/lab-preflight/`.
- **Never commit:** `case.key`, `*.lime` dumps, `~/.virtax-api-key`, `.virtax-state/`,
  `~/.ssh/twin_efi` (private key), cluster keys. `case.pub`, `checkpoint.tsr`,
  `checkpoint.anchor.json`, `ledger.jsonl`, `summary.json`, stage JSONs, CSVs, logs and
  `verify*.json` are committable.
- **Raw artifacts tree** (new, under `results/boxd/v127/`):
  ```
  results/boxd/v127/
    README.md                     # map: checklist item -> artifacts -> verdict
    lab-preflight/                # environment, cli.txt, cli-mapping.md, timeline.md, toolchain.txt,
                                  #   leader-log-check.txt, vx-version.json, cluster-version.json
    capture_fork/                 # capture_fork.csv, capture-N.json, fork-N.json, summary.json, logs/
    coverage/                     # coverage_matrix.csv, trial-NN/coverage.json+inspect.json+acq.json,
                                  #   independent-coverage-check.txt, summary.json, logs/
    isolation/                    # isolation_matrix.csv, controls.csv, iso-N.json, ctrl-*.json, summary.json
    containment/                  # containment_matrix.csv, contain-N.json, summary.json
    anchors/                      # per-TSA checkpoint.tsr, checkpoint.anchor.json, openssl-verify.txt,
                                  #   verify-anchored.json, tamper-cases.log, tamper/ copies
    cold_boot/                    # cold_boot.csv, trial-NN/rem.json, summary.json, logs/
    analysis/                     # dual-scan regression: pre-fix positive + cold negative, summary
    incident/                     # v127-inc-N/ case evidence (no case.key, no dumps) + summary
    local/                        # tamper-suite.txt, demo-run.txt, check_claims.txt, cargo-test.txt
    negative/                     # fail-closed cases: *.log, rc.txt, before-after vx counts
    logs/                         # full run logs (no secrets)
  ```

## 1. Preconditions P0 — fresh v0.1.27 lab and preflight record

Run after `scripts/v127-lab.sh --machine <alias> --wipe --apply` (or the manual recipe in
[v0.1.27-lab.md](v0.1.27-lab.md)) and after checking out the landed hardening commit.

```bash
# On the boxd host (bash -s over ssh), record everything to ~/v127-preflight/
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API=<HOST_IP>
export VIRTAX_API_KEY="$(cat ~/.virtax-api-key)"
mkdir -p ~/v127-preflight
{
  date -u +%Y-%m-%dT%H:%M:%SZ
  hostname; uname -a; lsb_release -ds 2>/dev/null || cat /etc/os-release | head -2
  ls -l /dev/kvm; free -h; df -h /
  vx version
  vx cluster version
  vx cluster version --json
  vx node list
  cat /var/lib/virtax/installed-server-version-control /var/lib/virtax/installed-server-version-worker /var/lib/virtax/installed-server-version-ingress
  modinfo -F virtax_source virtax_host
  modinfo -F version virtax_host
  systemctl is-active virtax-control virtax-worker virtax-storage virtax-ingress virtax-console
  # leader borrowed-point warnings MUST be zero on a fresh cluster:
  sudo journalctl -u virtax-control --no-pager | grep -E 'holds memory of another machine|may hold memory of another machine' || echo "NO_BORROWED_POINT_WARNINGS"
  sudo journalctl -u virtax-control --no-pager | grep -cE 'holds memory of another machine|may hold memory of another machine' || true
  # vx objects before any trial: must be the fresh scenario only (or empty)
  vx machine list --json; vx point list --json; vx network list --json; vx disk list --json; vx port list --json
  # tools
  ~/bin/avml --version; sha256sum ~/bin/avml
  ~/bin/yara --version; sha256sum ~/bin/yara
  ~/bin/yr --version; sha256sum ~/bin/yr
  ~/bin/twin-memcap --version; sha256sum ~/bin/twin-memcap
  ~/tf5/venv/bin/pip show volatility3 | grep -E '^(Name|Version):'
  ~/tf5/venv/bin/python -c 'import volatility3; print(getattr(volatility3, "__version__", "n/a"))' 2>/dev/null || true
  sha256sum ~/evidence/vol5.py ~/tf5/isf/6.12.122+deb13-cloud-amd64.json 2>/dev/null || true
  sha256sum ~/virtax-twin/target/release/twin ~/virtax-twin/scenario/rules/twin_beacon.yar
  sha256sum ~/p1/www/debian-13-efi.raw ~/p1/www/seed.iso ~/p1/bin/beacon ~/p1/dvwa-2.5.tar.gz ~/p1/scenario/mock_c2/mock_c2.py 2>/dev/null || true
  sha256sum ~/virtax-twin/certs/tsa/*.pem
  ~/virtax-twin/target/release/twin --help
  ~/virtax-twin/target/release/twin verify --help
  ~/virtax-twin/target/release/twin ledger anchor --help
} 2>&1 | tee ~/v127-preflight/preflight.txt
```

**P0 pass rules (all required before any other item):**
- `vx version` contains `vx 0.1.27` (commit `8b14ca6b…`); `vx cluster version --json` has build
  `c4473dc9b62ba4b2` and `rules == 15` (on a fresh cluster the first leader raises rules to 15
  on founding: if it briefly reports 14, wait for the raise; do not proceed with another build);
  node version files all `0.1.27` (in v0.1.27 each `/var/lib/virtax/installed-server-version-*`
  file has `0.1.27` on line 1 followed by a sha256 manifest of the installed binaries/units;
  compare the first line and record the full file); `modinfo -F virtax_source virtax_host` =
  `3e0e4824860261181ae1f0ac42622632d3787df7dc1b79e33959c40934783ec7`; control/worker/storage
  active.
- Leader borrowed-point grep count is **0** (`NO_BORROWED_POINT_WARNINGS`). If non-zero: FAIL
  precondition — remove named points, stop named hibernations, capture the journal, re-check.
- Host was wiped (no old `/etc/virtax`, no old case dirs; fresh `~/virtax-one-v127/.virtax-state`
  keys; fresh `p1-open` network; fresh `~/cases/v127-*` names).
- Tool versions/hashes recorded and match §7; `twin --help` shows `ledger anchor`,
  `verify --anchor`, `contain --isolate`, `acquire --memcap`, `remediate --yara-x`,
  `incident --memcap` (if not, the hardening commit is not checked out — stop).
- EFI scenario up (`p1-victim` running, HTTP 200, beacon pid, `p1-c2` listening on 4444) and
  `~/p1/state.env` written; record `vx machine list`/`network list`/`disk list`/`point list`.

**Commit:** `results/boxd/v127/lab-preflight/{preflight.txt,cluster-version.json,cli.txt,
cli-mapping.md,timeline.md,toolchain.txt,leader-log-check.txt}` and
`results/boxd/v127/logs/v127-lab.log` (no secrets).

**INCONCLUSIVE** if any P0 check cannot be verified; do not proceed to claim results on a
non-fresh or non-0.1.27 lab.

## 2. Item A — capture/fork N≥20 on the fresh lab

**Goal:** prove `twin capture` + `twin fork` on v0.1.27: capture pause, point ready (incl. pin
wait), fork start/disk copy latency, fresh-network isolation probes, memory-marker guard.

**Run** on the boxd host, one trial per point/fork (repeat 20×; adapt `results/boxd/hardening/`
patterns; do not reuse old case names):

```bash
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API=<HOST_IP>
export VIRTAX_API_KEY="$(cat ~/.virtax-api-key)"
source ~/p1/state.env   # V=..., VIP=..., C2=..., C2IP=...
TWIN=~/virtax-twin/target/release/twin
VX=~/.local/bin/vx
BASE=~/v127/capture_fork; mkdir -p "$BASE"; cd "$BASE"
for n in $(seq 1 20); do
  d="$BASE/trial-$(printf %02d $n)"; mkdir -p "$d"; cd "$d"
  "$TWIN" keygen --out case >/dev/null
  "$TWIN" ledger init --ledger ledger.jsonl --case "v127-cap-$n" --key case.key --actor twin-cli \
    --payload "{\"scenario\":\"v127-capture-fork\",\"trial\":$n}" >/dev/null
  # 1. capture (plants TWINPROV_<32hex>, reads it back, checks held.json guard, captures, waits, pins)
  "$TWIN" capture --machine p1-victim --name "v127-cap-$n" \
    --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
    > capture.json 2> capture.err; echo $? > capture.rc
  POINT=$(jq -r .point_id capture.json)
  # 2. fork on a freshly created network, egress none, with isolation probes
  "$TWIN" fork --point "$POINT" --name "v127-fork-$n" \
    --network "v127-iso-$n-$(date +%s)" --egress eth0=none \
    --probe-port 8080 --probe-path /login.php \
    --check-peer "$C2IP:4444" --check-peer "$VIP:8080" \
    --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
    > fork.json 2> fork.err; echo $? > fork.rc
  # 3. reverse probes from the original/C2 to the fork address (record; see note below)
  FIP=$(jq -r .address fork.json)
  ssh -i ~/.ssh/twin_efi -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null twin@"$VIP" \
    "timeout 3 bash -c 'exec 3<>/dev/tcp/$FIP/8080' 2>/dev/null && echo reverse_fork_8080=OK || echo reverse_fork_8080=FAIL" \
    > reverse-victim-to-fork.txt 2>&1 || true
  "$VX" machine exec "$C2" -- sh -c "timeout 3 bash -c 'exec 3<>/dev/tcp/$FIP/8080' 2>/dev/null && echo reverse_fork_8080=OK || echo reverse_fork_8080=FAIL" \
    > reverse-c2-to-fork.txt 2>&1 || true
  # 4. teardown fork, its disk copies and its fresh network (keep the point? remove after recording)
  FID=$(jq -r .twin_id fork.json); NET=$(jq -r .network_id fork.json)
  "$VX" machine stop "$FID" --force --wait >/dev/null 2>&1 || true
  "$VX" machine remove "$FID" >/dev/null 2>&1 || true
  for ds in $(jq -r '.disk_copy_ids[]?' fork.json); do "$VX" disk remove "$ds" >/dev/null 2>&1 || true; done
  "$VX" network remove "$NET" >/dev/null 2>&1 || true
  "$VX" point remove "$POINT" >/dev/null 2>&1 || true
done
```

Notes:
- `twin fork` fails closed if the named network already exists and is not empty (or requires
  `--reuse-network` for controls); use a unique name per trial.
- `--check-peer` probes from inside the fork; reverse probes must be run from the original/C2
  (`ssh` to `p1-victim`, `vx machine exec` to `p1-c2` if OCI, or ssh to C2). For EFI `p1-c2` has
  no virtax exec; use `ssh -i ~/.ssh/twin_efi twin@$C2IP` if C2 runs sshd, otherwise record the
  reverse probe as run from the victim only and note the C2→fork probe was not available on EFI
  (run the full reverse matrix on the OCI profile if both are OCI).
- If the claim includes OCI capture/fork on v0.1.27, run a separate N=20 on the OCI P0 scenario
  (busybox/DVWA victim) and keep separate CSV/rows; do not pool EFI and OCI.

**Pass rules (N=20, all trials):**
- capture rc=0; `capture_pause_ms`, `point_ready_ms`, `point_wait_call_ms`, `pinned_wait_ms`
  present and recorded (the WIP capture JSON names the pin field `pinned_wait_ms`; map any
  renamed field in `lab-preflight/cli-mapping.md`); report min/median/p95/max.
- `marker_readback_ok=true`; `marker_occurrences >= 1`; `marker_token` matches
  `TWINPROV_[0-9a-f]{32}`; `guard.held_guard` present with `checked=true`,
  `region_collisions=0`, `target_unsure=false`, `refusal=null` (on 0.1.27 the guard is expected
  to pass every trial; a refusal is a FAIL finding — do not pass `--skip-held-guard`).
- `event_anchor` present (`source: vx cluster events --json`, `events_seen > 0`).
- fork rc=0; `start_latency_ms` and `disk_copy_ms` recorded; `address` assigned;
  `network_fresh=true`, `network_members=1`, `public_port_count=0`, `egress="eth0=none"`,
  `control_plane_eth0_egress=false`, `allow_non_none=false`.
- `isolation_checks`: `dns_example_com=FAIL`, `tcp_1.1.1.1:80=FAIL`, `tcp_1.1.1.1:443=FAIL`,
  `gateway_ping=FAIL`, `gateway_tcp_22=FAIL`, `gateway_tcp_80=FAIL`, `gateway_tcp_443=FAIL`,
  `local_service=OK ...200...`, `peer_<C2IP>:4444=FAIL`, `peer_<VIP>:8080=FAIL`; reverse probes
  from victim/C2 to fork FAIL both directions (or documented EFI C2 probe limitation with the
  victim→fork reverse probe FAIL).
- No old network/point/disk/case reused (check `vx network list --json` names/ids are new).

**Fail:** any trial rc≠0, guard refusal, marker readback false, `network_members != 1`,
`network_fresh=false`, any blocked probe OK (especially peer reachable from fresh-network fork),
local service FAIL, reverse probe OK. Keep the failed row and artifacts; a reachable peer from
a fresh-network fork is an isolation failure — stop the lab and investigate before continuing.

**INCONCLUSIVE:** <20 completed due to infra, or a required field missing from capture/fork JSON.
**Commit:** `results/boxd/v127/capture_fork/{capture_fork.csv,capture-N.json,fork-N.json,reverse-*.txt,summary.json,logs/}`.
CSV columns (suggested): `trial_id,rc_capture,rc_fork,capture_pause_ms,point_ready_ms,point_wait_call_ms,pinned_wait_ms,marker_readback_ok,held_checked,region_collisions,target_unsure,fork_start_ms,disk_copy_ms,address,network_fresh,network_members,public_port_count,egress,dns,tcp80,tcp443,gw_ping,gw_tcp22,gw_tcp80,gw_tcp443,local_service,peer_c2,peer_victim,reverse_victim_to_fork,reverse_c2_to_fork,pass,failure_reason`.

## 3. Item B — complete System-RAM coverage manifest

**Goal:** prove `twin acquire` produces a coverage manifest that accounts for every byte of
System RAM, with full-zero mode (`twin-memcap` 1.0.0) and/or AVML 0.22.0 coverage mode, and state
the fidelity limits.

**Run (full-zero, N=20)** — on the fresh OCI fork (recommended; `twin-memcap` is static x86-64
and works in OCI and EFI, but the EFI profile's primary acquisition in the incident is AVML for
cold-boot proof; run full-zero where you claim it):

```bash
# per trial: capture point -> fork on fresh network egress none -> acquire full-zero
"$TWIN" acquire --fork "$FID" --tool memcap --memcap ~/bin/twin-memcap --full-zero \
  --out "$d/out" --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" \
  --transport auto --json > acq.json 2> acq.err; echo $? > acq.rc
cp "$d/out/coverage.json" "$d/coverage.json" 2>/dev/null || true
# keep inspect.json if written; delete the ~2 GiB dump after hashing/verification
```

**Run (AVML 0.22.0 coverage mode, N=20 cold-boot dumps)** — the `twin remediate --yara-proof`
cold-boot branch uses AVML 0.22.0 (`--avml ~/bin/avml`); its coverage manifest is recorded only
if the landed code adds `coverage` to the cold-boot object. If it does not, record AVML version,
binary sha256, dump size/sha256, hash match and state explicitly in the claims that AVML elides
all-zero 16 MiB chunks and no coverage manifest was recorded for cold-boot dumps (or ask for it
to be added; do not claim every-byte coverage for AVML). If running `twin acquire --tool avml`
on the active OCI guest, expect it to fail closed when an elided 16 MiB chunk turns non-zero
before check-zero — record that as the documented AVML limitation, not a pass; the full-zero
mode is the required mode for "every byte of System RAM including zero pages".

**Independent coverage check (read-only, run on a copy of `coverage.json` + `inspect.json` +
the dump headers; do not trust only `twin`'s own verdict):**
- Parse the dump's LiME v1 headers (32 B little-endian: magic `LiME`, version 1, inclusive
  start/end, zero padding) and verify every record lies inside a System RAM range from
  `coverage.json.system_ram_ranges`/`inspect.json` (also check `coverage.json.lime_records`
  matches the parsed headers).
- Full-zero: `coverage.json`: `omitted_ranges == []`, `zero_chunks_elided == []`,
  `bytes_emitted == system_ram_bytes`, `headers_bytes == 32 * record_count`,
  `dump_size_bytes == system_ram_bytes + 32 * record_count`, `omitted_nonzero == false`,
  `coverage == "every_byte_of_system_ram_including_zero_pages"`, `coverage_ok == true`,
  `record_count >= 1`; the acquire JSON (`acq.json`) has `coverage_ok == true`,
  `coverage.coverage == "every_byte_of_system_ram_including_zero_pages"`,
  `coverage.omitted_ranges_count == 0`, `coverage.zero_chunks_elided_count == 0`,
  `coverage.omitted_nonzero == false`.
- AVML mode: `coverage == "all_system_ram_nonzero_chunks"`; every omitted System RAM range is
  listed in `zero_chunks_elided` and `omitted_ranges`, `omitted_nonzero == false`,
  `coverage_ok == true`; the `check-zero` result (from `/tmp/twin-memcap check-zero`) reports
  all-zero for each omitted range; if any elided chunk is non-zero, the tool must have failed
  closed (no sealed entry, rc≠0).
- `sha256_in_fork == sha256_out_of_fork`, `hash_match == true`, `size_in_fork_bytes ==
  size_bytes`, `provenance_marker_ok == true`, `marker_occurrences >= 1`,
  `other_marker_occurrences == 0`, `coverage_sha256` recorded in the `acquisition` ledger entry
  and `coverage.json` present with matching sha.
- Dump hashes are distinct across trials; size is deterministic for full-zero on the same guest
  RAM size (e.g., OCI 2 GiB: 2,147,085,408 B = 2,147,085,312 System RAM + 96 header bytes, 3
  records; EFI Debian 2 GiB may differ if System RAM ranges differ — record actual).
- Fidelity limits stated in the report/summary: fork-acquired replica, not bit-exact original at
  capture time; System RAM only (no MMIO/reserved holes); in-guest acquisition trusts the
  running guest kernel/`/proc/kcore` (kernel rootkit could lie/hide; lockdown blocks kcore); the
  point is retained as primary evidence; never say "all physical RAM" or "bit-exact".

**Pass:** 20/20 full-zero trials pass every check above, and/or 20/20 AVML coverage trials pass
their checks; independent check agrees on all; `coverage_sha256` in ledger.
**Fail:** any record outside System RAM, any non-zero omitted, size/headers mismatch, hash
mismatch, marker failure, missing `coverage.json`/`coverage_sha256`. Keep failed rows.
**INCONCLUSIVE:** <20 completed, or coverage fields absent in the landed build.
**Commit:** `results/boxd/v127/coverage/{coverage_matrix.csv,trial-NN/coverage.json,inspect.json,acq.json,independent-coverage-check.txt,summary.json,logs/}` (no dumps). CSV: `trial_id,tool,tool_version,tool_sha256,rc,size_bytes,system_ram_bytes,record_count,headers_bytes,bytes_emitted,omitted_ranges_count,omitted_nonzero,zero_chunks_elided_count,coverage,coverage_ok,hash_match,marker_ok,other_markers,coverage_sha256,wall_ms,copyout_ms,pass,failure_reason`.

## 4. Item C — lateral isolation matrix, negative controls, original containment

### C.1 Fresh-network egress-none fork matrix (N=20)

Use the Item A forks or dedicated trials; on each fork on a **fresh** network with
`--egress eth0=none` and no public ports, verify inside the fork and from the control plane:

| Probe | Expected | How |
|---|---|---|
| Internet IP TCP `1.1.1.1:80`, `:443` | FAIL | `fork.json.isolation_checks` (`tcp_1.1.1.1:80/443=FAIL`) |
| External DNS `example.com` | FAIL / NXDOMAIN | `dns_example_com=FAIL` |
| Original machine `p1-victim` `:8080` | FAIL | `peer_<VIP>:8080=FAIL` |
| Peer on original network `p1-c2` `:4444` | FAIL | `peer_<C2IP>:4444=FAIL` |
| Gateway `10.64.0.1` ping + TCP 22/80/443 | FAIL | `gateway_ping/ gateway_tcp_*=FAIL` |
| Local carried-over service | HTTP 200 OK | `local_service=OK ...200...` |
| Network membership | only the fork (`network_members=1`, `network_fresh=true`) | fork JSON + `vx machine list --network $NET --json` |
| Public ports | 0 (`public_port_count=0`) | fork JSON + `vx port list --json` (no route to fork IP) |
| Reverse probes victim→fork and C2→fork | FAIL both | `reverse-*.txt` (EFI C2 SSH limitation: record) |
| Host services at host address | enumerate; record `host_services=[]` or exception | `ss -lntup` / docs (host services reachable by design; not a fail if recorded) |

**Pass:** 20/20 forks satisfy every row (with the documented host-services exception recorded).
**Fail:** any peer/original/internet/gateway reachable from a fresh-network egress-none fork;
`network_members != 1`; public port allocated; local service down. Stop and investigate any
isolation breach.

### C.2 Controls (3 runs each; one variable at a time)

- **R1b same-network egress-none:** fork from the same point on `p1-open` with
  `--egress eth0=none --reuse-network` (egress none needs no `--allow-non-none`; the reuse flag
  skips the fresh-network rule for this labelled control): mock C2 `10.64.0.2:4444` and victim
  `10.64.0.3:8080` **reachable**, internet/DNS **FAIL**. Proves egress none alone is not lateral
  isolation; the fresh network is.
- **R2 same-network egress-all:** fork on `p1-open` with `--egress eth0=all --allow-non-none
  --reuse-network`: internet DNS/TCP **OK**, peers **OK** (negative control: uplink and peers
  work).
- **fresh-all:** fork on a fresh network with `--egress eth0=all --allow-non-none`: internet
  DNS/TCP **OK**, original/peers **FAIL both directions** (fresh network blocks peers even with
  egress all).

Record 3 runs per control in `controls.csv`; pass = 3/3 expected outcomes each; any deviation =
FAIL (e.g., R1b peers failing means the network reuse/egress control was not set up as intended;
fresh-all peers OK means network isolation failed).

### C.3 Original containment (N=20)

Run on the fresh scenario original (`p1-victim`; EFI for the scenario, or OCI if the full
isolate matrix is on the OCI profile — see the EFI caveat below):

```bash
"$TWIN" contain --machine "$V" --net eth0 \
  --external-url http://1.1.1.1/ --dns-name example.com \
  --local-health-url http://127.0.0.1:8080/login.php \
  --beacon-process beacon \
  --c2-machine "$C2" --c2-port 4444 --c2-log /var/log/mock_c2.jsonl \
  --peer-health-url "http://$VIP:8080/login.php" \
  --restore --isolate \
  --ledger ledger.jsonl --key case.key --state state.json --vx "$VX" --transport auto --json \
  > contain-$n.json 2> contain-$n.err
```

Required checks per trial:
- **Pre:** external allowed (HTTP 403 from `1.1.1.1` or 200 counts as allowed), DNS resolved,
  local health 200, victim→C2 ok, C2→victim HTTP 200, machine running.
- **Egress-only phase (`--none`):** `flip_ms` recorded; curl `blocked_timeout`; DNS `nxdomain`;
  local health 200; machine running; **same-network peer still reachable both directions** and
  mock C2 keeps receiving beacon ACKs during the phase (`c2_hits_during > 0`) — explicit
  negative control that egress none is outbound-internet only.
- **Unplug phase (`--isolate` / `--unplug`):** `isolate_ok=true`; machine `phase=running`;
  `net_devices_after_unplug=0`; local health 200 (OCI via `vx machine exec`; **EFI caveat:**
  SSH dies with eth0, so the local-health check after unplug cannot use SSH — run the full
  isolate matrix on the OCI profile where API exec survives, and on EFI record the limitation
  and verify `running` + `net_devices_after_unplug=0` via `vx machine get`, not a full EFI
  isolate pass); external blocked; DNS nxdomain; victim→C2 fail; C2→victim fail (both
  directions).
- **Restore (`--restore`):** fresh network id (distinct from the original and each trial),
  egress all, external allowed, DNS resolved, local health 200, `restore_ok=true`; original
  beacon file hash and beacon PIDs unchanged; `vx machine get` shows restored net.
- **Invariants:** `outbound_only=true`, `lateral_isolation=true` (when isolate ran),
  `file_hash_unchanged=true`, `pid_unchanged=true`.

**Pass:** N=20 containment trials 20/20 on the claimed profile (EFI egress-only 20/20; OCI full
`--isolate --restore` 20/20; if claiming both, run 20 each and keep separate CSVs).
**Fail:** any outbound still allowed after egress none; unplug fails / machine stops / net
device remains / peer reachable in either direction after unplug; restore fails; original
process/file changed. Keep failed rows.
**INCONCLUSIVE:** <20; or the EFI isolate local-health check was not measurable (record as
limitation, not pass).
**Commit:** `results/boxd/v127/containment/{containment_matrix.csv,contain-N.json,summary.json}` and
`results/boxd/v127/isolation/{isolation_matrix.csv,controls.csv,iso-N.json,ctrl-*.json,summary.json}`.

## 5. Item D — externally timestamped evidence (RFC 3161)

**Goal:** a third party can verify the checkpoint existed at the TSA's time with only the pinned
TSA root, and all anchor tamper cases fail closed.

**Anchor generation** (on the boxd host; default pinned fallback list Sectigo HTTPS primary,
DigiCert HTTP, FreeTSA HTTPS; fails closed if no pinned TSA answers):

```bash
TWIN=~/virtax-twin/target/release/twin
CASE=~/cases/v127-inc-1   # or any fresh v127 case with checkpoint.json + ledger.jsonl
cd "$CASE"
"$TWIN" ledger anchor --checkpoint checkpoint.json --out checkpoint.tsr \
  --manifest checkpoint.anchor.json --json > anchor.json 2> anchor.err; echo $? > anchor.rc
# fallback TSA checks (record separately; do not overwrite the primary token):
"$TWIN" ledger anchor --checkpoint checkpoint.json --out checkpoint-digicert.tsr \
  --tsa http://timestamp.digicert.com --manifest checkpoint-digicert.anchor.json --json > anchor-digicert.json
"$TWIN" ledger anchor --checkpoint checkpoint.json --out checkpoint-freetsa.tsr \
  --tsa https://freetsa.org/tsr --manifest checkpoint-freetsa.anchor.json --json > anchor-freetsa.json
```

**Offline verify with pinned key/root** (no network needed; run under `unshare -n` if available
to prove no network use):

```bash
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json \
  --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor --json \
  > verify-anchored.json 2> verify-anchored.err; echo $? > verify-anchored.rc
# expect rc=0, ok=true, anchored=true, externally_anchored=true, anchor.kind="rfc3161",
# anchor.hash_alg="sha256", anchor.manifest_checked=true, anchor.tsa_root_sha256 in pinned set
# checkpoint-only (backward compatibility):
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json --json \
  > verify-checkpoint-only.json; # expect rc=0, externally_anchored=false, warning external_anchor_absent
```

**Independent verification without our Ed25519 key:**

```bash
CH=$(python3 -c 'import json;print(json.load(open("checkpoint.json"))["checkpoint_hash"])')
openssl ts -reply -in checkpoint.tsr -text > openssl-ts-text.txt
# choose the pinned root matching the manifest tsa_root_sha256 / subject:
openssl ts -verify -in checkpoint.tsr -digest "$CH" \
  -CAfile ~/virtax-twin/certs/tsa/sectigo-usertrust-rsa.pem \
  -attime "$(python3 -c 'import json;print(int(json.load(open("checkpoint.anchor.json"))["gen_time_unix"]))' 2>/dev/null || date +%s)" \
  > openssl-verify.txt 2>&1; echo "rc=$?" >> openssl-verify.txt
# expect "Verification: OK"
```

Also verify the manifest fields independently: `checkpoint_hash` equals `checkpoint.json`'s;
`gen_time` valid UTC; `token_sha256`/`token_bytes` equal `sha256sum`/`stat` of `checkpoint.tsr`;
`tsa_subject`, `policy_oid`, `hash_alg="sha256"`, `tsa_root_sha256` present.

**Tamper cases (each on copies in `tamper/`; record rc, stderr code, JSON failure code):**
1. **Mutated token:** copy `checkpoint.tsr`, flip one byte in the token (e.g., last byte or a
   byte inside the signature), verify with `--anchor mutated.tsr --require-anchor` → exit 1,
   code `anchor_signature_invalid` (or `anchor_invalid` if the DER structure breaks; record
   actual; pass = non-zero with an anchor failure code, expected `anchor_signature_invalid`).
2. **Unpinned root / unpinned TSA:** generate a self-signed PEM cert (or use a valid unpinned
   CA), `--tsa-root unpinned.pem` → exit 1 `anchor_chain_untrusted` (a malformed/non-cert file
   yields `anchor_invalid`; test with a real self-signed cert to hit `anchor_chain_untrusted`);
   also test a token signed by an unpinned TSA fixture (`tests/fixtures/anchor/`) → exit 1
   `anchor_chain_untrusted`.
3. **Re-signed checkpoint vs old anchor:** copy the case, run
   `twin ledger checkpoint --ledger ledger.jsonl --key case.key --out checkpoint-new.json --time 2027-01-01T00:00:00Z`
   (same key, new checkpoint hash; `--time` takes `YYYY-MM-DDTHH:MM:SSZ` and is a tests-only
   override) and verify `checkpoint-new.json` with the **old** `checkpoint.tsr` → exit 1
   `anchor_message_imprint_mismatch`.
4. **Missing anchor with `--require-anchor`:** verify without `--anchor` and with
   `--require-anchor` → exit 3 `anchor_missing`, `externally_anchored=false`.
5. **Manifest mismatch:** copy `checkpoint.anchor.json`, change `gen_time`/`token_sha256`, verify
   with `--anchor-manifest bad.anchor.json` → exit 1 `anchor_manifest_mismatch`.
6. **Optional:** old token vs old checkpoint with wrong digest → `anchor_message_imprint_mismatch`
   or `anchor_signature_invalid`; token whose signer cert expired relative to today but valid at
   `genTime` → passes with `-attime genTime` (record).

**Pass:** anchor generation succeeds on at least one pinned TSA (primary Sectigo preferred;
record which), `twin verify --require-anchor` exit 0 `externally_anchored=true`, independent
`openssl ts -verify` "Verification: OK", all tamper cases non-zero with exact expected codes,
checkpoint-only verify still exit 0 with `external_anchor_absent` warning.
**Fail:** verify returns 0 on any tampered/unpinned/missing-anchor case; manifest mismatch not
detected; token not verifiable with the pinned root; anchor generation silently falls back to an
unpinned TSA (must fail closed).
**INCONCLUSIVE:** no TSA reachable from the lab host (incident fails closed; record the network
blocker and keep claims unanchored/INCONCLUSIVE); or the anchor CLI/fields differ from the WIP
interface and are missing after the commit.
**Commit:** `results/boxd/v127/anchors/{checkpoint.tsr,checkpoint.anchor.json,anchor.json,openssl-ts-text.txt,openssl-verify.txt,verify-anchored.json,verify-anchored.rc,verify-checkpoint-only.json,tamper-cases.log,tamper/*}` (tokens/manifests are public evidence; no keys).

## 6. Item E — clean-memory remediation on an independent test copy (N≥20)

**Goal:** prove the patch in a twin, a cold-boot clean-memory proof from the patched disk with
no `--point`, marker-zero, dual-engine YARA 0 hits, pslist 0, probe differential, original
untouched, rollback — on a fresh pre-fix point from the v0.1.27 lab.

**Run** (N=20 trials; each trial takes a fresh point of the original or uses one fresh pre-fix
point, patches its own fix fork, stops it, copies the patched disks, creates a cold twin without
`--point` on a fresh network; warm reboot is opt-in diagnostic only):

```bash
TWIN=~/virtax-twin/target/release/twin; VX=~/.local/bin/vx
source ~/p1/state.env
# one fresh pre-fix point captured on the v0.1.27 lab (or per trial):
POINT=$(... twin capture ... | jq -r .point_id)
for n in $(seq 1 20); do
  d=~/v127/cold_boot/trial-$(printf %02d $n); mkdir -p "$d/dumps"; cd "$d"
  "$TWIN" keygen --out case >/dev/null
  "$TWIN" ledger init --ledger ledger.jsonl --case "v127-cold-$n" --key case.key --actor twin-cli \
    --payload "{\"scenario\":\"v127-cold-boot-proof\",\"trial\":$n}" >/dev/null
  "$TWIN" remediate --point "$POINT" --machine "$V" \
    --original-health-url "http://$VIP:8080/login.php" \
    --c2-machine "$C2" --c2-port 4444 --c2-log /var/log/mock_c2.jsonl \
    --yara-proof --rules ~/virtax-twin/scenario/rules/twin_beacon.yar \
    --yara-bin ~/bin/yara --yara-x ~/bin/yr \
    --vol-bin ~/tf5/venv/bin/vol --isf ~/tf5/isf \
    --avml ~/bin/avml --dumps-dir "$d/dumps" \
    --ledger ledger.jsonl --key case.key --state "$d/state.json" --vx "$VX" --transport auto --json \
    > rem.json 2> rem.err; echo $? > rc.txt
  # delete dumps after recording hashes; keep rem.json (no dumps/keys)
  rm -rf "$d/dumps"
done
```

Note: `--yara-proof` in the hardening build means the **cold-boot** proof (the WIP flag name is
legacy); `--no-reboot-proof` / skipping it makes this item INCONCLUSIVE for the incident; the
opt-in warm-reboot diagnostic (`--warm-reboot-diagnostic`) is never a pass gate.

**Pass rules (N=20, all trials):**
- rc=0; `pass=true`; `probe_differential_ok=true` with `beacon_absent_app_200` on the patched
  proof twin and `beacon_present_app_200` on the unpatched twin forked from the pre-fix point
  (`probe_patched_fails=true`, `probe_unpatched_passes=true`).
- `original_untouched=true` (pid, file hashes, HTTP 200, C2 hits, `vx machine get` unchanged);
  `rollback_ok=true` (unpatched twin reproduces beacon present; original never patched).
- Cold-boot object (`rem.json.yara_proof`): `boot_kind == "cold"`, `point_id == null` (JSON
  null), `memory_backing == "fresh_anonymous"`, `proof_ok == true`; `cold_boot.network_fresh ==
  true`, `cold_boot.network_members == 1`, `cold_boot.public_ports == []`,
  `cold_boot.created_with_point == false` (cold twin created without `--point` on a fresh
  network — verify also with `vx machine get`/`vx network` if in doubt);
  `cold_boot.boot_id_changed == true`; `cold_boot.probe` on the cold twin is
  `pid=none bin=no cron=no app=200` (`cold_boot.probe_matches_patched_expect == true`).
- Marker (`yara_proof.marker`): random `TWIN_COLD_MARKER_<32hex>` planted in the fix fork's
  memory only (`present_in_fix_memory == true`), `occurrences_in_cold_dump == 0`,
  `prefix_occurrences_in_cold_dump == 0`, `zero_in_cold_dump == true` (`yara_proof.marker_zero
  == true`).
- Dual scan (`yara_proof.cold_boot.yara` / `.yara_x`): YARA 4.6.0 `rule_hits == 0` and
  `string_hits == 0` (`yara_clean == true`); YARA-X 1.25.0 `rule_hits == 0` and `string_hits
  == 0` (`yara_x_clean == true`); Vol3 `pslist_beacon_rows == 0` and `pslist_rows > 0`;
  `hash_match == true` (in==out); AVML 0.22.0 `avml_version`/`avml_sha256` recorded in
  `yara_proof.cold_boot` (`avml_sha256` matches `~/bin/avml`); YARA/YARA-X `version` and
  `binary_sha256` recorded there too.
- Cold-boot dump hashes/sizes recorded (`yara_proof.cold_boot.dump_sha256`/`dump_size_bytes`);
  no dump committed; `remediated_point_id` recorded.

**Fail:** any cold-boot dump has a YARA or YARA-X hit >0, pslist beacon >0, marker >0, hash
mismatch, probe differential fails, original touched, rollback fails, or `boot_kind` not cold /
`point_id` non-null (e.g., proof forked from a point instead of cold-booting the patched disk).
Keep the failed row and `rem.json`; investigate before claiming.
**INCONCLUSIVE:** <20 trials; cold-boot fields absent; AVML coverage manifest not recorded for
cold dumps (state the AVML elision limitation; do not claim every-byte coverage for them).
**Commit:** `results/boxd/v127/cold_boot/{cold_boot.csv,trial-NN/rem.json,summary.json,run.log}`
(no dumps, no keys). CSV: `trial_id,rc,pass,probe_patched,probe_unpatched,probe_differential,original_untouched,rollback_ok,boot_kind,point_id_null,memory_backing,network_fresh,network_members,public_ports,cold_probe,boot_id_changed,marker_present_fix,marker_occ_cold,marker_prefix_cold,yara_rule_hits,yara_string_hits,yara_x_rule_hits,yara_x_string_hits,yara_clean,yara_x_clean,pslist_beacon_rows,pslist_rows,hash_match,avml_sha256,dump_size_bytes,dump_sha256,duration_s,failure_reason`.

## 7. Item F — tool/artifact version and hash pinning

**Goal:** every tool and artifact version and hash is recorded and matches the pinned value; the
ledger/summary contains the hashes.

Record in `results/boxd/v127/lab-preflight/toolchain.txt` (and verify against each stage JSON):

| Artifact | Expected version / pinned value | Where recorded |
|---|---|---|
| virtax release | `0.1.27`; commit `8b14ca6b60289398feee5ab58a68d2617f6577f2`; cluster build `c4473dc9b62ba4b2`; rules 15; manifest sha `888a26a3…`; SHA256SUMS sha `fb4ce892…` | `vx version`, `vx cluster version --json`, node version files, preflight |
| host module | source sha `3e0e4824860261181ae1f0ac42622632d3787df7dc1b79e33959c40934783ec7` | `modinfo -F virtax_source virtax_host` |
| guest bundle | `guest_library e2674252…`, `guest_source 8cf190ff…`, `guest_files 5356df2c…`, tar sha `9750654a…` | manifest/preflight |
| `vx` | `vx 0.1.27`, tarball sha `ca399501…` (linux-x86_64) / `1183d1ef…` (darwin-arm64) | `vx version`, preflight |
| AVML | `0.22.0`; source tarball sha `8566ffc3…`; measured binary sha is build-dependent — measured `6a8d375b…` (twin-a), `13637086…` (twin-b), `8da12698…` (host build); record the measured hash | `stage-acquire.json` `tool_version`, `tool_sha256`; cold-boot `rem.json` `avml_sha256`; preflight |
| YARA | `4.6.0`; source tarball sha `61ab8008…`; measured binary sha (expected `ddb0887c…`) | `stage-analyze.json` `yara.version`, `yara.binary_sha256`; cold-boot rem.json; preflight |
| YARA-X | `1.25.0`; tarball sha `d41f47bf…`; binary sha `5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3` | `stage-analyze.json` `yara_x.version`, `yara_x.binary_sha256`; cold-boot rem.json; preflight |
| `twin-memcap` | `1.0.0`; binary sha `1507377d…`; source sha `4fe66355…` (WIP) | `stage-acquire.json` `memcap_sha256`, `tool_sha256`; preflight |
| Volatility 3 | `2.28.2` | `stage-analyze.json` `volatility_version`; preflight |
| `vol5.py` | sha `09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6` (committed at `scripts/vol5.py`) | preflight; used via `--vol5 ~/evidence/vol5.py` for OCI |
| dwarf2json | `0.9.0`, sha `e2e75ba5…` | preflight |
| Debian dbgsym deb | sha `c357a073cb93061bbfb831f37e0e8f0118ce1a64fb820a416311f414abda45ac` | preflight |
| EFI ISF | `6.12.122+deb13-cloud-amd64.json`; metadata vmlinux sha `fb730410…`; measured ISF sha256 | `stage-analyze.json` `isf_sha256`, `isf_file`; preflight |
| OCI ISF (if used) | `6.18.66`, sha `2cb4b7d0…` (verify banner `Linux version 6.18.66`) | `stage-analyze.json` `isf_sha256`; preflight |
| YARA rules | repo `scenario/rules/twin_beacon.yar` sha `76aa63d9cffaaf09781155c37142808b3a10006d69b3d828850dcaef36f8e8d0` (measured) | `stage-analyze.json` `rules_sha256`; preflight |
| `twin` binary | measured sha256 | preflight + report |
| scenario inputs | beacon, mock_c2, persistence, DVWA tarball, EFI raw image, seed ISO measured sha256 | `results/boxd/v127/lab-preflight/scenario-hashes.txt`; incident preflight |
| TSA roots | `certs/tsa/*.pem` file sha256; DER pinned fingerprints in `src/anchor.rs` | preflight; anchor manifest `tsa_root_sha256` |

**Pass:** every version matches; every expected hash matches the measured hash; if a built
binary hash differs from the expected one (compiler/rustc), the measured hash is recorded and
explained, and the ledger/summary uses the measured hash; the `acquisition` entry contains
`tool`, `tool_version`, `tool_sha256`, `memcap_sha256` (where used), `coverage_sha256`; the
`analysis` entry contains `volatility_version`, `isf_sha256`, `rules_sha256`, `yara.binary_sha256`,
`yara_x.binary_sha256`; the incident summary contains anchor/tool fields.
**Fail:** a version is not pinned (e.g., `latest`, 0.1.26 accidentally, apt yara 4.5.0,
AVML 0.21.0), a required hash is missing from the ledger/summary, or a recorded hash does not
match the measured artifact.
**INCONCLUSIVE:** missing fields in the landed build; record and request the field rather than
hand-writing a hash.
**Commit:** `results/boxd/v127/lab-preflight/{toolchain.txt,scenario-hashes.txt}` plus a copy of
the relevant stage JSON fields in `results/boxd/v127/coverage/`, `analysis/`, `cold_boot/`.

## 8. Item G — ledger, tamper suite, incident end-to-end, check_claims

**Build/tests on the host (and local as appropriate):**
```bash
cd ~/virtax-twin
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets 2>&1 | tee ~/v127/local/cargo-test.txt
cargo test --test tamper -- --nocapture 2>&1 | tee ~/v127/local/tamper-suite.txt
python3 scripts/check_claims.py 2>&1 | tee ~/v127/local/check_claims.txt
```
Expect `cargo test` all pass (27 tamper cases = 21 ledger/checkpoint + 6 RFC 3161 anchor cases in
the WIP; record the actual count), `check_claims.py` exit 0, fmt/clippy clean.

**Incident end-to-end on v0.1.27 (N≥1 required; N=2 recommended: one `--replay-runs 1`, one
`--replay-runs 2`; both WITHOUT `--no-reboot-proof` so the cold-boot proof runs):**
```bash
export PATH="$HOME/.local/bin:$HOME/bin:$PATH" VIRTAX_API=<HOST_IP> VIRTAX_API_KEY="$(cat ~/.virtax-api-key)"
cd ~/virtax-twin
./target/release/twin incident --scenario dvwa-beacon --case ~/cases/v127-inc-1 --replay-runs 1 \
  > ~/v127/incident/inc-1.log 2>&1; echo $? > ~/v127/incident/inc-1.rc
cd ~/cases/v127-inc-1
cat summary.md
~/virtax-twin/target/release/twin verify --ledger ledger.jsonl --pubkey @case.pub \
  --checkpoint checkpoint.json --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json \
  --require-anchor --json > verify-anchored.json; echo $? > verify-anchored.rc
python3 ~/virtax-twin/scripts/verify_reference.py --ledger ledger.jsonl --pubkey @case.pub \
  --checkpoint checkpoint.json --json > verify-reference.json; echo $? > verify-reference.rc
```
Pass rules for the incident:
- rc=0; `summary.json` `pass=true`; stage keys present: `capture`, `fork_acquisition`,
  `acquire`, `analyze`, `replay`, `contain`, `remediate` (cold-boot); `ledger.verify.ok=true`,
  `ledger.verify.anchored=true` and `ledger.verify.externally_anchored=true`;
  `ledger.anchor` manifest present; `ledger.tamper_checks.tamper_detected=true` and
  `truncation_detected=true`; `twin verify --require-anchor` exit 0 VERIFIED externally
  anchored; `verify_reference.py` exit 0 on ledger+checkpoint; `verify.json` in the case dir
  agrees.
- `summary.json`/`summary.md` include: capture pause/point ready/fork ms; acquire coverage
  (`coverage=every_byte_of_system_ram_including_zero_pages`, `coverage_ok=true`,
  `coverage_sha256`, omitted 0); analysis ground truth true, YARA 4.6.0 + YARA-X 1.25.0
  agreement, ISF/rules/vol versions+hashes; replay differential R1 blocked/R2+R1b answered;
  contain egress-only checks; remediate cold-boot proof (0 YARA/YARA-X hits, pslist 0, marker
  0, boot_kind cold, point_id null, probe differential, original untouched, rollback); anchor
  gen_time/TSA/token sha/root sha; ledger head/root; tamper line + code
  (`payload_hash_mismatch`), truncation (`tail_truncation`); cleanup counts.
- Self-checks: tamper at exact line/seq detected; tail truncation detected; wrong key fails;
  `case.pub` present, `case.key` not copied; `checkpoint.tsr` + `checkpoint.anchor.json` present.
- `scripts/check_claims.py` exit 0; claims/docs updated only after the v127 results pass and cite
  `results/boxd/v127/`; old claims labeled historical.
- Fresh-host lab: the provisioning log (`scripts/v127-lab.sh --apply`) shows wiped host → 0.1.27
  → tools → scenario → incident; record wall times in `lab-preflight/timeline.md`.

**Fail:** incident rc≠0; verify not externally anchored; tamper/truncation self-check not
detected; cold-boot skipped (`--no-reboot-proof` used) while claiming it; `case.key`/dumps in
the case copy; `check_claims.py` fails.
**INCONCLUSIVE:** incident fails only at TSA anchoring because no TSA is reachable (record and
re-run when reachable); or missing required fields in the landed build.
**Commit:** `results/boxd/v127/incident/v127-inc-N/{summary.json,summary.md,ledger.jsonl,checkpoint.json,checkpoint.tsr,checkpoint.anchor.json,verify*.json,stage-*.json,tamper/,case.pub}` (no `case.key`, no dumps), `results/boxd/v127/local/{tamper-suite.txt,cargo-test.txt,check_claims.txt,demo-run.txt}`.

## 9. Item H — unsupported guest profiles fail closed

**Goal:** prove the tool refuses or fails closed when the scenario/guest profile is not the
supported one (it must not silently pass, seal a wrong result, or claim a different profile).

Run on the fresh lab; record stdout/stderr/rc and `vx machine list`/`point list` before/after
(no new objects, no case dir or no sealed entry):

1. **Unknown scenario profile:**
   `twin incident --scenario no-such-profile --case /tmp/v127-neg-1` → exit 1; stderr contains
   `scenario profile "no-such-profile" not found` and lists `profiles: dvwa-beacon`; no case
   directory created / no ledger entry; no vx objects changed.
2. **Missing/malformed scenario file:** `--scenario-file /tmp/missing.json` → exit 1; invalid
   JSON copy → exit 1; profile missing `victim.name` or `mock_c2.name` → exit 1 (load error).
3. **Scenario victim not matching the running lab:** copy `scenario/ground_truth.json` to
   `/tmp/bad-profile.json` and change `profiles.dvwa-beacon.victim.name` to
   `nonexistent-victim` (or a machine that is not the prepared victim); run
   `twin incident --scenario-file /tmp/bad-profile.json --scenario dvwa-beacon --case /tmp/v127-neg-2`
   → exit 1, `victim ... not found` / `scenario preflight failed` before any case/ledger/point.
   Also test with `p1-victim` stopped (or a non-scenario machine) → preflight fails
   (`victim_phase`, `host_http`, `beacon_pid`, or `preflight_ok=false`), exit 1; restore the
   scenario afterward.
4. **Wrong analysis path/ISF:** `twin analyze --dump <dump> --isf <isf> --rules <rules> --out
   <dir> --path auto --yara-bin ~/bin/yara --yara-x ~/bin/yr` on an EFI dump with the OCI 6.18
   ISF (or an OCI dump with the EFI ISF) → exit 1; `findings.header_only_guard=false` or
   `findings.banner_match=false`/`ground_truth_match=false`; no "pass". Use a small kept
   cold-boot dump or a synthetic dump, delete afterward. `twin analyze ... --path bogus` → exit
   2 (`--path must be oci, efi or auto`). `twin analyze ... --path oci` without `vol5.py` →
   fails with `vol5.py not found ...` (pass `--vol5 /nonexistent` to force it).
5. **Unsupported acquisition tool / fork egress:** `twin acquire --fork <id> --tool bogus` →
   exit 2 (`unsupported acquisition tool`); `twin fork --egress eth0=all` without
   `--allow-non-none` → exit 2 refusal; `twin fork` naming an existing non-empty network
   without `--reuse-network` → fails closed (no fork created; `network ... already exists`).
6. **Provenance refusal:** `twin marker-check --dump <cold-boot dump> --state <state> --token
   <TWINPROV_random32hex>` (or a dump from another machine) → exit 5, `marker_occurrences=0`,
   `provenance_marker_ok=false`; `twin marker-check` with the target token/dump → exit 0. This
   proves the marker guard refuses an unverified dump.
7. **Guest transport mismatch:** on an EFI machine `twin capture --transport vx` → guard failure
   (exit 6) because EFI has no virtax guest channel; on an OCI machine with `--transport ssh`
   and no sshd/key → fails closed; record. (OCI uses `vx exec`, EFI uses SSH; any other guest
   kind has no transport and fails closed.)

**Pass:** every negative case exits non-zero with the expected error class/message and leaves
no case/ledger/point/machine behind; marker-check refuses the wrong dump with exit 5.
**Fail:** any negative case exits 0, seals an entry, creates a case/point, or reports a pass on
an unsupported profile.
**INCONCLUSIVE:** a command is not available in the landed build or a flag differs (record and
map).
**Commit:** `results/boxd/v127/negative/{case-N.log,rc.txt,before-vx.txt,after-vx.txt,summary.md}`.

## 10. Item I — old vs new results

- **Old v0.1.26 results are preserved untouched.** They are the committed files at main
  `7dd6228` (the old results landed in `93c2392`/`eb6c292`, after `681652b`): `results/boxd/{capture_fork,acquisition,analysis,replay,containment,remediation}.csv`,
  `summary.md`, `failure_injection.log`, `controls.log`, `hour0.log`, `environment.txt`,
  `quickstart.log`, `quickstart/`, `incident/inc-2,inc-3`, `hardening/` (the 2026-12-30
  hardening proofs on 0.1.26), `results/local/`, `evidence/p0/`. **Never edit, delete or
  re-sort old rows**; old failed rows (15/20 sockstat, warm-reboot YARA residual hits, old
  hash mismatches) stay exactly as recorded.
- **New v0.1.27 results go only under `results/boxd/v127/`** with the tree in §0. Every summary
  cites `v0.1.27` + `results/boxd/v127/...`.
- **Labeling:** add `results/boxd/v127/README.md` mapping each item to artifacts and verdicts;
  if the Captain wants a single legacy archive directory, create
  `results/boxd/legacy-v0126/README.md` (and optional byte-identical copies, verified by sha256)
  stating "historical v0.1.26 results (twin-a/twin-b, 2026-12-29/30, base 7dd6228), kept
  unchanged; not superseded in place; v0.1.27 re-proof is under results/boxd/v127/". Do not
  `git mv` old files unless the Captain explicitly asks.
- **Claims/docs:** update `docs/claims.md`, `docs/evidence-program.md`, `docs/isolation.md`,
  `docs/ledger.md`, `docs/submission.md`, `README.md` only after the v127 items pass; keep
  separate "v0.1.26 historical" and "v0.1.27 fresh lab" columns/paragraphs; never combine old
  and new N/medians; add the v0.1.27 pins and the #2966-fixed-but-marker-guard-kept wording;
  run `python3 scripts/check_claims.py`. New claims must cite `results/boxd/v127/`.
- **Pass:** old files byte-identical (record `git diff --stat 7dd6228 -- results/boxd` shows no
  edits to old files); new tree complete; `check_claims.py` exit 0; claims clearly separate.
  **Fail:** any old row edited/deleted or any new result written into an old CSV/directory.

## 11. Final sign-off table (fill after running)

| Item | N | Pass/Fail/Inconclusive | Key measured values | Artifacts |
|---|---:|---|---|---|
| P0 preflight (0.1.27 pins, fresh lab, leader log 0) | 1 | | build `c4473dc9…`, rules 15, module `3e0e4824…` | `results/boxd/v127/lab-preflight/` |
| A capture/fork | 20 | | pause / ready / pin wait / fork ms, guard, probes | `results/boxd/v127/capture_fork/` |
| B coverage manifest | 20 | | size = System RAM + 32×records, omitted 0 / elided verified zero | `results/boxd/v127/coverage/` |
| C isolation + controls + containment | 20 + 3×3 + 20 | | members=1, ports=0, probes blocked; R1b peers OK; unplug both ways fail | `results/boxd/v127/{isolation,containment}/` |
| D RFC 3161 anchor + tamper | 1 case + 3 TSA + 5 tamper | | genTime, token sha, root sha, openssl OK, codes | `results/boxd/v127/anchors/` |
| E cold-boot remediation | 20 | | 0 YARA/YARA-X hits, pslist 0, marker 0, probe differential, original untouched | `results/boxd/v127/cold_boot/` |
| F tool/hash pinning | 1 | | all versions/hashes recorded in ledger/summary | `results/boxd/v127/lab-preflight/toolchain.txt` |
| G ledger/tamper/incident/claims | 1–2 incident + 27 tests | | verify anchored, tamper/truncation detected, check_claims 0 | `results/boxd/v127/{incident,local}/` |
| H fail-closed profiles | 7+ negatives | | all non-zero, no sealed entry/objects | `results/boxd/v127/negative/` |
| I old vs new | 1 | | old untouched, new under v127, claims separated | `results/boxd/v127/README.md` |

**Overall verdict rule:** the independent re-proof is PASS only if every item is PASS on the
fresh v0.1.27 lab with committed raw artifacts, the old v0.1.26 results remain intact, and
`check_claims.py` passes. Any FAIL/INCONCLUSIVE item is reported as such (with the failed rows
kept); never upgrade an inconclusive item to pass by wording.

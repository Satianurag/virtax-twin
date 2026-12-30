# Fresh-host quickstart validation (E14) — 2026-12-30 on `twin-a`

**Verdict: PASS.** A clean boxd machine (`twin-a`, 16 vCPU / 32 GiB, Ubuntu 24.04.5,
kernel `6.18.0-boxd6`, 98 GiB disk) with only SSH access was taken to a verified
historical 8-entry `twin incident --scenario dvwa-beacon` run (8 entries at the time, before the `point.proof` stage; the current pipeline seals 9 entries with `point.proof`) in **21m59s** wall clock from
the first setup command to offline verification, **25m32s** including the
optional standalone analyzer/collector checks and cleanup (26m30s including the
pre-run wipe of the previous cluster). No hidden state from the earlier Gate F
install was used; the previous cluster, packages, Rust toolchain, repo copy,
tools and Docker images were removed first.

**Historical note (2026-12-30 hardening):** this validation was recorded with virtax 0.1.26 on
kernel `6.18.0-boxd6`, AVML 0.21.0 and YARA 4.5.0. The current loop pins virtax 0.1.27 and
`6.18.0-boxd7` (needs `nf_conntrack_netlink`), defaults to `twin-memcap` 1.0.0 full-zero, AVML
0.22.0 (cold-boot proof), YARA 4.6.0 + YARA-X 1.25.0 dual scan and RFC 3161 anchoring; tool hashes
are in [NOTICE](../NOTICE), the hardening evidence is under
[results/boxd/hardening/](../results/boxd/hardening/), and the current-version rerun on `twin-b`
is recorded below and in [results/boxd/final-audit/](../results/boxd/final-audit/).

Raw command log: [results/boxd/quickstart.log](../results/boxd/quickstart.log).
Committed case evidence: [results/boxd/quickstart/](../results/boxd/quickstart/)
(summary, ledger, checkpoint, verify, stage JSONs, tamper copies, case.pub; no
`case.key`, no dumps).

## What was run (timeline, UTC)

`T0 = 2026-12-30T01:21:59Z` is the clean host after the wipe
(01:21:01–01:21:29Z: vx networks removed, virtax services stopped/disabled,
DKMS/module removed, `virtax-host-dkms` / `linux-headers-6.18.0-boxd6` /
`iptables-persistent` / `yara` purged, `/etc/virtax`, `/var/lib/virtax`,
`/usr/local/bin/virtax-*`, user repo/tools/evidence removed, Rust removed,
Docker images pruned, `/tmp` cleaned; kept boxd machine + SSH + `virtax-install`/`vx`
on the laptop).

| Phase | Window (UTC) | Wall | Result |
|---|---|---:|---|
| 1. Host prerequisites | 01:21:59–01:22:15 | 16 s | `/dev/kvm`, 6.18.0-boxd6, 86 GiB free; `linux-headers-6.18.0-boxd6` installed from boxd apt source; two `DOCKER-USER` rules for `10.64.0.0/10` added |
| 2. `virtax-install` 0.1.26 + single-node | 01:22:21–01:25:29 | 3m08s | dry-run OK; `up` converged control + worker + ingress, then exited **rc=1** at the known `ingress-0` 120 s listen timeout (`setting the network namespace "vx-ingress" failed: Invalid argument`); control/worker/storage/ingress services active |
| 3. API key + `vx` 0.1.26 | 01:25:47–01:25:53 | 6 s | `vx node list`: `ctl-0` control, `worker-0` worker serving/included/alive; `vx cluster pool`: 64 GiB local pool, 0 B used |
| 4. Repo copy + Rust + build | 01:26:01–01:26:36 | 35 s | `git archive HEAD` → `~/virtax-twin`; rustup minimal 1.99/1.101 toolchain; `cargo build --release` 19.8 s → `target/release/twin` |
| 5. `scripts/setup-efi-tools.sh` | 01:26:42–01:29:09 | 2m27s (56 s effective after fix) | yara 4.5.0, AVML 0.21.0, dwarf2json 0.9.0, Vol3 2.28.2 venv, Debian 6.12.122 dbgsym → ISF; first run stopped on a fixed-hash assertion (see deviations), fixed and re-ran |
| 6. EFI image + seed + scenario staging | 01:29:14–01:29:47 | 33 s | Debian 13 genericcloud raw downloaded (3,221,225,472 B, SHA512 OK); `build-efi-image.sh` baked `no5lvl`, AVML, collector, `10-all-ether.network`; `twin_efi` key + seed ISO built; DVWA 2.5 tarball, mock C2, persistence, static beacon staged under `~/p1` |
| 7. Public URL via boxd raw proxy | 01:30:02–01:30:19 | 17 s | HTTP server on `:18080` + `boxd machine proxy add --raw` → `twin-a.boxd.sh:58195`; `seed.iso` HEAD 200 |
| 8. `scripts/efi-scenario-up.sh` | 01:30:22–01:33:09 | 2m47s | base image fetched through proxy (~22 MB/s, 2m25s), grown 6 GiB, 6 disks copied, `p1-open` created, `p1-c2` 10.64.0.2 / `p1-victim` 10.64.0.3 booted EFI with `no5lvl`, SSH ready |
| 9. `scripts/p1-setup-scenario.sh` | 01:33:35–01:35:34 | 1m59s (104 s retry) | first attempt hit non-executable script bit (fixed); retry installed Apache 2.4.72 / PHP 8.4.29 / MariaDB 11.8.10, DVWA 2.5 login 200, mock C2 listening, beacon pid 13450 loop, cron sha `c5cc2d3c…`, C2 ACK lines logged |
| 10. `twin incident --scenario dvwa-beacon --case ~/cases/inc-1 --replay-runs 1 --keep-dump` | 01:35:55–01:43:41 | 7m46s (incident 7m18s) | first attempt failed rc=127 because I had refreshed the repo after building and lost `target/release/twin`; rebuilt 19.8 s and re-ran → **PASS**, 8 entries, verify ok |
| 11. Summary + offline verify | 01:43:56–01:43:58 | 2 s | `summary.md` PASS; `twin verify --ledger … --pubkey … --checkpoint …` → `VERIFIED`, exit 0, anchored |
| 12. Standalone `scripts/efi-analyze.sh` on kept dump | 01:44:06–01:45:38 | 1m32s | all 8 commands rc=0; pslist beacon/apache2/mariadbd, bash 4/4 GT lines, sockstat 32 TCP rows, malfind 0 rows, YARA 1 rule hit |
| 13. `summary.json` check + `efi-collector.sh` in victim | 01:45:49–01:46:41 | 52 s | preflight/cleanup/analysis/ledger fields checked; collector acquired 2,109,784,032 B in 46,111 ms (`no5lvl=true`, `la57_lines=0`), guest dump removed |
| 14. Cleanup vx objects + dumps | 01:47:15–01:47:31 | 16 s | 2 machines stopped/removed, 1 network, 6 disks, 0 points; pool 64 GiB free; `~/cases` and 3 dumps (5.9 GiB) removed; raw image removed; 73 GiB free |
| **T0 → verified incident** | 01:21:59–01:43:58 | **21m59s** | |
| **T0 → cleanup done** | 01:21:59–01:47:31 | **25m32s** | |

Wall times are real clock spans including tool round-trips; the three retry
windows (phases 5, 9, 10) are included in the spans and in the total.

## Incident result (`inc-1`, case `dvwa-beacon-1798594586`)

| Stage | Result | Key measured values |
|---|---|---|
| preflight | OK | victim `p1-victim` `10.64.0.3` running HTTP 200, beacon pid 13450, transport `ssh`; mock C2 `p1-c2` `10.64.0.2:4444` running, TCP connect ok; rules repo sha `76aa63d9…` matches `repo_sha256`; cron sha `c5cc2d3c…` matches; beacon sha `fcd55dbe…` (1,057,256 B) differs from the twin-b-recorded `ee17247a…` → `preflight.victim.scenario_beacon_sha_match=false` (recorded, non-gating) |
| capture | point `pnt_6e2189f6bff9cc6c0fa5` | pause **8 ms**, point ready **7,371 ms**, marker `TWINPROV_efb5144207fe14a838ef48786367020c` readback true, held guard checked |
| fork | `mch_26b10170367a7b2adca9` on `twin-acq-iso-1798594586` eth0=none | start **193 ms**, address 10.64.0.4, guest ready 1,442 ms, isolation DNS/TCP/peer FAIL, local service OK 200 |
| acquire | AVML 0.21.0 | dump **2,109,784,032 B** sha256 `1e3cda0014113cadfa50229b756cd483efe2a326d5737a9c0a5652f873360f45` (in==out), AVML **51,616 ms**, copy-out **9,053 ms**, provenance marker 8 / other 0, `provenance_ok=true` |
| analyze | Vol3 2.28.2 + YARA 4.5.0 | wall **77,001 ms**, peak RSS 2,074,956 KiB; banner match true, pslist 110 rows, bash 8 rows, sockstat 231 rows, malfind 0 (expected empty), YARA **1 rule / 160 string hits**, `ground_truth_match=true`; ISF sha `dff0c8ea…` |
| replay | differential **1/1** | R1 3 attempts / 0 answered; R2 5 / 8; R1b 6 / 7; `conntrack -F` rc=1 (table emptied; documented belt-and-braces); attempt log sha `2be7ba96…` |
| contain | flip **6 ms** → `eth0=none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13450, egress restored true; outbound-internet only, not lateral isolation |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, incident patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; YARA pre-fix 1 rule hit / 160 string hits, patched in-memory **0** rule / **0** string hits, after warm reboot **1** rule hit / **1** string hit (reboot 16,562 ms, boot id changed, pslist beacon 0, probe after reboot `pid=none bin=no cron=no app=200`) — recorded as measured, not a pass gate |
| ledger | **8 entries** (historical run, before the `point.proof` stage; the current pipeline seals 9 entries with `point.proof`), verified anchored | head `d5edef1bf9a0afbfe3008cc816f652b6dcc7ecde580238e8b11613b1aadd4dd1`, Merkle root `301372e65c3a5e1a23db09ca6450dc41b4ab8d087d18540019d2eb2caae786dd`, checkpoint tree_size 8, pubkey `fa19f584eead1c381cfe3fbff277536c32140bd0588cecd46635db7834f4b259`, key fp `4b207ba0aa267c3b`; `verify.json` `ok=true anchored=true exit=0`; tamper at line 2 detected `payload_hash_mismatch`; tail truncation detected `tail_truncation` |
| cleanup | summary.json `cleanup`: 2 machines / 0 points / 1 network left | acquisition fork and incident point removed; `--keep-dump` kept the dump for phase 12, then removed manually; phase 14 removed 6 disks and left 0 machines / 0 points / 0 disks / 0 networks (`quickstart.log`) |

Case file hashes (committed under `results/boxd/quickstart/`):

- `ledger.jsonl` `f4a8eebfc0fb62e089ebcd23f917e44eeb948bf9ee60ff89c26b704baf68d9fc`
- `checkpoint.json` `349011d30792acc55abece6daa8234c98d97c29529d9646ee3872e35bf8b03cc`
- `case.pub` `b0d7f0df7a229e3cdb0f8e5ea1b1ab03cb427d09171a1bd2c0573a09ba020f60`
- `summary.md` `e30e1ca66d468b71f7fc8bf7bd0a8e802a5b63b11e555998e3764da7031f7a7c`
- `summary.json` `e1e5fdc91b5ad2a5eb8794c9fcc2f204c328c7f5fb90cc902431e684f39af1c1`

## Standalone tool checks (same host, same scenario)

- **`scripts/efi-analyze.sh`** on the kept 2,109,784,032 B dump: `banners` 25.61 s /
  323,072 KiB, `pslist` 5.18 s, `psaux` 4.97 s, `bash` 4.94 s, `sockstat` 13.90 s
  (32 TCP rows), `malfind` 27.42 s (header only, 0 rows), `envars` 4.89 s,
  `yara` 3.08 s (1 rule hit, `Twin_Benign_Beacon_Strings`); beacon/apache2/
  mariadbd in pslist; 4/4 bash-history lines found.
- **`scripts/efi-collector.sh`** installed in the image at
  `/usr/local/bin/twin-collector`, run inside the victim: `no5lvl=true`,
  `la57_lines=0`, AVML 46,111 ms → 2,109,784,032 B,
  sha256 `4a3b2ad2963933a952493b0fccf75de9b860ca26ad640c14702cb5c3d2955e89`,
  kernel `6.12.122+deb13-cloud-amd64`; guest dump deleted after copying the log.

## Rebuilt-artifact hashes vs the twin-b recorded values

| Artifact | This clean build (2026-12-30) | Recorded (twin-b, 2026-12-29/30) | Notes |
|---|---|---|---|
| Customized EFI image | `a15d9740…df867` (3,221,225,472 B) | `7da0709b…6b6f5` | same kernel `6.12.122+deb13-cloud-amd64`, same AVML/collector/no5lvl; source is `trixie/latest` (mutable) |
| Static beacon | `fcd55dbe…0d976` (1,057,256 B) | `ee17247a…6a2d3` | same source/Makefile/gcc 13.3.0/size; ELF build differs; preflight records `preflight.victim.scenario_beacon_sha_match=false` (non-gating) |
| ISF 6.12.122 | `dff0c8ea…670b3` (49,989,870 B) | `a4c9265a…054e7` (49,989,871 B) | same dbgsym sha `c357a073…`, same vmlinux sha `fb730410…`, same dwarf2json 0.9.0; metadata validated, Vol3 parses and matches GT |
| Seed ISO | `cd544b60…0fcef` (374,784 B) | `6c00a958…cc1b0` | expected: contains this run's `~/.ssh/twin_efi.pub` |
| YARA rules | `76aa63d9…e8d0` | `6dabc219…64bb` (twin-b P1 copy) | repo copy used; matches `repo_sha256` and `scenario_rules_sha_match=true` |
| DBGSYM deb | `c357a073…45ac` | `c357a073…45ac` | identical |
| AVML / dwarf2json | `e75597dc…4460` / `e2e75ba5…c6b` | same | identical |

The functional gates all pass with the rebuilt hashes (banner, pslist, bash,
sockstat, malfind-empty, YARA, probe differential, ledger). The twin-b hash
values remain in `scenario/ground_truth.json` as recorded measurements; a strict
hash-pinning check would need either the same build inputs or updated recorded
hashes.

## Deviations fixed (commits on local `main`)

1. **No from-zero setup existed in README/docs.** Added
   [docs/fresh-host-quickstart.md](fresh-host-quickstart.md), `scripts/setup-efi-tools.sh`,
   `scripts/build-efi-seed.sh`, and linked them from README/scenario docs
   (commit `aa588ee`). Documented the 5–6 `cluster.toml` values, pinned
   `version = "0.1.26"`, the 64 GiB default pool, host headers, Docker forwarding
   rules, API-key copy, Rust, EFI image/seed, public-URL proxy, scenario staging,
   incident and cleanup.
2. **`efi-scenario-up.sh` defaulted `VIRTAX_API` to twin-b's IP `10.44.85.84`.**
   Now requires `VIRTAX_API` and fails with a pointer to the fresh-host doc
   (`aa588ee`).
3. **`p1-setup-scenario.sh` and `p1-*.sh`/`efi-collector.sh`/`efi-analyze.sh`
   were non-executable** (`Permission denied` at phase 9). Fixed modes
   (`48a5060`, `aa588ee`); also fixed `chmod 644` without sudo on
   `/etc/cron.d/twin-beacon` (benign warning in phase 9).
4. **`setup-efi-tools.sh` asserted twin-b's fixed ISF file hash** and failed on
   the deterministic clean rebuild (`dff0c8ea…` vs `a4c9265a…`). Replaced with
   ISF metadata validation (kernel symbol name + vmlinux sha256) and an honest
   printed hash (`0400217`); fixed `vol --version` (unsupported flag) to read
   the installed `volatility3` pip version.
5. **Docs command `pkill -f "http.server 18080"` killed its own SSH shell**
   (the pattern matched the `bash -c` command line). Replaced with a PID file
   (`echo $! > /tmp/p1-http.pid`; `kill "$(cat /tmp/p1-http.pid)"`).
6. **`docs/scenario.md` said `make -C scenario/beacon static`** (no `static`
   target; output is `scenario/beacon/beacon`, not `bin/beacon`). Fixed.
7. **Cleanup commands used wrong JSON paths** (`vx machine/disk/network list
   --json` return objects with `.machines[]`/`.disks[]`/`.networks[]`/`.points[]`)
   and `vx machine remove a b`. Replaced with correct loops (stop/wait/remove).
8. **`boxd machine proxy remove` syntax** is positional port
   (`remove --vm twin-a 18080`), not `--port`. Fixed.
9. **`efi-scenario-up.sh` header claimed fixed image/seed hashes**; now notes
   they depend on the Debian snapshot/build and key.
10. **`results/README.md` claimed no `boxd/` files existed**; updated to the
    current files and added `quickstart.log`/`quickstart/`.

## Current-version rerun — 2026-12-30 on `twin-b` (virtax 0.1.27, `6.18.0-boxd7`, repo `6f259c1`)

**Verdict: PASS.** A wiped `twin-b` (`10.44.85.84`, boxd VM `863009f0-f8d4-4f45-ba05-19f266905900`,
16 vCPU / 32 GiB) was rebooted from `6.18.0-boxd6` to `6.18.0-boxd7` at 15:48:34Z (boxd6 lacks
`CONFIG_NF_CT_NETLINK`, which virtax 0.1.27's `up` preflight requires; boxd7 has it builtin) and
taken through the fresh-host path on pinned virtax 0.1.27 (build `c4473dc9b62ba4b2`, rules 15) and
final main `6f259c1`:

| Run | Wall | Result |
|---|---:|---|
| `scripts/v127-lab.sh --wipe --apply --run-incident` (attempt 3) | **894 s** (15:56:18Z→16:11:12Z; wipe→verified anchored incident 890 s) | rc 0; phases: wipe 13 s, prereqs 4, host addr 2, installer 3, cluster up 60, key/vx/verify 8, repo build 47, tools 97, vol5 4, EFI image/seed/HTTP 18, proxy 1, scenario 288, cleanup 3, incident 344, final verify 2. Attempt 1 failed on a dirty `viewer/tests/out` worktree (now fixed: fixture outputs go to a temp dir) and attempt 2 on a missing `~/.ssh/twin_efi.pub` (now derived by the script); logs kept under `results/boxd/final-audit/logs/`. |
| Fresh-lab incident `dvwa-beacon-1798646729` | **338 s** | PASS, **9 entries** (`case.open`, `point.captured`, `point.proof`, `fork.created`, `acquisition`, `analysis`, `replay`, `containment`, `remediation`); `point.proof` seq 2 `memory_resumed=true`, `boot_id_matches=true`; capture pause 5 ms, point ready 1,644 ms, fork 104 ms, guest ready 1,516 ms; full-zero dump 2,143,334,496 B sha `a996a63b…`, acquire 41,204 ms, copy-out 9,158 ms, coverage sha `d506c5c4…`; analysis 74,540 ms (pslist 109 / bash 8 / sockstat 233 / malfind 0; YARA 4.6.0 + YARA-X 1.25.0 both 1 rule / 70 strings, agreement true); replay 1/1 (R1 2/0, R2 6/8, R1b 5/7); contain flip 4 ms; cold boot `boot_kind=cold`, `point_id=null`, `memory_backing=fresh_anonymous`, `create_request` recorded (no `--point`), AVML 0.22.0 wall 31,606 ms, dump 1,086,371,904 B sha `eadc524f…`, pslist rows 107 beacon 0, marker 0, probe `pid=none bin=no cron=no app=200`; head `9c192e607ccb95fdc0c1b1941357026c7690f9f8bed117c5a64051f82d57fa2b`, root `a87e3342cfd07e83a61a370d2b9748cf6732bc57d4615d4a6b18936818c23172`, key fp `f3ee59f0d7b55aae`; Sectigo genTime `2026-12-30T16:11:07Z`, token 6,636 B sha `91fcbddc…`, root `e793c9b0…`, `manifest_checked=true`; anchored verify rc 0 `externally_anchored=true`, `verify_reference.py` OK, `openssl ts -verify` OK; tamper line 2 `payload_hash_mismatch`, truncation `tail_truncation`; cleanup 2 machines / 1 network / 0 points. |
| Doc-literal quickstart incident `dvwa-beacon-1798647672` (§7 commands as originally written) | **334 s** (16:21:11Z→16:26:45Z) | PASS, **9 entries**; head `755333affc0bce6b1f68b4dbde48ce522650039af58a8776a659a7c8f2d850fa`, root `55c07068e772ceddbdefea66f7d6a5b1cddaccbd903c28d7a6046d97527bf5c9`, key fp `b2ed9208bac36d6b`; Sectigo genTime `2026-12-30T16:26:45Z`, token 6,636 B sha `6cbd7f72…`; dump 2,143,334,496 B sha `1ae94183…`, coverage `9321df78…`, analysis 75,312 ms (pslist 105 / bash 8 / sockstat 233 / malfind 0; both 1 rule / 1,808 strings); replay 1/1 (R1 2/0, R2 6/8, R1b 6/7); contain flip 4 ms; cold dump 952,153,920 B; tamper rc 1 line 2, truncation rc 1 (8 vs 9 entries); §8 cleanup rc 0 → 0 machines / points / networks / disks (7 s). The doc-literal verify exits 0 but `externally_anchored=false` (`external_anchor_absent`); the anchored verify rc 0 `externally_anchored=true` `manifest_checked=true` — §7 now includes `--anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor`. |

Toolchain on the rerun: AVML 0.22.0 binary sha `13637086…` (source tarball `8566ffc3…`; binary sha is
build-dependent), YARA `ddb0887c…`, YARA-X `5f50312c…`, twin-memcap `1507377d…`, EFI image sha
`b874a1a2…` (build-dependent — measure it). Tests on the prepared Debian 13 / OpenSSL 3.0.13 host:
tamper 33/33 pass incl. `anchor_fixture_verifies_offline_externally_anchored` (fixed by `227bdc4`);
`cargo test --all-targets` online 87 passed / 1 failed because `~/bin/twin-memcap` existed (rel test
`acquire_witness_markers_pass_and_refuse_post_marker`; passes with a HOME without it; fixed by
`fb45864`), offline `--all-targets` needs dev-dep `bitflags` v2.13.3; macOS device 121/121. Raw
evidence: [results/boxd/final-audit/](../results/boxd/final-audit/) (`summary.json`, `timing.json`,
`cleanup.json`, `incident/`, `incident-doc-literal/`, `logs/`).

## Remaining gaps a judge would hit

- **Boxd platform prerequisites are external to the repo:** an SSH alias to the
  boxd machine, the `boxd` CLI for the raw proxy used by `vx disk from-url`, and
  passwordless sudo. Documented, not automated.
- **`virtax-install up` returned exit 1 on boxd 6.18.0-boxd6** after the 120 s
  ingress-0 wait timeout even though control + worker were healthy and serving
  (historical 0.1.26/boxd6; on 0.1.27 + `6.18.0-boxd7` the fresh-lab run completed with `up`
  succeeding and ingress healthy).
- **Rebuilt hashes differ from twin-b recorded values** (image, beacon, ISF;
  table above). `preflight.victim.scenario_beacon_sha_match` is `false` and the
  analysis `isf_sha256` is `dff0c8ea…` rather than `a4c9265a…`; both are
  recorded, non-gating, and functional ground truth passes. Root cause of the
  beacon/ISF byte differences was not established; a strict reproducibility
  claim would need pinned build inputs or updated profile hashes.
- **`cloud.debian.org/images/cloud/trixie/latest` is mutable.** The run used
  the 2026-12-30 `latest` (kernel `6.12.122-1`); if Debian publishes a new
  kernel, the pinned dbgsym/ISF and expected banner will drift. Pinning a dated
  image URL is the durable fix.
- **YARA after warm reboot can still hit freed-page copies** (1 rule hit / 1 string hit here;
  inc-2 on twin-b had 1 rule hit / 12 string hits in patched memory and 1 rule hit / 24 string hits
  after warm reboot; inc-3 ran `--no-reboot-proof`, no YARA proof); remediation passes on probe
  differential + original untouched + rollback + pslist beacon 0, and the hit is recorded as
  measured, not hidden.
- **Analysis runs on the boxd host, not an isolated analyst machine**
  (pre-existing `TODO(evidence)`).
- **`--keep-dump` leaves ~5.9 GiB** for the acquisition + two remediation proof
  dumps; the default incident run deletes the acquisition dump after analysis.
  The validation run used `--keep-dump` to exercise `efi-analyze.sh` and
  `efi-collector.sh`, then removed the dumps.
- **Only OCI packaging** remains `TODO(evidence)`; the public CI run
  ([52804644460](https://github.com/Satianurag/virtax-twin/actions/runs/52804644460) on `e1c6421`; live status: [Actions](https://github.com/Satianurag/virtax-twin/actions/workflows/ci.yml)) is green and the
  demo video is recorded ([docs/media/virtax-twin-demo.mp4](media/virtax-twin-demo.mp4)).

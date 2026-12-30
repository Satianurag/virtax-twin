# Hackathon submission sheet — Virtax Twin

Copy-paste text for the submission form. Every number below is measured and linked in
[results/boxd/](../results/boxd/) (controlled benign scenario, 2026-12-29/30 UTC); wording is
guarded by `python3 scripts/check_claims.py` (see [docs/claims.md](claims.md) for the claim matrix
and never-say list).

## Project name

**Virtax Twin**

## One-line pitch (HOME-117 §6 exact sentence + qualifier)

> "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, acquires and analyses memory inside it, replays the attack on branches, contains the original, proves the fix in a patched twin, and verifies the evidence offline; as of 2026-12-30, our sweep of vendor documentation, release notes and 155 public virtax repositories found no shipping product and no other public entry that performs all eight stages, though adjacent platforms and public virtax projects cover parts of the loop."

*agentless on the original; acquisition runs inside the fork.*

*Field scan: `results/prior-art/virtax-repos-scan-2026-12-30.json` — query `virtax created:>2026-12-19`, `total_count` 155, scanned 2026-12-30T09:01Z UTC (`results/prior-art/README.md`).*

## What you built — short (≤400 chars)

<!-- short:start -->
Virtax Twin forks a live virtax point onto a fresh network, acquires full System RAM (twin-memcap full-zero), scans with Vol3 + YARA 4.6.0 + YARA-X 1.25.0, replays the attack, contains and unplugs the original, proves the fix in a cold-booted patched twin, and seals the loop in an Ed25519 ledger with RFC 3161 anchor. Rust CLI, stock virtax 0.1.26; boxd N=100 capture/fork, N=20 hardening.
<!-- short:end -->

## What you built — long (≤1500 chars)

<!-- long:start -->
Virtax Twin is a Rust `twin` CLI that runs the full incident-response loop on stock virtax 0.1.26/0.1.27 (single-node boxd): capture a live point; fork it onto a fresh network (`--egress eth0=none`, `network_members=1`); acquire full System RAM in the fork with `twin-memcap` 1.0.0 full-zero (2,147,085,408 B, 3 records, omitted 0, coverage manifest) or AVML 0.22.0 coverage mode (elides zero chunks; check-zero fails closed, not measured); analyse with Volatility 3 + YARA 4.6.0 + YARA-X 1.25.0; replay on three branches; contain (`vx machine egress ... --none`) and isolate (`twin contain --isolate`: unplug eth0, running, peers fail both ways, restore); prove a patch in a twin (patched probe fails, unpatched passes, original untouched, rollback) and a cold-boot proof (patched disk without a point: AVML dump, 0 YARA/YARA-X hits, pslist beacon 0, marker 0, boot_id changed); verify offline with Ed25519 hash chain + Merkle checkpoints + RFC 3161 anchors (pinned Sectigo/DigiCert/FreeTSA roots). One command: `twin incident --scenario dvwa-beacon --case <dir>`. Measured on boxd: N=100 capture/fork, N=20 full-zero coverage, isolation + 3x3 controls, `--isolate` containment, cold-boot proofs (20/20 each), 33/33 tamper, 121 tests, 736/736 viewer checks, wiped-host quickstart 21m59s, fresh v0.1.27 labs twin-a/twin-b (894 s provisioning, 9-entry anchored incident 338 s, quickstart 334 s), lab reproductions E-FIX-1..7. Agentless on the original; acquisition runs inside the fork.
<!-- long:end -->

## How it uses virtax primitives

| Virtax primitive | Use in Virtax Twin | Negative / control test |
|---|---|---|
| **Point** (`vx machine capture`, `vx point wait`, `vx point pin`) | Freezes memory + CPU + devices + disks at one instant; the point is retained as primary evidence and pinned on `worker-0` so it stays whole. No agent is installed on the original machine. | Without the point there is no twin to fork; `held.json` guard checked on every capture (100/100 trials, 0 region collisions, `target_unsure=false`); provenance marker planted + read back every trial. |
| **Fork from point + CoW disks** (`vx disk copy`, `vx machine create --point`) | Disposable acquisition, replay and remediation twins; each fork gets a new address and MAC on a fresh network (measured 10/10 distinct on twin-b EFI), while `/etc/hostname` and `/etc/machine-id` are copied unchanged from the source disk (0/10 distinct); boot-disk CoW copy median 8 ms (N=100). | A fork on the original network without `--egress eth0=none` reaches production peers (why every fork uses a fresh network with explicit `eth0=none`). |
| **Fresh network + per-device egress + unplug** (`vx network create`, `--net eth0=<fresh>`, `--egress eth0=none`, `vx machine egress`, `vx machine unplug`, `vx machine plug`) | Acquisition/replay forks run on fresh dedicated networks with `--egress eth0=none`, `network_members=1`, no public ports (N=20 isolation matrix 20/20); containment flips the original's `eth0` egress `all → none` via API without restarting it (flip 4–10 ms, N=20+20); `twin contain --isolate` unplugs `eth0` (0 net devices while running, local 200, peers fail both ways) and `--restore` plugs a fresh network (20 distinct ids, 20/20). | 3×3 controls: fresh-all (`eth0=all`) reaches internet but not C2/victim; R1b (same net, `eth0=none`) still reaches peers; R2 (same net, `eth0=all`) reaches both — egress rules are outbound-internet only, so a fresh network or unplug is the isolation. |
| **Pins + cluster events** (`vx cluster events --json`, `vx point pin`) | Capture event positions anchored in the case ledger; the active point stays whole on the single worker for the whole loop. | Point pin wait median 2,257 ms (N=100); replay: 20 runs, each captured a `point_id` and forked 3 twins from it (`r1`/`r2`/`r1b` ids in [replay.csv](../results/boxd/replay.csv)). |
| **Guest transport** (`vx machine exec/fs`; host→guest SSH on EFI) | OCI machines use `vx machine exec/fs` for in-fork acquisition and probes; EFI Linux (P1) uses host→guest SSH because EFI guests have no virtax guest channel. | OCI Linux primary path (twin-a OCI): capture/fork/acquire/analyze + controls/marker-check, plus hardening isolation/coverage/`--isolate`; EFI Linux P1 path (twin-b EFI Debian 13): replay/contain/remediate and incident runs; the fresh-host quickstart ran on `twin-a` host with an EFI Debian 13 victim. |

No core patches; stock virtax 0.1.26; single boxd machine, single node, x86-64.

## Evidence summary

All runs are the controlled benign scenario (DVWA, benign beacon, benign cron fixture, local mock
C2, YARA rule; never real malware) on boxd 16 vCPU / 32 GiB, fra, 2026-12-29/30 UTC. Raw rows and
logs are in [results/boxd/](../results/boxd/); the generated table is
[results/boxd/summary.md](../results/boxd/summary.md).

| Evidence | N | Result | Artifact |
|---|---:|---|---|
| Capture / fork — twin-a OCI, steal 0.02% | 100 | **100/100** captures, **100/100** forks; capture pause **median 5 ms / p95 8 ms / worst 9 ms**; point ready 41 / 70 / 596 ms; fork → running on fresh network `--egress eth0=none` **median 98 ms / p95 121 ms / worst 141 ms**; fork isolation checks OK 100/100 | [capture_fork.csv](../results/boxd/capture_fork.csv), [summary.md](../results/boxd/summary.md) |
| In-fork acquisition — twin-a OCI, 2026-12-30 full-zero (`twin-memcap` 1.0.0) | 20 | **20/20** `every_byte_of_system_ram_including_zero_pages`: 2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes, 3 records, omitted 0, `coverage_ok`, hash match, 20 distinct sha256, marker ok (29–170 target, 0 other); wall 40,093 / 41,635 / 59,652 / 59,820 ms (min/median/p95/max), copy-out 5,880 / 7,257 / 18,971 / 19,073 ms; `coverage_sha256` in ledger | [coverage/](../results/boxd/hardening/coverage/) |
| In-fork acquisition — twin-a OCI legacy AVML 0.21.0, steal 0.02% | 20 | **20/20** hash-match + provenance marker; dump 2,147,086,368 B (LiME non-zero ranges); AVML wall **median 30,666 ms / p95 33,571 ms / worst 33,995 ms**; copy-out median 4,648 ms; AVML 0.22.0 coverage mode elides all-zero chunks and its check-zero code path fails closed on a non-zero elided chunk (`src/coverage.rs`; not claimed as a measured run) | [acquisition.csv](../results/boxd/acquisition.csv), [summary.md](../results/boxd/summary.md) |
| Analysis — Volatility 3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 | 20 + dual-scan regression | historical N=20 Vol3 + YARA 4.5.0 full ground-truth match **15/20** (banner/pslist/bash/malfind/YARA 20/20; `linux.sockstat` 15/20 timing-sensitive, failed rows kept); wall median 70.6 s / p95 84.6 s / worst 85.4 s; ISF `2cb4b7d0…30d52`; analyst host `twin-a`. Dual scan: OCI positive dump `88cb0631…` both engines **1 rule hit / 208 strings** (YARA 2.49 s / RSS 2,110,804 KB; YARA-X 0.24 s / RSS 2,114,068 KB); OCI trial-20 dump both 0; EFI incident `inc-4` pre-fix both **1 rule hit / 10,816 strings**, `inc-5` pre-fix both **1 rule hit / 10,623 strings**, `agreement=true` | [analysis.csv](../results/boxd/analysis.csv), [analysis-regression/](../results/boxd/hardening/analysis-regression/) |
| Dedicated-network isolation — twin-a OCI, 2026-12-30 | 20 + 3×3 | **20/20** isolated forks: `network_fresh=true`, `network_members=1`, `public_port_count=0`, egress none, DNS/TCP/peer/reverse probes blocked (gateway ping/TCP 22/80/443 recorded but non-discriminating: FAIL in 9/9 control rows where internet works, so not counted as isolation evidence), local service 200; controls R1b peers OK/internet blocked, R2 internet+peers OK, fresh-all internet OK/peers blocked both ways | [isolation/](../results/boxd/hardening/isolation/) |
| `twin contain --isolate --restore` — twin-a OCI, 2026-12-30 | 20 | **20/20 pass**: flip 4–7 ms, unplug 4–8 ms; egress-none phase blocked/nxdomain/health 200/running/peers reachable (C2 hits 7–11); unplug phase running, 0 net devices, local 200, external blocked, DNS nxdomain, peers fail both ways; restore fresh network (20 distinct ids, egress all, curl allowed, DNS resolved, health 200) 20/20; file hash + PIDs unchanged 20/20 | [containment/](../results/boxd/hardening/containment/) |
| Cold-boot clean-memory proof — twin-b EFI, 2026-12-30 | 20 | **20/20 pass**: patched `beacon_absent_app_200`, unpatched `beacon_present_app_200`, original untouched, rollback; cold twin created without `--point` on fresh network; AVML 0.22.0 dump 885,044,928–1,103,149,152 B (median 1,002,485,664); YARA 4.6.0 0 hits 20/20 (median 1,176.5 ms), YARA-X 1.25.0 0 hits 20/20 (median 145 ms), pslist beacon 0 20/20, marker 0/0 20/20, hash in==out 20/20, boot_id changed 20/20; trial 105–117 s; cold-boot N=20 patch sha `dc0ebe46…` | [cold_boot/](../results/boxd/hardening/cold_boot/) |
| Failure injection — twin-a (host steal 0.02% measured at hour 0, `hour0.log`) | 1 | SIGKILL fork VMM 1.2 s into AVML → `twin acquire` rc=1, no dump copied; original HTTP 200 untouched; point intact; re-fork **7,166 ms** after kill → retry acquire completes **50,243 ms** after kill (AVML wall 30,395 ms) → rc=0, `hash_match=true`, `marker_ok=true`, data loss none; 4 mid-capture kill attempts completed capture before the kill | [failure_injection.log](../results/boxd/failure_injection.log), [hour0.log](../results/boxd/hour0.log) |
| Branching replay — twin-b EFI Debian 13, steal 0.02% | 20 | **20/20 differential**: R1 fresh net `eth0=none` 60 attempts / **0 answered**; R2 control net `eth0=all` 123 attempts / **129 ACK lines**; R1b same net `eth0=none` 122 / 126; `conntrack -F` every run | [replay.csv](../results/boxd/replay.csv) |
| Containment egress-only — twin-b EFI, steal 0.02% | 20 | **20/20 pass**: `vx machine egress <machine> eth0 --none` flip 6–10 ms; curl `blocked_timeout` 20/20; DNS `nxdomain` 20/20; original HTTP 200 + running 20/20; same-network peer reachable both ways 20/20; C2 kept ACKing the beacon 4–5 hits / 6 s; **outbound-internet only, not lateral isolation**; restored 20/20 | [containment.csv](../results/boxd/containment.csv) |
| Remediation proof + cold-boot clean-memory — twin-b EFI, steal 0.02% | 20 + 20 | **20/20** differential (`beacon_absent_app_200` vs `beacon_present_app_200`), **20/20** original untouched, **20/20** rollback; **cold-boot proof 20/20**: 0 YARA 4.6.0 hits, 0 YARA-X 1.25.0 hits, pslist beacon 0, marker 0, hash match, boot_id changed; cold-boot N=20 patch sha `dc0ebe46…` (2026-12-30) / historical N=20 remediation `f3a29741…` / incident runs `996fb589…`; warm reboot is an opt-in diagnostic only (P1 in-memory 1 rule hit / 4 offsets then 0 after reboot, N=1; incident runs with YARA proof: inc-2 1 rule hit / 12 string hits in patched memory and 1 rule hit / 24 string hits after warm reboot 14,817 ms; quickstart inc-1 0/0 and 1 rule hit / 1 string hit after warm reboot 16,562 ms; inc-3 ran `--no-reboot-proof`, no YARA proof) | [cold_boot/](../results/boxd/hardening/cold_boot/), [remediation.csv](../results/boxd/remediation.csv) |
| Fresh-host quickstart — wiped twin-a, 2026-12-30 | 1 | clean host → verified `twin incident` PASS in **21m59s** (historical 8-entry ledger, before the `point.proof` stage) (25m32s incl. standalone checks + cleanup; incident 7m18s); ledger head `d5edef1b…`, root `301372e6…` | [docs/quickstart-validation.md](quickstart-validation.md), [quickstart.log](../results/boxd/quickstart.log), [results/boxd/quickstart/](../results/boxd/quickstart/) |
| Fresh-host quickstart + fresh v0.1.27 lab — wiped twin-b, 2026-12-30 (final main `6f259c1`, boxd7) | 1 + 1 | **PASS** — `scripts/v127-lab.sh --wipe --apply --run-incident` 894 s (attempt 3; attempts 1–2 logs kept): fresh-lab incident `dvwa-beacon-1798646729` **9 entries, 338 s**, dump 2,143,334,496 B, both YARA engines 1 rule / 70 strings, replay 1/1, contain flip 4 ms, cold boot `point_id=null` / `fresh_anonymous` with `create_request` recorded, AVML 0.22.0 cold dump 1,086,371,904 B, probe `pid=none bin=no cron=no app=200`; Sectigo genTime `2026-12-30T16:11:07Z` token 6,636 B, anchored verify rc 0 `externally_anchored=true`, tamper + truncation detected, cleanup 2 machines / 1 network / 0 points. Doc-literal quickstart incident `dvwa-beacon-1798647672` **9 entries, 334 s** (genTime `16:26:45Z`, anchored verify rc 0; original §7 verify unanchored by design — §7 now passes `--anchor`/`--anchor-manifest`/`--require-anchor`); §8 cleanup rc 0 → 0 vx objects; tamper 33/33 on Debian 13 OpenSSL 3.0.13 (Item G fixture fixed by `227bdc4`); cargo test 121/121 macOS, 120/121 prepared host pre-`fb45864` | [docs/quickstart-validation.md](quickstart-validation.md), [results/boxd/final-audit/summary.json](../results/boxd/final-audit/summary.json), [incident/](../results/boxd/final-audit/incident/), [incident-doc-literal/](../results/boxd/final-audit/incident-doc-literal/) |
| One-command `twin incident --scenario dvwa-beacon --case <dir>` — twin-b EFI, 2026-12-30, steal 0.02% | 2 | **2/2 PASS** (hardening): `inc-4` (capture→summary 5m16s): capture pause 4 ms, full-zero dump 2,143,334,496 B `sha256 51517f21…` in==out (45,827 ms), analysis YARA 4.6.0 + YARA-X 1.25.0 both 1 rule / 10,816 strings, replay 1/1, contain flip 8 ms, cold-boot dump 985,708,416 B with 0/0 YARA hits, pslist beacon 0, marker 0, hash match, boot_id changed; historical 8-entry ledger (pre-`point.proof`) head `e4e6fdba…6e4383`, root `a1fdc872…f0e18ea5`, key fp `9c9b786f1f584d45`, RFC 3161 genTime `2026-12-30T08:25:08Z` token 6,635 B, anchored verify exit 0, tamper `payload_hash_mismatch`, truncation `tail_truncation`; cleanup 2 machines / 1 network / 1 point. `inc-5` (capture→summary 5m45s, `--replay-runs 2`): capture pause 6 ms, dump 2,143,334,496 B `sha256 a3abaeea…` in==out (46,463 ms), both engines 1 rule / 10,623 strings, replay 2/2 (R1 5/0, R2 10/16, R1b 12/14), contain flip 5 ms, cold-boot dump 1,019,262,912 B with 0/0 YARA hits, pslist beacon 0, marker 0, boot_id changed; historical 8-entry ledger (pre-`point.proof`) head `f929c25f…bf037`, root `c8583f22…bebaec`, key fp `723f6586daef3e4f`, genTime `2026-12-30T08:30:58Z` token 6,636 B, anchored verify exit 0, tamper + truncation detected; cleanup 2 machines / 1 network / 1 point. Historical `inc-2`/`inc-3` (2026-12-29) in [inc-2](../results/boxd/incident/inc-2/summary.md), [inc-3](../results/boxd/incident/inc-3/summary.md) | [inc-4/summary.md](../results/boxd/incident/inc-4/summary.md), [inc-5/summary.md](../results/boxd/incident/inc-5/summary.md) |
| Final-binary top-up — twin-a v0.1.27 lab, 2026-12-30 (`6f259c1` + tests-only `fb45864` + `feec85f`) | 1 incident + 20 + 20 + 10 + 20 + 20+20 | **PASS** — Linux Item G: `cargo test --all-targets --offline` **121/121** (62+5+2+19+33), tamper 33/33 incl. `anchor_fixture_verifies_offline_externally_anchored` on OpenSSL 3.0.13, fmt/clippy/claims rc 0, demo 19/19; committed inc-4/inc-5 anchors verify rc 0 on OpenSSL 3.0.13 with `openssl ts -verify` OK; `v127f-inc-1` (`dvwa-beacon-1798640950`) **9 entries, 357 s**, `point.proof` `memory_resumed=true` (proof_ms 20,405, fork_ms 170, teardown 3/3, `egress_probe_ok`), head `5c7167ad…af4911`, root `a918cdf6…181bab`, key fp `6e547c31daa54d79`, Sectigo genTime `2026-12-30T14:35:06Z`, token 6,636 B `f3e0e457…`, `manifest_checked=true`, offline (`unshare -n`) anchored verify rc 0, tamper line 2 + truncation detected, cold `create_request` without `--point`, cleanup 2 machines / 1 network / 0 points; E cold-boot top-up 20/20 (`create_request` no `--point` 20/20, `boot_kind=cold`, median 110.5 s); C.3 containment top-up 20/20 (net_devices 1→0, `isolate_ok`, serial-monitor health 200, restore fresh network, median 24.3 s); LAB-C1 point restore proof 10/10 + 4/4 live negatives; LAB-D2 witness markers 20/20 (81-entry anchored ledger); matched fork-vs-cold 20+20 (fork ready median 1,675 ms vs cold 11,742.5 ms, boot-time baseline only) | [results/boxd/v127/final/README.md](../results/boxd/v127/final/README.md), [incident/v127f-inc-1/](../results/boxd/v127/final/incident/v127f-inc-1/), [results/boxd/rel/README.md](../results/boxd/rel/README.md) |
| Fresh virtax v0.1.27 lab re-proof — wiped `twin-a` (hardening) and `twin-b` (final main `6f259c1`), 2026-12-30 | P0 + Items A–I + fresh lab | **twin-a (LAB-V127): P0 + A/B/C/D/E/F/H/I PASS, Item G FAIL on that code** — v0.1.27 only, never pooled with v0.1.26: A capture/fork 20/20, B full-zero coverage 20/20, C isolation 20/20 + controls 9/9 + containment 20/20, D RFC 3161 anchors + 6/6 tamper, E cold-boot remediation 20/20, F tool/hash pinning 25/25, H fail-closed negatives 19/19 (case-7c N/A EFI-only), I old results byte-identical; **G FAIL** — `cargo test` 75/76 + tamper 26/27 on Debian 13 OpenSSL 3.0.13 (fixture `anchor_fixture_verifies_offline_externally_anchored`, subject-DN spacing; passes on macOS OpenSSL 4.1.1), fmt/clippy/claims/demo pass, both anchored `v127` incidents PASS (8-entry ledgers). **twin-b (final-audit, `6f259c1`):** fresh-lab provisioning 894 s, 9-entry anchored incident 338 s, doc-literal quickstart 334 s, tamper 33/33 on Debian 13 OpenSSL 3.0.13 (fixture fixed by `227bdc4`), cargo test 121/121 macOS / 120/121 prepared host pre-`fb45864` (rel test env-dependent on `~/bin/twin-memcap`), twin-a final binary Linux **121/121** post-`fb45864`, offline `--all-targets` needs dev-dep `bitflags`; EFI-only lab, AVML measured sha `6a8d375b…` / `13637086…` | [results/boxd/v127/README.md](../results/boxd/v127/README.md), [results/boxd/v127/final/README.md](../results/boxd/v127/final/README.md), [results/boxd/final-audit/summary.json](../results/boxd/final-audit/summary.json) |
| Competitor-technique lab reproductions — twin-b EFI, 2026-12-30 | E-FIX-1..7 | **E-FIX-1** Uchron 10/10 + 50/50 controls; **E-FIX-2** ForkProof 10/10 + 3/3; **E-FIX-3** ForkDiff 10/10 + 9/9; **E-FIX-4** RewindLens 20/20 + 7/7; **E-FIX-5** sentinel oracle N=20 **20/20 PASS** (`strict_match` 20/20, full-zero coverage 20/20, YARA/YARA-X agreement 20/20; 5/5 wrong-answer caught; 3/3 killed-sentinel INCONCLUSIVE/never pass; 1/1 no-sentinel excluded; `score.py` LISTEN local-port gap fixed, recheck 20/20); **E-FIX-6** sibling isolation 10/10 + 3/3; **E-FIX-7** consistent-cut 2-VM 10/10 coordinated consistent (zero in flight 10/10) vs 10/10 uncoordinated fail-closed + 5/5 checker controls. Synthetic fixtures, not wired into the `twin` CLI; hostname/machine-id copied unchanged (0/10 distinct); E-FIX-7 witness is a third EFI VM, no arbitrary TCP-continuity or >2-VM scale claim | [results/boxd/fixtures/summary.md](../results/boxd/fixtures/summary.md), [docs/design/fixtures-lab-results.md](design/fixtures-lab-results.md), [docs/claims.md](claims.md) |
| Ledger verify + tamper + RFC 3161 anchor (local + boxd cases) | 33 tamper cases + 3 live TSAs + 19 demo checks + incident ledgers | **RFC 3161 anchors** on P0 checkpoint `c7cd6af1…99f90`: Sectigo genTime `2026-12-30T07:42:56Z` token 6,637 B sha256 `b3d1bfb4…`; DigiCert `07:43:01Z` 6,007 B; FreeTSA `07:43:02Z` 4,662 B; `openssl ts -verify` OK 3/3; `twin verify --require-anchor` anchored exit 0; checkpoint-only exit 0 with `external_anchor_absent`; `--require-anchor` no anchor or no checkpoint exit 3 `anchor_missing`; valid unpinned `--tsa-root` PEM `anchor_chain_untrusted` (non-PEM input `anchor_invalid`); manifest cross-check compares canonical DN `tsa_subject`, `policy_oid`, `tsa_url`, `query_sha256`; inc-4/inc-5 `--anchor-manifest` rc=0 on OpenSSL 4.1.1; tamper suite **33/33** (21 + 12 anchor); clean-shell demo 19/19; historical `inc-2` ledger anchored VERIFIED (head `9b1c05f7…707d58`, root `e6ab5ade…556953`), edit → `payload_hash_mismatch`, truncate → `tail_truncation`, wrong key → `key_mismatch`; hardening `inc-4` ledger anchored VERIFIED (head `e4e6fdba…6e4383`, root `a1fdc872…f0e18ea5`, key fp `9c9b786f1f584d45`, genTime `2026-12-30T08:25:08Z`, token 6,635 B) and `inc-5` anchored VERIFIED (head `f929c25f…bf037`, root `c8583f22…bebaec`, key fp `723f6586daef3e4f`, genTime `2026-12-30T08:30:58Z`, token 6,636 B), both tamper `payload_hash_mismatch` + `tail_truncation` | [tests/tamper.rs](../tests/tamper.rs), [anchors/](../results/boxd/hardening/anchors/), [results/local/](../results/local/) |

## Offline incident command center (viewer/)

Five real cases are committed as self-contained HTML pages under [`viewer/dist/`](../viewer/dist/):

| Case | Self-contained page | Ledger | State shown |
|---|---|---|---|
| P0 `p0-1229215503-279870` | [`case-p0-1229215503-279870.html`](../viewer/dist/case-p0-1229215503-279870.html) | 7 entries | **VALID** — externally anchored (Sectigo R37, genTime `2026-12-30T07:42:56Z`) |
| inc-4 `dvwa-beacon-1798618788` | [`case-dvwa-beacon-1798618788.html`](../viewer/dist/case-dvwa-beacon-1798618788.html) | historical 8 entries | **VALID** — externally anchored (`2026-12-30T08:25:08Z`); coverage, cold-boot proof, isolation, YARA-X |
| inc-5 `dvwa-beacon-1798619110` | [`case-dvwa-beacon-1798619110.html`](../viewer/dist/case-dvwa-beacon-1798619110.html) | historical 8 entries | **VALID** — externally anchored (`2026-12-30T08:30:58Z`); coverage, cold-boot proof, isolation, YARA-X |
| inc-2 `dvwa-beacon-1798592155` | [`case-dvwa-beacon-1798592155.html`](../viewer/dist/case-dvwa-beacon-1798592155.html) | historical 8 entries | **UNANCHORED** (`anchor_absent`) — pre-hardening, no RFC 3161 anchor |
| inc-3 `dvwa-beacon-1798592588` | [`case-dvwa-beacon-1798592588.html`](../viewer/dist/case-dvwa-beacon-1798592588.html) | historical 8 entries | **UNANCHORED** (`anchor_absent`) — no RFC 3161 anchor; cold-boot proof NOT RUN (`--no-reboot-proof`) |

- **How to open:** double-click any page — it is offline, makes zero network requests, and needs no
  credentials, no cluster and no installs.
- **What it shows:** Overview, DAG (original → point → forks → replay branches → patched/proof/cold-boot
  twins → mock C2), Timeline, Evidence, Records (matched records and first divergence), Outcomes and
  Verify; stage receipts, checks, metrics and evidence IDs; verification states `VALID` / `INVALID` /
  `UNANCHORED` / `INCOMPLETE` / `UNKNOWN`; every item labelled `LIVE` / `RECORDED` / `SIMULATED` /
  `NOT RUN`; a **Start 30-second tour** button for the five-step read.
- **How to verify offline:** the page embeds pins from `case.pub` + `certs/tsa/*.pem` at build time,
  out-of-band and never from the bundle; the independent verifiers `viewer/verify.py` (stdlib) and
  `viewer/verify.js` (Node, zero deps) take the pins out-of-band:
  `python3 viewer/verify.py viewer/dist/dvwa-beacon-1798618788.bundle.json --pubkey results/boxd/incident/inc-4/case.pub --tsa-root certs/tsa/sectigo-usertrust-rsa.pem`
  → `VALID` (exit 0); `p0` uses `evidence/p0/case.pub`; `inc-5` uses `results/boxd/incident/inc-5/case.pub`;
  `inc-2`/`inc-3` use their `case.pub` with no `--tsa-root` → `UNANCHORED` (exit 3). A missing
  `--pubkey` exits 2; a wrong pin or forged bundle fails `INVALID` (`pubkey_pin_mismatch` /
  `anchor_chain_untrusted`). Viewer tests: `./viewer/tests/test.sh` (736/736 checks + headless browser
  smoke OK on 8 pages; [`results/local/viewer-tests.txt`](../results/local/viewer-tests.txt)); spec:
  [`docs/spec/case-bundle-v1.md`](spec/case-bundle-v1.md); details: [`viewer/README.md`](../viewer/README.md).
- **Demo video (178 s):** [`docs/media/virtax-twin-demo.mp4`](media/virtax-twin-demo.mp4).

## Links

- **Repository URL:** [https://github.com/Satianurag/virtax-twin](https://github.com/Satianurag/virtax-twin) — public, branch `main`.
- **Offline incident command center:** [`viewer/dist/`](../viewer/dist/) — double-click a case page (offline, no credentials, no cluster); verify with `viewer/verify.py --pubkey … --tsa-root …`; details in [viewer/README.md](../viewer/README.md).
- **Video URL:** [https://github.com/Satianurag/virtax-twin/blob/main/docs/media/virtax-twin-demo.mp4](https://github.com/Satianurag/virtax-twin/blob/main/docs/media/virtax-twin-demo.mp4) — raw download: [https://raw.githubusercontent.com/Satianurag/virtax-twin/main/docs/media/virtax-twin-demo.mp4](https://raw.githubusercontent.com/Satianurag/virtax-twin/main/docs/media/virtax-twin-demo.mp4).
- **Public CI run:** [https://github.com/Satianurag/virtax-twin/actions/runs/52804644460](https://github.com/Satianurag/virtax-twin/actions/runs/52804644460) — workflow `ci`, job `fmt + clippy + tests + ledger tamper suite`, conclusion success on pushed head `e1c6421`; live status: [Actions](https://github.com/Satianurag/virtax-twin/actions/workflows/ci.yml).
- **Video file (in repo):** [docs/media/virtax-twin-demo.mp4](media/virtax-twin-demo.mp4) —
  **178.0 s (2:58, ≤180 s)**, **1280x720**, H.264 High / yuv420p, 10 fps, faststart,
  2,327,713 B (2.22 MiB), sha256 `733cb1da21aca3c000cf86aa4b5922e820f37f76f5103cd9182e3841396adf01`.
  No narration audio track; all wording is on screen and claim-checked.
- **Poster:** [docs/media/poster.png](media/poster.png) — 1280x720, sha256
  `9faded69fd89b9eef4e805c51cae924720f064fdd5444f7fbaabf233cc5248f3`.
- **Beat sheet:** [docs/media/beat-sheet.md](media/beat-sheet.md); regenerate with
  `make video` (`scripts/make-video.py` + `scripts/video_content.py`; `scripts/check_claims.py`
  scans all 313 on-screen strings).
- **Commit hash:** `40a73ff` (demo video, poster, beat sheet, generator), `681b7dd` (executable
  bit), `9a0aa85` (README/E15 links + this submission sheet), plus the links/CI update commit on
  `main`; evidence baseline `dafd3fa` (shown on screen).

## Licence

Virtax Twin is licensed under **Apache-2.0** ([LICENSE](../LICENSE)).

It runs on **stock virtax 0.1.26**, which is under **three licences** ([NOTICE](../NOTICE)):

- **Edge — Apache-2.0:** SDKs, `vx` CLI, API/clients, protocol/model crates, program helpers, dashboards.
- **Core — source-available, PolyForm Noncommercial 1.0.0 with the Virtax Small Company Exception:**
  free for noncommercial use and for companies with fewer than 25 people and under $10M revenue;
  commercial licence from $25/worker vCPU/month beyond. The hackathon entry needs no licence.
- **Kernel — GPL-2.0-only:** host/guest kernel modules, eBPF programs and kernel configs.

Twin is Apache-2.0; built against virtax's Apache-2.0 SDK/CLI/API edge. Third-party tools keep their
own licences: AVML 0.22.0 (MIT), Volatility 3 (Volatility Software License 1.0), YARA 4.6.0
(BSD-3-Clause), YARA-X 1.25.0 (BSD-3-Clause), LiME (GPL-2.0), OWASP Juice Shop (MIT, scenario only);
full attribution in [NOTICE](../NOTICE).

## Team

**Anurag Sati** (git author / entrant — add teammates on the form if any).

## Built during the hackathon (29–30 Dec 2026)

Everything in this repository was built during the hackathon (29–30 Dec 2026): the Rust `twin` CLI,
the evidence-ledger format (TCJ canonical JSON, domain-separated SHA-256 chain, Ed25519 signatures,
RFC 6962-style Merkle checkpoints + inclusion proofs), the RFC 3161 anchor client/verifier with
pinned TSA roots (`src/anchor.rs`, `certs/tsa/`), the offline verifier, the independent Python
reference verifier, the 33-case tamper suite, `twin-memcap` full-zero acquisition + coverage verifier
(`tools/twin-memcap/`, `src/coverage.rs`), YARA-X integration (`src/yara_x.rs`), `twin contain
--isolate`, the cold-boot clean-memory proof, the scenario fixtures, the evidence-program scripts,
the demo video generator, and all docs.

Pre-existing (not ours): virtax 0.1.26 and its `vx` CLI/API, Volatility 3, AVML, YARA, YARA-X, LiME,
OWASP Juice Shop and DVWA (scenario apps), and the Rust crates listed in [NOTICE](../NOTICE).

**What is new:** an integrated workflow — live point → fresh-network egress-isolated fork → full-zero
in-fork acquisition → Volatility 3 + YARA 4.6.0 + YARA-X 1.25.0 → branching replay → containment
(egress flip and `--isolate` unplug) → remediation proof with cold-boot clean-memory proof →
hash-chained Ed25519 ledger + signed Merkle checkpoint + RFC 3161 external timestamp anchor with
offline verification — which as of 2026-12-30 our sweep of vendor documentation, release notes and
155 public virtax repositories found in no shipping product and no other public entry (adjacent
platforms and public virtax projects cover parts of it; see [docs/claims.md](claims.md)). The
novelty is the integrated loop, not the primitives.

## Honest limits

Measured on one boxd machine at a time (16 vCPU / 32 GiB, fra), single node, x86-64; timings are
host-dependent and memory points are CPU-model-sensitive across hosts. OCI Linux is the primary
path; EFI Linux is P1; Windows is not supported or claimed. All runs use a controlled benign
scenario (DVWA, a benign beacon, a benign cron fixture, a local mock C2, a YARA rule) — never real
malware, never a real C2, never a third-party target. Volatility 3 + YARA 4.6.0 + YARA-X 1.25.0 ran
on the boxd host, not an isolated analyst machine. Default `twin-memcap` 1.0.0 full-zero emits every
byte of every System RAM range including zero pages (2,147,085,408 B = 2,147,085,312 System RAM + 96
header bytes, 3 records, omitted 0; no MMIO holes); AVML 0.22.0 is used for cold-boot proof dumps
and `--tool avml` coverage mode, which elides all-zero 16 MiB blocks and whose check-zero code
path fails closed if an elided chunk is non-zero (code path in `src/coverage.rs`; not claimed as a
measured run; the 3,072 B low-memory kcore gap is emitted as a LiME record by `twin-memcap`
full-zero, not measured via `/dev/mem`). The dump is a fork-acquired replica taken inside the fork after the
point, not a bit-exact image of the original at capture time; the point is retained as primary
evidence. `linux.sockstat` is timing-sensitive (15/20 on twin-a; the beacon's `connect()` cycles
`SYN_SENT` → close); failed rows are kept, not hidden. Warm reboot is an opt-in diagnostic, never a
pass gate: freed-page/slab copies of the beacon protocol line can survive a warm reboot (P1: 1 rule
hit in memory / 4 offsets, 0 hits after reboot, N=1; incident runs with YARA proof: inc-2 1 rule hit /
12 string hits in patched memory and 1 rule hit / 24 string hits after warm reboot 14,817 ms;
quickstart inc-1 0/0 in patched memory and 1 rule hit / 1 string hit after warm reboot 16,562 ms;
inc-3 ran `--no-reboot-proof`, no YARA proof; 2026-12-30 inc-4/inc-5 use the cold-boot gate with
pre-fix 1 rule hit / 10,816 and 1 / 10,623 string hits, cold-boot dump 0 hits on YARA 4.6.0 and
YARA-X 1.25.0, marker 0, `warm_reboot_diagnostic=null`). The gate is the cold-boot clean-memory proof: patched disks copied to a cold twin
created without `--point` on a fresh network (fresh anonymous memory), AVML 0.22.0 dump, YARA 4.6.0
0 hits, YARA-X 1.25.0 0 hits, Vol3 pslist beacon 0, marker 0, hash in==out, boot_id changed —
20/20 on twin-b EFI. `vx machine egress <machine> eth0 --none` cuts outbound internet only, per net
device, without restarting the machine; it does not isolate the machine from same-network peers
(the same-network mock C2 kept ACKing the beacon in 20/20 trials). Every twin is forked onto a
fresh dedicated network with no public ports and `network_members=1` asserted (N=20 isolation
matrix + 3×3 controls); `twin contain --isolate` unplugs `eth0` (machine running, 0 net devices,
local 200, external/DNS/peers blocked both ways) and `--restore` plugs a fresh network (N=20). The
ledger is tamper-evident, not tamper-proof: offline verification requires the public key pinned
out-of-band and a signed checkpoint supplied; RFC 3161 external timestamp anchors from pinned
Sectigo/DigiCert/FreeTSA roots bound the checkpoint in time and fail closed if no pinned TSA
answers (verified with `twin verify --require-anchor` and `openssl ts -verify`); key compromise and
checkpoint-store compromise are out of scope; no HSM, no admissibility or ISO 27037 claim; the
ledger is a case-scoped integrity record complementary to RBAC and boxd audit logs and implements
neither. There is no disk export, no auto-remediation (the fix is proven in a twin only; the
original is never patched), and no fleet/multi-worker claim. A fork can take up to 2× its memory on
the worker; capture pauses the machine briefly (5 ms median on twin-a, N=100). OCI image packaging
remains `TODO(evidence)`; the fresh-host quickstart is validated from a wiped `twin-a` (21m59s).
The demo video is rendered from the recorded evidence, not a live re-recording of the run; raw logs
are committed under [results/boxd/](../results/boxd/).

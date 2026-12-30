#!/usr/bin/env python3
"""On-screen content for the Virtax Twin demo video (HOME-332 / HOME-135).

Every string rendered into a frame comes from BEATS below, and
scripts/check_claims.py scans all of them (forbidden phrases, required claim
sentence + qualifier, no TODO(evidence)). Numbers are copied from
results/boxd/ (summary.md, capture_fork.csv, acquisition.csv, analysis.csv,
replay.csv, containment.csv, remediation.csv, failure_injection.log,
incident/inc-4/, incident/inc-5/) and results/boxd/hardening/ (anchors,
isolation, coverage, containment, cold_boot, analysis-regression).

Hosts: twin-a (OCI, 16 vCPU / 32 GiB, fra) and twin-b (EFI Debian 13, same
size). All measurements are the controlled benign scenario (DVWA + benign
beacon + cron fixture + local mock C2 + YARA rule), 2026-12-29/30 UTC.
"""

from __future__ import annotations

CLAIM_SENTENCE = (
    "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, "
    "acquires and analyses memory inside it, replays the attack on branches, contains "
    "the original, proves the fix in a patched twin, and verifies the evidence offline; "
    "as of 2026-12-30, our sweep of vendor documentation, release notes and 155 public "
    "virtax repositories found no shipping product and no other public entry that "
    "performs all eight stages, though adjacent platforms and public virtax projects "
    "cover parts of the loop."
)

QUALIFIER = "agentless on the original; acquisition runs inside the fork"

COMMIT = "dafd3fa"
DATE = "2026-12-29/30 UTC"

EVIDENCE_STRIP = (
    "Evidence: results/boxd/ + results/boxd/hardening/ + results/prior-art/ · hosts twin-a (OCI) + twin-b (EFI), "
    "boxd 16 vCPU / 32 GiB, fra · stock virtax 0.1.26 · CPU steal 0.02% · controlled benign scenario · 2026-12-29/30"
)

FOOTER = (
    f"Virtax Twin · real boxd run evidence (results/boxd/) · commit {COMMIT} · "
    "controlled scenario: benign beacon + local mock C2 · no secrets/dumps"
)

BANNER = "CONTROLLED SCENARIO — benign beacon, never real malware"

PRODUCT = "VIRTAX TWIN"
FOOTER_RIGHT = "HOME-332 · 2026-12-29/30 UTC"
QUALIFIER_LABEL = "REQUIRED QUALIFIER"
CHROME_TEXT = [PRODUCT, FOOTER, FOOTER_RIGHT, QUALIFIER_LABEL]


def _term(style: str, text: str) -> dict:
    return {"s": style, "t": text}


BEATS = [
    {
        "id": "hook",
        "label": "HOOK — WHAT IT IS",
        "steps": [
            {
                "duration": 4.5,
                "layout": "title",
                "title": "Virtax Twin",
                "subtitle": (
                    "A live virtax point → fresh-network forensic fork → full System RAM → "
                    "Vol3 + YARA + YARA-X → replay → contain/isolate → cold-boot proof → RFC 3161 ledger"
                ),
                "claim": CLAIM_SENTENCE,
            },
            {
                "duration": 3.5,
                "layout": "title",
                "title": "Virtax Twin",
                "subtitle": (
                    "A live virtax point → fresh-network forensic fork → full System RAM → "
                    "Vol3 + YARA + YARA-X → replay → contain/isolate → cold-boot proof → RFC 3161 ledger"
                ),
                "claim": CLAIM_SENTENCE,
                "qualifier": QUALIFIER,
                "strip": EVIDENCE_STRIP,
            },
        ],
    },
    {
        "id": "problem",
        "label": "PROBLEM / STATUS QUO",
        "steps": [
            {
                "duration": 5.0,
                "layout": "bullets",
                "heading": "Why the loop is missing today",
                "items": [
                    "Hyperscaler disk snapshots (EBS-style) are disk-only; EDR needs an in-guest agent.",
                    "boxd cloud snapshots/checkpoints are dev-workflow features, not an IR "
                    "acquisition/evidence/replay workflow.",
                    "What is missing: one integrated loop from a live point to offline-verifiable evidence.",
                ],
            },
            {
                "duration": 6.0,
                "layout": "bullets",
                "heading": "Why the loop is missing today",
                "items": [
                    "Hyperscaler disk snapshots (EBS-style) are disk-only; EDR needs an in-guest agent.",
                    "boxd cloud snapshots/checkpoints are dev-workflow features, not an IR "
                    "acquisition/evidence/replay workflow.",
                    "What is missing: one integrated loop from a live point to offline-verifiable evidence.",
                ],
                "subheading": "What this demo shows — real boxd runs on twin-a (OCI) + twin-b (EFI), 2026-12-29/30 UTC:",
                "flow": (
                    "point → fresh-network fork → full-zero System RAM → Vol3 + YARA 4.6.0 + YARA-X 1.25.0 → "
                    "replay → contain/isolate → cold-boot proof → RFC 3161-anchored ledger + offline verify"
                ),
                "callout": (
                    "as of 2026-12-30, our sweep of vendor docs, release notes and 155 public virtax repos "
                    "found no shipping product and no other public entry performing all eight stages"
                ),
            },
        ],
    },
    {
        "id": "scenario",
        "label": "CONTROLLED SCENARIO",
        "steps": [
            {
                "duration": 7.0,
                "layout": "terminal",
                "banner": BANNER,
                "term_title": "twin-b · EFI Debian 13 victim · controlled scenario · 2026-12-29/30 UTC",
                "lines": [
                    _term("cmd", "$ scripts/efi-scenario-up.sh && scripts/p1-setup-scenario.sh"),
                    _term("out", "  victim app: DVWA — deliberately vulnerable OSS app, pinned by digest"),
                    _term("out", "    EFI twin-b: DVWA 2.5, source sha256 83a79f2e… (857,252 B tarball)"),
                    _term("out", "    OCI P0: vulnerables/web-dvwa@sha256:dae203fe…37daa7"),
                    _term("out", "  stack: Apache 2.4.72 + PHP 8.4.29 + MariaDB 11.8.10 · health :8080/login.php"),
                    _term("key", "  benign beacon: /opt/beacon/beacon · marker TWIN_BENIGN_BEACON_MARKER_7f3a9c"),
                    _term("out", "    protocol TWIN-BENIGN-BEACON v1 · --host 10.64.0.2 --port 4444 --loop --delay 2"),
                ],
            },
            {
                "duration": 8.0,
                "layout": "terminal",
                "banner": BANNER,
                "term_title": "twin-b · EFI Debian 13 victim · controlled scenario · 2026-12-29/30 UTC",
                "lines": [
                    _term("cmd", "$ scripts/efi-scenario-up.sh && scripts/p1-setup-scenario.sh"),
                    _term("out", "  victim app: DVWA — deliberately vulnerable OSS app, pinned by digest"),
                    _term("out", "    EFI twin-b: DVWA 2.5, source sha256 83a79f2e… (857,252 B tarball)"),
                    _term("out", "    OCI P0: vulnerables/web-dvwa@sha256:dae203fe…37daa7"),
                    _term("out", "  stack: Apache 2.4.72 + PHP 8.4.29 + MariaDB 11.8.10 · health :8080/login.php"),
                    _term("key", "  benign beacon: /opt/beacon/beacon · marker TWIN_BENIGN_BEACON_MARKER_7f3a9c"),
                    _term("out", "    protocol TWIN-BENIGN-BEACON v1 · --host 10.64.0.2 --port 4444 --loop --delay 2"),
                    _term("out", "  persistence fixture: /etc/cron.d/twin-beacon (benign cron artifact; cron not running)"),
                    _term("out", "  bash history ground truth (4 lines): wget /tmp/beacon · persistence.sh"),
                    _term("out", "  · /opt/beacon/beacon --host 10.64.0.2 --port 4444 --attempts 3 · cat /etc/cron.d/twin-beacon"),
                    _term("out", "  mock C2: scenario/mock_c2/mock_c2.py · 10.64.0.2:4444 · reply \"ACK TWIN-BENIGN-C2\""),
                    _term("out", "  YARA 4.6.0 + YARA-X 1.25.0 rule: Twin_Benign_Beacon_Strings (scenario/rules/twin_beacon.yar)"),
                    _term("key", "  hosts: twin-a (OCI) + twin-b (EFI) · boxd 16 vCPU / 32 GiB, fra"),
                    _term("key", "  stock virtax 0.1.26 · CPU steal 0.02% · 2026-12-29/30 UTC"),
                ],
            },
        ],
    },
    {
        "id": "capture_fork",
        "label": "CAPTURE + FORK",
        "steps": [
            {
                "duration": 7.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=100 · steal 0.02% · 2026-12-29/30 UTC · stock virtax 0.1.26",
                "lines": [
                    _term("cmd", "$ twin capture --machine <victim> --name <point>"),
                    _term("key", "  capture pause: median 5 ms · p95 8 ms · worst 9 ms        (N=100, 100/100)"),
                    _term("out", "  point ready:   median 41 ms · p95 70 ms · worst 596 ms"),
                    _term("out", "  point pin wait after ready: median 2,257 ms · p95 2,268 ms · worst 10,041 ms"),
                    _term("ok", "  ✓ marker planted + read back every trial · held.json guard checked (#2966)"),
                    _term("ok", "  ✓ guest la57 true 100/100 · capture success 100/100"),
                ],
            },
            {
                "duration": 8.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=100 · steal 0.02% · 2026-12-29/30 UTC · stock virtax 0.1.26",
                "lines": [
                    _term("cmd", "$ twin capture --machine <victim> --name <point>"),
                    _term("key", "  capture pause: median 5 ms · p95 8 ms · worst 9 ms        (N=100, 100/100)"),
                    _term("out", "  point ready:   median 41 ms · p95 70 ms · worst 596 ms"),
                    _term("out", "  point pin wait after ready: median 2,257 ms · p95 2,268 ms · worst 10,041 ms"),
                    _term("ok", "  ✓ marker planted + read back every trial · held.json guard checked (#2966)"),
                    _term("ok", "  ✓ guest la57 true 100/100 · capture success 100/100"),
                    _term("cmd", "$ twin fork --point <point> --name acq-1 --network <fresh> --egress eth0=none"),
                    _term("key", "  fork → running on fresh network, egress none: median 98 ms · p95 121 ms · worst 141 ms"),
                    _term("ok", "  ✓ 100/100 forks · boot-disk copy median 8 ms · guest la57 true 100/100"),
                    _term("ok", "  ✓ local DVWA HTTP/1.1 200 OK 100/100"),
                ],
            },
            {
                "duration": 7.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=100 · steal 0.02% · 2026-12-29/30 UTC · stock virtax 0.1.26",
                "lines": [
                    _term("cmd", "$ twin fork --point <point> --name acq-1 --network <fresh> --egress eth0=none"),
                    _term("key", "  fork → running on fresh network, egress none: median 98 ms · p95 121 ms · worst 141 ms"),
                    _term("ok", "  ✓ 100/100 forks · boot-disk copy median 8 ms · guest la57 true 100/100"),
                    _term("ok", "  ✓ local DVWA HTTP/1.1 200 OK 100/100"),
                    _term("out", "  isolation 100/100: DNS FAIL · TCP 1.1.1.1:80 FAIL · TCP 1.1.1.1:443 FAIL · local 200 OK"),
                    _term("out", "  vx machine get $TWIN → out: nothing"),
                    _term("ok", "  ✓ fresh dedicated network: members 1 · public ports 0 · peer/reverse probes FAIL"),
                    _term("accent", "  negative control R2 on the mock-C2 network, --egress eth0=all → reaches mock C2"),
                ],
            },
        ],
    },
    {
        "id": "acquisition_fi",
        "label": "IN-FORK ACQUISITION — FULL SYSTEM RAM + FAILURE INJECTION",
        "steps": [
            {
                "duration": 7.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=20 · 2026-12-30 · twin-memcap 1.0.0 full-zero",
                "lines": [
                    _term("cmd", "$ twin acquire --fork <twin> --tool memcap   # full-zero default"),
                    _term("out", "  twin-memcap 1.0.0 reads every System RAM range incl. zero pages"),
                    _term("key", "  in-fork wall: median 41,635 ms · p95 59,652 · worst 59,820   (N=20)"),
                    _term("out", "  dump 2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes · 3 records"),
                    _term("ok", "  ✓ every_byte_of_system_ram_including_zero_pages 20/20 · omitted ranges 0"),
                    _term("ok", "  ✓ hash in==out 20/20 · 20 distinct sha256 · coverage_sha256 in ledger"),
                    _term("accent", "  AVML 0.22.0 coverage mode fails closed on the active OCI guest (elided zero chunks)"),
                ],
            },
            {
                "duration": 7.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · failure injection N=1 · 2026-12-29 · AVML 0.21.0 (recorded)",
                "lines": [
                    _term("cmd", "$ sudo kill -9 <fork VMM pid>     # 1.2 s into AVML, 30,969,856 B written"),
                    _term("fail", "  twin acquire → rc=1 (avml acquire failed in fork, exit 125) · no dump copied out"),
                    _term("out", "  fork unreachable (exec rc=125; control-plane phase=running stale)"),
                    _term("ok", "  ✓ original untouched: phase=running · HTTP 200 · marker files present"),
                    _term("ok", "  ✓ point intact (ready=true, pinned on worker-0) · worker service active"),
                    _term("cmd", "$ twin fork --point <same point> --name acq-retry --egress eth0=none"),
                    _term("cmd", "$ twin acquire --fork <acq-retry>"),
                    _term("key", "  recovery: re-fork 7,166 ms after kill → retry acquire 50,243 ms after kill → rc=0"),
                    _term("ok", "  ✓ retry dump 2,147,086,368 B · sha256 d5a9eb67…57e6b · hash_match=true · marker_ok=true"),
                    _term("dim", "  honest: 4 mid-capture SIGKILL attempts — capture completed before the kill every time"),
                ],
            },
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=20 full-zero · failure injection N=1 · 2026-12-29/30 UTC",
                "lines": [
                    _term("cmd", "$ twin acquire --fork <twin>   # twin-memcap 1.0.0 full-zero (default)"),
                    _term("key", "  wall 40,093 / 41,635 / 59,652 / 59,820 ms (min/median/p95/max) · N=20"),
                    _term("ok", "  ✓ full-zero 20/20 · omitted 0 · hash match 20/20 · marker ok 20/20 (0 other)"),
                    _term("ok", "  ✓ copy-out 5,880 / 7,257 / 18,971 / 19,073 ms (min/median/p95/max)"),
                    _term("cmd", "$ sudo kill -9 <fork VMM pid>   # failure injection 1.2 s into AVML (2026-12-29)"),
                    _term("fail", "  twin acquire → rc=1 · no dump copied out · original untouched (HTTP 200)"),
                    _term("key", "  recovery: re-fork 7,166 ms → retry acquire 50,243 ms → rc=0"),
                    _term("dim", "  honest: 4 mid-capture SIGKILL attempts — capture completed before the kill every time"),
                ],
            },
        ],
    },
    {
        "id": "analysis",
        "label": "ANALYSIS — VOLATILITY 3 + YARA 4.6.0 + YARA-X 1.25.0",
        "steps": [
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-a OCI + twin-b EFI · 2026-12-30 · Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0",
                "lines": [
                    _term("cmd", "$ twin analyze --dump <lime> --isf <isf> --rules scenario/rules/twin_beacon.yar"),
                    _term("out", "  Vol3 2.28.2 · YARA 4.6.0 · YARA-X 1.25.0 (yr scan -s --output-format json)"),
                    _term("out", "  dual-engine agreement required: same rule + strings on the same dump"),
                    _term("ok", "  ✓ OCI full-zero dump 88cb0631…: both 1 rule hit / 208 strings (104 marker + 104 proto)"),
                    _term("ok", "    YARA 2.49 s / RSS 2,110,804 KB · YARA-X 0.24 s / RSS 2,114,068 KB"),
                    _term("ok", "  ✓ OCI trial-20 dump c8962d37…: both 0 hits · EFI cold-boot dumps: both 0 hits 20/20"),
                ],
            },
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=20 · 2026-12-29/30 · Vol3 2.28.2 + YARA 4.5.0 (historical run)",
                "lines": [
                    _term("cmd", "$ twin analyze --dump <lime> --isf <isf> --rules scenario/rules/twin_beacon.yar"),
                    _term("out", "  Vol3 2.28.2 (OCI LA57 via vol5.py) + YARA 4.5.0 · analyst host: twin-a (boxd host)"),
                    _term("key", "  analysis wall: median 70.6 s · p95 84.6 s · worst 85.4 s · peak RSS 2,061.9 MiB"),
                    _term("ok", "  ✓ ground truth: 15/20 full match"),
                    _term("ok", "    banner 20/20 · pslist 20/20 (77–78 rows) · bash 20/20 (7 rows)"),
                    _term("ok", "    malfind empty 20/20 · YARA 20/20 (1 rule hit, 48–121 string hits)"),
                    _term("warn", "    linux.sockstat 15/20 — timing-sensitive: beacon connect() cycles SYN_SENT → close"),
                    _term("warn", "    5 runs missed the SYN_SENT row (sockstat timing); failed rows kept"),
                    _term("out", "  malfind: 0 rows expected — userland beacon, recorded honestly"),
                ],
            },
            {
                "duration": 4.0,
                "layout": "terminal",
                "term_title": "twin-b EFI · stock Vol3 2.28.2 + ISF 6.12.122 + YARA-X 1.25.0 · 2026-12-30",
                "lines": [
                    _term("ok", "  ✓ EFI incident: banner/pslist/bash/malfind GT true · YARA + YARA-X 1 rule / 10,816 strings"),
                    _term("ok", "  ✓ cold-boot dump: pslist beacon 0 · YARA 4.6.0 0 hits · YARA-X 1.25.0 0 hits (20/20)"),
                    _term("ok", "  ✓ agreement=true on OCI positive, OCI trial-20 and EFI incident dumps"),
                    _term("out", "  analysis ran on the boxd host, not an isolated analyst machine (recorded honestly)"),
                ],
            },
        ],
    },
    {
        "id": "replay",
        "label": "BRANCHING REPLAY",
        "steps": [
            {
                "duration": 8.0,
                "layout": "terminal",
                "term_title": "twin-b EFI Debian 13 · N=20 · steal 0.02% · 2026-12-29/30 UTC · stock virtax 0.1.26",
                "lines": [
                    _term("cmd", "$ twin replay --point <point> --control-network p1-open --c2-machine p1-c2 --runs 20"),
                    _term("out", "  three twins from one point · conntrack -F every run · R2 opt-in --allow-non-none"),
                    _term("ok", "  R1  fresh net, --egress eth0=none → 3 attempts/run (60 total) · 0 answered"),
                    _term("ok", "  R2  control net, --egress eth0=all → 6–7 attempts/run (123 total) · 129 ACK lines"),
                    _term("key", "  differential 20/20"),
                ],
            },
            {
                "duration": 8.0,
                "layout": "terminal",
                "term_title": "twin-b EFI Debian 13 · N=20 · steal 0.02% · 2026-12-29/30 UTC · stock virtax 0.1.26",
                "lines": [
                    _term("cmd", "$ twin replay --point <point> --control-network p1-open --c2-machine p1-c2 --runs 20"),
                    _term("out", "  three twins from one point · conntrack -F every run · R2 opt-in --allow-non-none"),
                    _term("ok", "  R1  fresh net, --egress eth0=none → 3 attempts/run (60 total) · 0 answered"),
                    _term("ok", "  R2  control net, --egress eth0=all → 6–7 attempts/run (123 total) · 129 ACK lines"),
                    _term("warn", "  R1b same net as C2, eth0=none → 6–7 attempts/run (122 total) · 126 ACK lines"),
                    _term("accent", "  same-network probe: egress rules are outbound-internet only"),
                    _term("accent", "  → a separate network is the isolation"),
                    _term("out", "  capture 6–13 ms · point ready 22–83 ms · fork 114–258 ms · fresh net members 1 / ports 0"),
                    _term("key", "  differential 20/20 · three twins per run from one point (R1/R2/R1b)"),
                ],
            },
        ],
    },
    {
        "id": "containment",
        "label": "CONTAINMENT — EGRESS FLIP + --ISOLATE UNPLUG",
        "steps": [
            {
                "duration": 7.0,
                "layout": "terminal",
                "term_title": "twin-b EFI + twin-a OCI · N=20 each · 2026-12-30 · original machine p1-victim",
                "lines": [
                    _term("cmd", "$ twin contain --machine <original> --c2-machine p1-c2 --isolate --restore"),
                    _term("out", "  vx machine egress <machine> eth0 --none   flip 4–7 ms (OCI) · 6–10 ms (EFI)"),
                    _term("ok", "  ✓ egress none: blocked_timeout 20/20 · DNS nxdomain 20/20 · HTTP 200 + running 20/20"),
                    _term("warn", "  same-network peer still reachable 20/20 · C2 kept ACKing 7–11 hits during egress-only"),
                    _term("accent", "  scope: outbound-internet only — not lateral isolation"),
                ],
            },
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=20 · 2026-12-30 · twin contain --isolate --restore",
                "lines": [
                    _term("cmd", "$ twin contain --machine <original> --isolate --restore"),
                    _term("ok", "  ✓ --isolate: vx machine unplug eth0 4–8 ms · 0 net devices while running · local 200"),
                    _term("ok", "  ✓ external blocked · DNS nxdomain · peers fail both ways (C2 HTTP 000) 20/20"),
                    _term("ok", "  ✓ restore fresh network: 20 distinct ids · egress all · curl allowed · DNS resolved · 200"),
                    _term("key", "  contain --isolate N=20 OCI 20/20 · egress-only N=20 EFI 20/20 · file hash + PIDs unchanged"),
                ],
            },
        ],
    },
    {
        "id": "remediation",
        "label": "REMEDIATION PROOF + COLD-BOOT CLEAN MEMORY",
        "steps": [
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-b EFI · N=20 · 2026-12-30 · patch proven in a twin + cold boot clean memory",
                "lines": [
                    _term("cmd", "$ twin remediate --point <point> --machine <original> --yara-proof"),
                    _term("out", "  patch in fix fork: stop beacon, zero/remove files + logs, remove journal, drop caches"),
                    _term("ok", "  ✓ probe patched: beacon_absent_app_200 · unpatched: beacon_present_app_200"),
                    _term("ok", "  ✓ random TWIN_COLD_MARKER planted in fix-fork memory only → stopped → disks copied"),
                    _term("out", "  original untouched: pid, file hashes, HTTP 200, C2 hits, vx machine get unchanged"),
                ],
            },
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-b EFI · N=20 · 2026-12-30 · cold twin created WITHOUT --point on a fresh network",
                "lines": [
                    _term("key", "  cold boot: AVML 0.22.0 dump · fresh anonymous RAM · boot_id changed · hash in==out"),
                    _term("ok", "  ✓ YARA 4.6.0 0 hits 20/20 (median 1,176.5 ms) · YARA-X 1.25.0 0 hits 20/20 (145 ms)"),
                    _term("ok", "  ✓ Vol3 pslist beacon 0 20/20 · marker 0/0 20/20 · probe pid=none bin=no cron=no app=200"),
                    _term("key", "  20/20 differential · 20/20 original untouched · 20/20 rollback · 105–117 s / trial"),
                    _term("accent", "  warm reboot is an opt-in diagnostic, never a pass gate (residual freed-page copies)"),
                ],
            },
        ],
    },
    {
        "id": "hardening",
        "label": "HARDENING — FIVE LIMITS REMOVED (2026-12-30)",
        "steps": [
            {
                "duration": 10.0,
                "layout": "terminal",
                "term_title": "twin-a OCI + twin-b EFI · N=20 each · 2026-12-30 · hardening evidence in results/boxd/hardening/",
                "lines": [
                    _term("ok", "  1 RFC 3161 anchor: Sectigo + DigiCert + FreeTSA pinned roots · openssl OK 3/3 · 33/33 tamper"),
                    _term("ok", "  2 dedicated network: members 1 · public ports 0 · DNS/TCP/peer/reverse blocked 20/20"),
                    _term("ok", "  3 full System RAM: twin-memcap 1.0.0 full-zero 2,147,085,408 B · omitted 0 · 20/20"),
                    _term("ok", "  4 contain --isolate: unplug 4–8 ms · 0 net devices · local 200 · peers fail both ways 20/20"),
                    _term("ok", "  5 cold boot clean memory: YARA 4.6.0 0 · YARA-X 1.25.0 0 · pslist beacon 0 · marker 0 20/20"),
                    _term("key", "  controls: R1b peers OK/internet blocked · R2 internet+peers OK · fresh-all peers blocked 3×3"),
                    _term("accent", "  every number from committed results/boxd/hardening/ logs + CSVs"),
                ],
            },
        ],
    },
    {
        "id": "ledger",
        "label": "LEDGER — OFFLINE VERIFY + RFC 3161 ANCHOR + TAMPER",
        "steps": [
            {
                "duration": 4.0,
                "layout": "terminal",
                "term_title": "case inc-4 · twin-b EFI · 2026-12-30 · historical 8-entry Ed25519 ledger + RFC 3161 anchor",
                "lines": [
                    _term("cmd", "$ twin verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json --anchor checkpoint.tsr --require-anchor"),
                    _term("ok", "  VERIFIED case=dvwa-beacon-1798618788 entries=8 head=e4e6fdba…6e4383"),
                    _term("ok", "  merkle_root=a1fdc872…f0e18ea5 checkpoint_tree_size=8 key_fp=9c9b786f1f584d45"),
                    _term("ok", "  (rc=0, anchored, externally_anchored) · RFC 3161 genTime 2026-12-30T08:25:08Z · token 6635 B"),
                    _term("ok", "  pinned TSA roots: Sectigo · DigiCert · FreeTSA (3/3 live anchors; fail closed if none answer)"),
                    _term("dim", "  live output of twin verify on results/boxd/incident/inc-4 (twin-b EFI, 2026-12-30 UTC)"),
                ],
            },
            {
                "duration": 5.0,
                "layout": "terminal",
                "term_title": "case inc-4 · twin-b EFI · 2026-12-30 · historical 8-entry hash-chained Ed25519 ledger",
                "lines": [
                    _term("cmd", "$ twin verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json --anchor checkpoint.tsr --require-anchor"),
                    _term("ok", "  VERIFIED case=dvwa-beacon-1798618788 entries=8 head=e4e6fdba…6e4383   (rc=0, anchored)"),
                    _term("cmd", "$ edit one payload byte → twin verify"),
                    _term("fail", "  FAIL line=2 seq=1 code=payload_hash_mismatch: payload was modified after sealing   (rc=1)"),
                    _term("cmd", "$ truncate the tail → twin verify"),
                    _term("fail", "  FAIL seq=7 code=tail_truncation: ledger has 7 entries (last seq 6),"),
                    _term("fail", "  checkpoint commits to 8 entries (missing seq 7..7)   (rc=1)"),
                ],
            },
            {
                "duration": 5.0,
                "layout": "terminal",
                "term_title": "anchor edge cases + tamper suite · twin-a / local · 2026-12-30 · tamper-evident ledger",
                "lines": [
                    _term("ok", "  anchored verify exit 0 · checkpoint-only exit 0 with external_anchor_absent"),
                    _term("ok", "  --require-anchor no anchor/checkpoint exit 3 anchor_missing · unpinned root anchor_chain_untrusted"),
                    _term("ok", "  local tamper suite: 33/33 cases (21 ledger/checkpoint + 12 RFC 3161 anchor)"),
                    _term("dim", "  local demo: 19/19 checks pass (local ledger + verifier)"),
                    _term("accent", "  tamper-evident, not tamper-proof: pinned key + signed checkpoint + external timestamp"),
                    _term("accent", "  key/checkpoint compromise out of scope; no HSM; no admissibility/ISO claim"),
                ],
            },
        ],
    },
    {
        "id": "numbers",
        "label": "NUMBERS — HOST + N + STEAL ON SCREEN",
        "steps": [
            {
                "duration": 4.5,
                "layout": "table",
                "heading": "Measured numbers (results/boxd/summary.md + CSVs; controlled benign scenario, 2026-12-29/30 UTC)",
                "cols": [
                    {"label": "Metric", "x": 42, "w": 270, "align": "left"},
                    {"label": "N", "x": 316, "w": 36, "align": "right"},
                    {"label": "median / p95 / worst or result", "x": 374, "w": 596, "align": "left"},
                    {"label": "host / steal", "x": 984, "w": 254, "align": "left"},
                ],
                "rows": [
                    ["Capture pause", "100", "median 5 ms · p95 8 ms · worst 9 ms", "twin-a OCI, steal 0.02%"],
                    ["Point ready", "100", "median 41 ms · p95 70 ms · worst 596 ms", "twin-a OCI, steal 0.02%"],
                    ["Fork → running (egress none)", "100", "median 98 ms · p95 121 ms · worst 141 ms", "twin-a OCI, steal 0.02%"],
                    ["In-fork AVML wall (historical)", "20", "median 30,666 ms · p95 33,571 · worst 33,995", "twin-a OCI, steal 0.02%"],
                    ["Vol3 + YARA analysis wall", "20", "median 70.6 s · p95 84.6 s · worst 85.4 s", "twin-a OCI, steal 0.02%"],
                    ["Ground-truth match", "20", "15/20 full · banner/pslist/bash/malfind/YARA 20/20 · sockstat 15/20", "twin-a OCI, steal 0.02%"],
                ],
            },
            {
                "duration": 4.5,
                "layout": "table",
                "heading": "Measured numbers (results/boxd/summary.md + CSVs; controlled benign scenario, 2026-12-29/30 UTC)",
                "cols": [
                    {"label": "Metric", "x": 42, "w": 270, "align": "left"},
                    {"label": "N", "x": 316, "w": 36, "align": "right"},
                    {"label": "median / p95 / worst or result", "x": 374, "w": 596, "align": "left"},
                    {"label": "host / steal", "x": 984, "w": 254, "align": "left"},
                ],
                "rows": [
                    ["Capture pause", "100", "median 5 ms · p95 8 ms · worst 9 ms", "twin-a OCI, steal 0.02%"],
                    ["Fork → running (egress none)", "100", "median 98 ms · p95 121 ms · worst 141 ms", "twin-a OCI, steal 0.02%"],
                    ["Full-zero acquisition wall", "20", "median 41,635 ms · p95 59,652 · worst 59,820", "twin-a OCI, 2026-12-30"],
                    ["Full System RAM coverage", "20", "20/20 full-zero · 2,147,085,408 B · omitted 0", "twin-a OCI, 2026-12-30"],
                    ["Dual YARA scan (OCI positive)", "1", "both 1 rule / 208 strings · YARA 2.49 s · YARA-X 0.24 s", "twin-a OCI, 2026-12-30"],
                    ["Dedicated-network isolation", "20", "20/20 · members 1 · public ports 0 · probes blocked", "twin-a OCI, 2026-12-30"],
                    ["contain --isolate --restore", "20", "20/20 · unplug 4–8 ms · peers fail both ways", "twin-a OCI, 2026-12-30"],
                    ["Ground-truth match", "20", "15/20 full · banner/pslist/bash/malfind/YARA 20/20 · sockstat 15/20", "twin-a OCI, 2026-12-29/30"],
                    ["Replay differential", "20", "20/20 · R1 0 answered · R2 129 ACK lines", "twin-b EFI, steal 0.02%"],
                    ["Containment (egress-only)", "20", "20/20 pass · flip 6–10 ms · outbound-internet only", "twin-b EFI, 2026-12-29/30"],
                    ["Cold-boot clean memory", "20", "20/20 · YARA/YARA-X 0 · pslist 0 · marker 0 · hash match", "twin-b EFI, 2026-12-30"],
                    ["RFC 3161 + incident inc-4/inc-5", "2", "3 TSAs OK · 33/33 tamper · 2/2 incident PASS · historical 8-entry ledger", "twin-a / twin-b, 2026-12-30"],
                ],
            },
        ],
    },
    {
        "id": "closing",
        "label": "LIMITS + CLOSING",
        "steps": [
            {
                "duration": 6.0,
                "layout": "closing",
                "left_title": "LIMITS (honest)",
                "left_items": [
                    "OCI Linux primary; EFI Linux P1; Windows not supported or claimed.",
                    "Single boxd machine, single node, x86-64; timings host-dependent; memory points are CPU-model-sensitive.",
                    "Tamper-evident, not tamper-proof: pinned key + signed checkpoint + RFC 3161 anchor; key/checkpoint compromise out of scope; no HSM; no admissibility/ISO claim.",
                    "Analysis ran on the boxd host, not an isolated analyst machine; full-zero covers every System RAM byte incl. zero pages (no MMIO holes); the point is primary evidence.",
                    "Egress none is outbound-only; isolation needs a fresh network or --isolate; warm reboot is diagnostic, cold boot is the gate.",
                    "Controlled scenario only — benign beacon, local mock C2, never real malware.",
                ],
                "right_title": "WHAT SHIPPED / REPO",
                "right_items": [
                    "Five hardening changes: RFC 3161 anchor, dedicated network, full-zero System RAM, contain --isolate, cold-boot clean memory.",
                    "YARA 4.6.0 + YARA-X 1.25.0 dual scan; 33/33 tamper suite; N=20 hardening matrices on twin-a OCI + twin-b EFI.",
                    "Evidence: results/boxd/ + results/boxd/hardening/ · regenerate: make video (scripts/make-video.py, scripts/video_content.py).",
                ],
            },
            {
                "duration": 6.0,
                "layout": "closing",
                "left_title": "LIMITS (honest)",
                "left_items": [
                    "OCI Linux primary; EFI Linux P1; Windows not supported or claimed.",
                    "Single boxd machine, single node, x86-64; timings host-dependent; memory points are CPU-model-sensitive.",
                    "Tamper-evident, not tamper-proof: pinned key + signed checkpoint + RFC 3161 anchor; key/checkpoint compromise out of scope; no HSM; no admissibility/ISO claim.",
                    "Analysis ran on the boxd host, not an isolated analyst machine; full-zero covers every System RAM byte incl. zero pages (no MMIO holes); the point is primary evidence.",
                    "Egress none is outbound-only; isolation needs a fresh network or --isolate; warm reboot is diagnostic, cold boot is the gate.",
                    "Controlled scenario only — benign beacon, local mock C2, never real malware.",
                ],
                "right_title": "REPO · LICENCE · BUILT DURING THE HACKATHON",
                "right_items": [
                    "Licence: Twin Apache-2.0; virtax 0.1.26 edge Apache-2.0, core PolyForm Noncommercial 1.0.0 + Small Company Exception, kernel GPL-2.0-only.",
                    "Built during the hackathon (29–30 Dec 2026): Rust twin CLI, ledger + RFC 3161 anchor, verifier, twin-memcap, YARA-X, cold-boot proof, docs.",
                    "Pre-existing: virtax 0.1.26, Volatility 3, AVML 0.22.0, YARA 4.6.0, YARA-X 1.25.0, LiME, DVWA/Juice Shop, Rust crates (see NOTICE).",
                    "What is new: the integrated loop · raw logs + commands in the repo · make video regenerates this file.",
                ],
            },
        ],
    },

]

TEXT_KEYS = {
    "steps",
    "label",
    "title",
    "subtitle",
    "claim",
    "qualifier",
    "strip",
    "heading",
    "items",
    "subheading",
    "flow",
    "callout",
    "banner",
    "term_title",
    "lines",
    "t",
    "cols",
    "rows",
    "left_title",
    "left_items",
    "right_title",
    "right_items",
}


def all_screen_text():
    """Every static on-screen string: chrome constants first, then BEATS."""
    yield from CHROME_TEXT
    yield from iter_screen_text(BEATS)


def iter_screen_text(obj=None):
    """Yield every on-screen text string in BEATS (in render order)."""
    if obj is None:
        obj = BEATS
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if key in TEXT_KEYS:
                yield from iter_screen_text(value)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            yield from iter_screen_text(item)


def total_duration() -> float:
    return sum(step["duration"] for beat in BEATS for step in beat["steps"])


def beat_spans():
    """Return [(beat, start_s, end_s)] in playback order."""
    spans = []
    t = 0.0
    for beat in BEATS:
        start = t
        t += sum(step["duration"] for step in beat["steps"])
        spans.append((beat, start, t))
    return spans


if __name__ == "__main__":
    print(f"beats={len(BEATS)} steps={sum(len(b['steps']) for b in BEATS)} total={total_duration():.1f}s")
    for beat, start, end in beat_spans():
        print(f"  {start:6.1f}–{end:6.1f}  {beat['id']:14s} {beat['label']}")

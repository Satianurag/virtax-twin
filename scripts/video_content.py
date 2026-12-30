#!/usr/bin/env python3
"""On-screen content for the Virtax Twin demo video (HOME-329 / HOME-132).

Every string rendered into a frame comes from BEATS below, and
scripts/check_claims.py scans all of them (forbidden phrases, required claim
sentence + qualifier, no TODO(evidence)). Numbers are copied from
results/boxd/ (summary.md, capture_fork.csv, acquisition.csv, analysis.csv,
replay.csv, containment.csv, remediation.csv, failure_injection.log,
incident/inc-2/, incident/inc-3/) and the README evidence table.

Hosts: twin-a (OCI, 16 vCPU / 32 GiB, fra) and twin-b (EFI Debian 13, same
size). All measurements are the controlled benign scenario (DVWA + benign
beacon + cron fixture + local mock C2 + YARA rule), 2026-12-29/30 UTC.
"""

from __future__ import annotations

CLAIM_SENTENCE = (
    "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, "
    "acquires and analyses memory inside it, replays the attack on branches, proves "
    "the fix in a patched twin, and verifies the evidence offline; as of 2026-12-29 "
    "we found no shipping product that does this full loop, though adjacent tools "
    "cover parts of it."
)

QUALIFIER = "agentless on the original; acquisition runs inside the fork"

COMMIT = "e92a28c"
DATE = "2026-12-29/30 UTC"

EVIDENCE_STRIP = (
    "Evidence: results/boxd/ · evidence commit e92a28c · hosts twin-a (OCI) + twin-b (EFI), "
    "boxd 16 vCPU / 32 GiB, fra · stock virtax 0.1.26 · CPU steal 0.02% · controlled benign scenario"
)

FOOTER = (
    "Virtax Twin · real boxd run evidence (results/boxd/) · commit e92a28c · "
    "controlled scenario: benign beacon + local mock C2 · no secrets/dumps"
)

BANNER = "CONTROLLED SCENARIO — benign beacon, never real malware"

PRODUCT = "VIRTAX TWIN"
FOOTER_RIGHT = "HOME-329 · 2026-12-29/30 UTC"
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
                    "A live virtax point → egress-isolated forensic fork → analysis → "
                    "branching replay → remediation proof → offline-verifiable ledger"
                ),
                "claim": CLAIM_SENTENCE,
            },
            {
                "duration": 3.5,
                "layout": "title",
                "title": "Virtax Twin",
                "subtitle": (
                    "A live virtax point → egress-isolated forensic fork → analysis → "
                    "branching replay → remediation proof → offline-verifiable ledger"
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
                    "point → egress-isolated fork → in-fork memory acquisition → Volatility 3 + YARA → "
                    "branching replay → containment → remediation proof in a twin → ledger + offline verify"
                ),
                "callout": (
                    "no shipping product we found does this full loop "
                    "(checked 2026-12-29; adjacent tools cover parts)"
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
                    _term("out", "  YARA rule: Twin_Benign_Beacon_Strings (scenario/rules/twin_beacon.yar)"),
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
                    _term("accent", "  negative control R2 on its own network, --egress eth0=all → reaches mock C2"),
                ],
            },
        ],
    },
    {
        "id": "acquisition_fi",
        "label": "IN-FORK ACQUISITION + FAILURE INJECTION",
        "steps": [
            {
                "duration": 8.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=20 · steal 0.02% · 2026-12-29/30 UTC · AVML 0.21.0",
                "lines": [
                    _term("cmd", "$ twin acquire --fork <twin>"),
                    _term("out", "  AVML 0.21.0 runs inside the disposable fork (guest-level capture of a replica)"),
                    _term("key", "  in-fork AVML wall: median 30,666 ms · p95 33,571 ms · worst 33,995 ms   (N=20)"),
                    _term("out", "  dump 2,147,086,368 B · LiME image of non-zero physical ranges · 20 sha256"),
                    _term("ok", "  ✓ sha256 in-fork == out-of-fork 20/20 · provenance marker ok 20/20"),
                    _term("out", "  copy-out: median 4,648 ms · p95 6,327 ms · worst 8,186 ms · 66.8 MiB/s"),
                    _term("accent", "  point retained as primary evidence; dump is a fork-acquired replica"),
                ],
            },
            {
                "duration": 8.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · failure injection N=1 · steal 0.01% · 2026-12-29 UTC",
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
                    _term("accent", "  data loss: none · (N=1 fault + recovery, twin-a, steal 0.01%)"),
                    _term("dim", "  honest: 4 mid-capture SIGKILL attempts — capture completed before the kill every time"),
                ],
            },
            {
                "duration": 7.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=20 acquisition · failure injection N=1 · steal 0.02% / 0.01% · 2026-12-29/30 UTC",
                "lines": [
                    _term("cmd", "$ twin acquire --fork <twin>     # AVML 0.21.0 inside the disposable fork"),
                    _term("key", "  in-fork AVML wall: median 30,666 ms · p95 33,571 ms · worst 33,995 ms   (N=20, 20/20)"),
                    _term("ok", "  ✓ hash in-fork == out-of-fork 20/20 · provenance marker ok 20/20"),
                    _term("ok", "  ✓ point retained as primary evidence · dump is a fork-acquired replica"),
                    _term("cmd", "$ sudo kill -9 <fork VMM pid>     # failure injection 1.2 s into AVML (steal 0.01%)"),
                    _term("fail", "  twin acquire → rc=1 · no dump copied out · original untouched (HTTP 200)"),
                    _term("key", "  recovery: re-fork 7,166 ms → retry acquire 50,243 ms → rc=0"),
                    _term("ok", "  ✓ retry hash_match=true · marker_ok=true · data loss: none"),
                    _term("dim", "  honest: 4 mid-capture SIGKILL attempts — capture completed before the kill every time"),
                ],
            },
        ],
    },
    {
        "id": "analysis",
        "label": "ANALYSIS — VOLATILITY 3 + YARA",
        "steps": [
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=20 · steal 0.02% · 2026-12-29/30 UTC · analyst host twin-a",
                "lines": [
                    _term("cmd", "$ twin analyze --dump <lime> --isf <isf> --rules scenario/rules/twin_beacon.yar"),
                    _term("out", "  Vol3 2.28.2 (OCI LA57 via vol5.py) + YARA 4.5.0 · analyst host: twin-a (boxd host)"),
                    _term("out", "  plugins: banners · linux.pslist · linux.bash · linux.sockstat · linux.malfind"),
                    _term("out", "  ISF sha256 2cb4b7d0…30d52 · rules sha256 76aa63d9…e8d0"),
                    _term("ok", "  ✓ YARA Twin_Benign_Beacon_Strings: 1 rule hit 20/20 (48–121 string hits)"),
                    _term("key", "  analysis wall: median 70.6 s · p95 84.6 s · worst 85.4 s · peak RSS 2,061.9 MiB"),
                ],
            },
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=20 · steal 0.02% · 2026-12-29/30 UTC · analyst host twin-a",
                "lines": [
                    _term("cmd", "$ twin analyze --dump <lime> --isf <isf> --rules scenario/rules/twin_beacon.yar"),
                    _term("out", "  Vol3 2.28.2 (OCI LA57 via vol5.py) + YARA 4.5.0 · analyst host: twin-a (boxd host)"),
                    _term("key", "  analysis wall: median 70.6 s · p95 84.6 s · worst 85.4 s · peak RSS 2,061.9 MiB"),
                    _term("ok", "  ✓ ground truth: 15/20 full match"),
                    _term("ok", "    banner 20/20 · pslist 20/20 (77–78 rows) · bash 20/20 (7 rows)"),
                    _term("ok", "    malfind empty 20/20 · YARA 20/20 (1 rule hit, 48–121 string hits)"),
                    _term("warn", "    linux.sockstat 15/20 — timing-sensitive: beacon connect() cycles SYN_SENT → close"),
                    _term("warn", "    2 runs showed CLOSE, 3 runs had no beacon socket at dump time"),
                    _term("warn", "    failed rows kept, not hidden"),
                    _term("out", "  malfind: 0 rows expected — userland beacon, recorded honestly"),
                ],
            },
            {
                "duration": 5.0,
                "layout": "terminal",
                "term_title": "twin-a OCI · N=20 · steal 0.02% · twin-b EFI N=1 · 2026-12-29/30 UTC",
                "lines": [
                    _term("cmd", "$ twin analyze --dump <lime> --isf <isf> --rules scenario/rules/twin_beacon.yar"),
                    _term("key", "  twin-a OCI (N=20): 15/20 full ground-truth match"),
                    _term("ok", "    banner/pslist/bash/malfind/YARA 20/20"),
                    _term("warn", "    linux.sockstat 15/20 (timing-sensitive)"),
                    _term("ok", "    twin-b EFI (N=1, acq1): stock Vol3 2.28.2 + ISF 6.12.122 (a4c9265a…) · ground truth true"),
                    _term("warn", "    EFI sockstat: 0 TCP rows in 2 natural dumps"),
                    _term("warn", "    acq3 SIGSTOP-froze the beacon mid-SYN_SENT → SYN_SENT row recovered"),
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
                "duration": 9.0,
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
                    _term("out", "  capture call 6–13 ms · point ready 22–83 ms · fork create 114–258 ms (per-run ranges)"),
                    _term("key", "  differential 20/20 · 20/20 runs left only the 2 base machines"),
                ],
            },
        ],
    },
    {
        "id": "containment",
        "label": "CONTAINMENT",
        "steps": [
            {
                "duration": 7.0,
                "layout": "terminal",
                "term_title": "twin-b EFI Debian 13 · N=20 · steal 0.02% · 2026-12-29/30 UTC · original machine p1-victim",
                "lines": [
                    _term("cmd", "$ twin contain --machine <original> --c2-machine p1-c2 --restore"),
                    _term("out", "  vx machine egress <machine> eth0 --none   flip 6–10 ms (all → none via API, no restart)"),
                    _term("ok", "  ✓ curl internet: blocked_timeout 20/20 · DNS: nxdomain 20/20 (after flush-caches)"),
                    _term("ok", "  ✓ original: HTTP 200 20/20 · running 20/20 (beacon alive) · egress restored 20/20"),
                ],
            },
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-b EFI Debian 13 · N=20 · steal 0.02% · 2026-12-29/30 UTC · original machine p1-victim",
                "lines": [
                    _term("cmd", "$ twin contain --machine <original> --c2-machine p1-c2 --restore"),
                    _term("out", "  vx machine egress <machine> eth0 --none   flip 6–10 ms (all → none via API, no restart)"),
                    _term("ok", "  ✓ curl internet: blocked_timeout 20/20 · DNS: nxdomain 20/20 (after flush-caches)"),
                    _term("ok", "  ✓ original: HTTP 200 20/20 · running 20/20 (beacon alive) · egress restored 20/20"),
                    _term("warn", "  same-network peer reachable both ways 20/20"),
                    _term("warn", "  mock C2 kept ACKing the beacon 4–5 hits / 6 s while contained"),
                    _term("accent", "  scope: outbound-internet only — not lateral isolation"),
                    _term("accent", "  peer isolation needs a separate network or unplug/network move"),
                    _term("key", "  containment pass 20/20"),
                ],
            },
        ],
    },
    {
        "id": "remediation",
        "label": "REMEDIATION PROOF",
        "steps": [
            {
                "duration": 7.0,
                "layout": "terminal",
                "term_title": "twin-b EFI Debian 13 · N=20 · steal 0.02% · 2026-12-29/30 UTC · patch proven in a twin",
                "lines": [
                    _term("cmd", "$ twin remediate --point <point> --machine <original>"),
                    _term("out", "  patch in a twin: stop beacon, zero files + free memory"),
                    _term("out", "  remove /opt/beacon/beacon + /etc/cron.d/twin-beacon"),
                    _term("ok", "  ✓ probe patched proof twin: beacon_absent_app_200   (pid=none · bin=no · cron=no · app=200)"),
                    _term("ok", "  ✓ probe unpatched twin:     beacon_present_app_200  (from the pre-fix point)"),
                ],
            },
            {
                "duration": 6.0,
                "layout": "terminal",
                "term_title": "twin-b EFI Debian 13 · N=20 · steal 0.02% · 2026-12-29/30 UTC · patch proven in a twin",
                "lines": [
                    _term("cmd", "$ twin remediate --point <point> --machine <original>"),
                    _term("ok", "  ✓ probe patched: beacon_absent_app_200 · probe unpatched: beacon_present_app_200"),
                    _term("key", "  differential 20/20 · original untouched 20/20 · rollback 20/20 · patch sha256 f3a29741…"),
                    _term("out", "  original untouched: pid, file hashes, HTTP 200, C2 hits, vx machine get unchanged"),
                    _term("out", "  pslist beacon 0 in the patched proof twin"),
                    _term("warn", "  YARA hits on patched memory recorded as measured, not a pass gate:"),
                    _term("warn", "  freed-page/slab copies can survive a warm reboot"),
                    _term("dim", "    P1: patched in-memory 1 rule hit / 4 offsets · after reboot 16,061 ms → 0 hits (N=1)"),
                    _term("dim", "    incident runs: in-memory 0 hits · after warm reboot 1 rule hit / 1–2 offsets (N=2)"),
                    _term("accent", "  YARA is not guaranteed clean after warm reboot —"),
                    _term("accent", "  pass rests on probe differential + original untouched + rollback + pslist beacon 0"),
                ],
            },
        ],
    },
    {
        "id": "ledger",
        "label": "LEDGER — OFFLINE VERIFY + TAMPER",
        "steps": [
            {
                "duration": 4.0,
                "layout": "terminal",
                "term_title": "case inc-2 · twin-b EFI · 2026-12-30 UTC · 8-entry hash-chained Ed25519 ledger",
                "lines": [
                    _term("cmd", "$ twin verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json"),
                    _term("ok", "  VERIFIED case=dvwa-beacon-1798592155 entries=8 head=9b1c05f7…707d58"),
                    _term("ok", "  merkle_root=e6ab5ade…556953 checkpoint_tree_size=8 key_fp=ec397a6b30e4c65f"),
                    _term("ok", "  (rc=0, anchored)"),
                    _term("dim", "  live output of twin verify on results/boxd/incident/inc-2 (twin-b EFI, 2026-12-30 UTC)"),
                ],
            },
            {
                "duration": 5.0,
                "layout": "terminal",
                "term_title": "case inc-2 · twin-b EFI · 2026-12-30 UTC · 8-entry hash-chained Ed25519 ledger",
                "lines": [
                    _term("cmd", "$ twin verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json"),
                    _term("ok", "  VERIFIED case=dvwa-beacon-1798592155 entries=8 head=9b1c05f7…707d58   (rc=0, anchored)"),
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
                "term_title": "case inc-2 + P0 case · twin-b EFI / twin-a OCI · 2026-12-29/30 UTC · tamper-evident ledger",
                "lines": [
                    _term("ok", "  VERIFIED case=dvwa-beacon-1798592155 entries=8 head=9b1c05f7…707d58   (rc=0, anchored)"),
                    _term("fail", "  FAIL line=2 seq=1 code=payload_hash_mismatch   (edit one payload byte, rc=1)"),
                    _term("fail", "  FAIL seq=7 code=tail_truncation: missing seq 7..7   (truncate the tail, rc=1)"),
                    _term("fail", "  FAIL line=1 seq=0 code=key_mismatch   (re-sign edited chain with wrong key)"),
                    _term("dim", "  local demo: 19/19 checks pass (local ledger + verifier)"),
                    _term("dim", "  local tamper suite: 21/21 cases pass (Apple M1 Pro, local scope)"),
                    _term("out", "  P0 7-entry ledger (twin-a): FAIL line=4 seq=3 code=payload_hash_mismatch"),
                    _term("out", "  truncation seq=6 tail_truncation (missing seq 6..6)"),
                    _term("accent", "  tamper-evident, not tamper-proof: verify offline with a pinned public key"),
                    _term("accent", "  + signed checkpoint; key/checkpoint compromise is out of scope"),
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
                    ["In-fork AVML wall", "20", "median 30,666 ms · p95 33,571 · worst 33,995", "twin-a OCI, steal 0.02%"],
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
                    ["Point ready", "100", "median 41 ms · p95 70 ms · worst 596 ms", "twin-a OCI, steal 0.02%"],
                    ["Fork → running (egress none)", "100", "median 98 ms · p95 121 ms · worst 141 ms", "twin-a OCI, steal 0.02%"],
                    ["In-fork AVML wall", "20", "median 30,666 ms · p95 33,571 · worst 33,995", "twin-a OCI, steal 0.02%"],
                    ["Vol3 + YARA analysis wall", "20", "median 70.6 s · p95 84.6 s · worst 85.4 s", "twin-a OCI, steal 0.02%"],
                    ["Ground-truth match", "20", "15/20 full · banner/pslist/bash/malfind/YARA 20/20 · sockstat 15/20", "twin-a OCI, steal 0.02%"],
                    ["Failure injection (SIGKILL VMM)", "1", "re-fork 7,166 ms · retry acquire 50,243 ms · hash+marker OK", "twin-a, steal 0.01%"],
                    ["Replay differential", "20", "20/20 · R1 0 answered · R2 129 ACK lines", "twin-b EFI, steal 0.02%"],
                    ["Containment", "20", "20/20 pass · flip 6–10 ms · outbound-internet only", "twin-b EFI, steal 0.02%"],
                    ["Remediation proof", "20", "20/20 differential · original untouched · rollback", "twin-b EFI, steal 0.02%"],
                    ["twin incident (one command)", "2", "2/2 PASS · inc-2 6m28s · inc-3 4m36s · 8-entry ledger verified", "twin-b EFI, steal 0.02%"],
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
                    "Tamper-evident, not tamper-proof: public key pinned out-of-band and signed checkpoint supplied; key/checkpoint compromise out of scope.",
                    "Analysis ran on the boxd host, not an isolated analyst machine; dump is a fork-acquired LiME replica of non-zero ranges; the point is primary evidence.",
                    "Controlled scenario only — benign beacon, local mock C2, never real malware.",
                ],
                "right_title": "WHAT SHIPPED / REPO",
                "right_items": [
                    "What is new: the integrated loop (point → fork → acquire → analyze → replay → contain → remediate proof → ledger).",
                    "Evidence commit e92a28c · repo ~/Desktop/virtax-twin (local git, no remote yet).",
                    "Regenerate this video: make video (scripts/make-video.py, scripts/video_content.py).",
                ],
            },
            {
                "duration": 6.0,
                "layout": "closing",
                "left_title": "LIMITS (honest)",
                "left_items": [
                    "OCI Linux primary; EFI Linux P1; Windows not supported or claimed.",
                    "Single boxd machine, single node, x86-64; timings host-dependent; memory points are CPU-model-sensitive.",
                    "Tamper-evident, not tamper-proof: public key pinned out-of-band and signed checkpoint supplied; key/checkpoint compromise out of scope.",
                    "Analysis ran on the boxd host, not an isolated analyst machine; dump is a fork-acquired LiME replica of non-zero ranges; the point is primary evidence.",
                    "Controlled scenario only — benign beacon, local mock C2, never real malware.",
                ],
                "right_title": "REPO · LICENCE · BUILT DURING THE HACKATHON",
                "right_items": [
                    "Commit e92a28c (evidence baseline) · repo ~/Desktop/virtax-twin (local git, no remote yet).",
                    "Licence: Twin Apache-2.0; virtax 0.1.26 edge Apache-2.0, core PolyForm Noncommercial 1.0.0 + Small Company Exception, kernel GPL-2.0-only.",
                    "Built during the hackathon (29–30 Dec 2026): the Rust twin CLI, ledger format, verifier, tamper suite, scenario fixtures, docs.",
                    "Pre-existing: virtax 0.1.26, Volatility 3, AVML, YARA, LiME, DVWA/Juice Shop, Rust crates (see NOTICE).",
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

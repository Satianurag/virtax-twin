# Twin incident case `dvwa-beacon-1798592155` — dvwa-beacon

- Generated: 2026-12-30T01:02:22Z  ·  Host: twin-b  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_e2db69a6cb7fbf71d1cb` | pause 5 ms, point ready 2319 ms, marker `TWINPROV_1e8ae0c908e2af474b1949c4f0e3b02e` (readback true), marker occurrences in dump 5 (other 0), held guard checked=true |
| fork (acquisition) | `mch_fa0043969cce0d947ccd` on `twin-acq-iso-1798592155` eth0=none | start 207 ms, address 10.64.0.4, disk copies {"boot":"dsk_41233ace1de0bfbf7daa","seed":"dsk_b9038b7f12598ec9ebbe"}, guest ready 1542 ms, isolation checks {"dns_example_com":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"} |
| acquire | 0.21.0 | dump 2143338528 B sha256 `4f311005b6e0b4fa736217e72f923fdfa03a601987f7b857820c8ef27b6144d7` (in==out true), AVML 48441 ms, copy-out 10729 ms, marker occurrences 5 (other 0), provenance_ok=true |
| analyze | Vol3 2.28.2 + YARA | wall 71711 ms, peak RSS 2107988 KiB, banner=true, pslist rows 105, bash rows 8, sockstat rows 231, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 4819, ground_truth_match=true |
| replay | differential 1/1 runs | R1 attempts 3 / answered 0; R2 attempts 5 / answered 8; R1b attempts 5 / answered 7; conntrack `flush` (exit codes 1); attempt_log_sha256 `04b3e19465b45e0b33e2b39ebdb7f3d66f17e8579f9d21672fb824d8b0e885b6` |
| contain | flip 12 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13461, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; YARA pre-fix 1 rule hit(s) / patched in-memory 1 rule hit(s) (pslist beacon 0) / after reboot 1 rule hit(s) (reboot 14817 ms, boot_id changed true, pslist beacon 0, probe after reboot `pid=none bin=no cron=no app=200`); YARA hits are recorded as measured (freed-page copies can survive a warm reboot), pass rests on the probe differential + original untouched + rollback + pslist beacon 0 |

## Ledger

- Entries: 8  ·  checkpoint tree_size 8  ·  head `9b1c05f739ad88939718035669de4d3fb53c404c33406790cb3577b239707d58`  ·  Merkle root `e6ab5adeb4f2722e49dc5fc97c4fd6d441d43869c1b09fe03b42250d89556953`
- Offline verify (pinned pubkey `ec23fcac01d559a196fe06d44bc2c4e465f98a3469fd0811db7af70e81202cbb`, key fp `ec397a6b30e4c65f`): ok=true anchored=true exit=0
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a separate network is the isolation.
- YARA hits on the patched twin's memory are recorded as measured, not as a pass gate: the patch removes the beacon process, files and log and scrubs free memory, but freed-page/slab copies of the beacon protocol line can survive a warm reboot (0-1 rule hit observed). The remediation pass rests on the probe differential (process/files gone, app 200), original untouched, rollback and pslist beacon 0.
- The acquisition dump is a LiME image of non-zero physical ranges acquired inside the disposable fork (not a full RAM image; the point is primary evidence).
- Volatility 3 / YARA ran on the boxd host, not a separate isolated analyst OCI machine.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

# Twin incident case `dvwa-beacon-1798594586` — dvwa-beacon

- Generated: 2026-12-30T01:43:41Z  ·  Host: twin-a  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_6e2189f6bff9cc6c0fa5` | pause 8 ms, point ready 7371 ms, marker `TWINPROV_efb5144207fe14a838ef48786367020c` (readback true), marker occurrences in dump 8 (other 0), held guard checked=true |
| fork (acquisition) | `mch_26b10170367a7b2adca9` on `twin-acq-iso-1798594586` eth0=none | start 193 ms, address 10.64.0.4, disk copies {"boot":"dsk_9771033db7899b2ca213","seed":"dsk_c957b68fe0cf388f1091"}, guest ready 1442 ms, isolation checks {"dns_example_com":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"} |
| acquire | 0.21.0 | dump 2109784032 B sha256 `1e3cda0014113cadfa50229b756cd483efe2a326d5737a9c0a5652f873360f45` (in==out true), AVML 51616 ms, copy-out 9053 ms, marker occurrences 8 (other 0), provenance_ok=true |
| analyze | Vol3 2.28.2 + YARA | wall 77001 ms, peak RSS 2074956 KiB, banner=true, pslist rows 110, bash rows 8, sockstat rows 231, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 160, ground_truth_match=true |
| replay | differential 1/1 runs | R1 attempts 3 / answered 0; R2 attempts 5 / answered 8; R1b attempts 6 / answered 7; conntrack `flush` (exit codes 1); attempt_log_sha256 `2be7ba96ac6e4abf0e4c5aa5eabbd7804a58a8fc7a0b3b4857991f05eee91edb` |
| contain | flip 6 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13450, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; YARA pre-fix 1 rule hit(s) / patched in-memory 0 rule hit(s) (pslist beacon 0) / after reboot 1 rule hit(s) (reboot 16562 ms, boot_id changed true, pslist beacon 0, probe after reboot `pid=none bin=no cron=no app=200`); YARA hits are recorded as measured (freed-page copies can survive a warm reboot), pass rests on the probe differential + original untouched + rollback + pslist beacon 0 |

## Ledger

- Entries: 8  ·  checkpoint tree_size 8  ·  head `d5edef1bf9a0afbfe3008cc816f652b6dcc7ecde580238e8b11613b1aadd4dd1`  ·  Merkle root `301372e65c3a5e1a23db09ca6450dc41b4ab8d087d18540019d2eb2caae786dd`
- Offline verify (pinned pubkey `fa19f584eead1c381cfe3fbff277536c32140bd0588cecd46635db7834f4b259`, key fp `4b207ba0aa267c3b`): ok=true anchored=true exit=0
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a separate network is the isolation.
- YARA hits on the patched twin's memory are recorded as measured, not as a pass gate: the patch removes the beacon process, files and log and scrubs free memory, but freed-page/slab copies of the beacon protocol line can survive a warm reboot (0-1 rule hit observed). The remediation pass rests on the probe differential (process/files gone, app 200), original untouched, rollback and pslist beacon 0.
- The acquisition dump is a LiME image of non-zero physical ranges acquired inside the disposable fork (not a full RAM image; the point is primary evidence).
- Volatility 3 / YARA ran on the boxd host, not a separate isolated analyst OCI machine.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

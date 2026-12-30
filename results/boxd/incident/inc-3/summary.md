# Twin incident case `dvwa-beacon-1798592588` — dvwa-beacon

- Generated: 2026-12-30T01:07:43Z  ·  Host: twin-b  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_4d073c0939e2a14dd3a1` | pause 5 ms, point ready 90 ms, marker `TWINPROV_845960ed100194c4c48b7175d4e56e7d` (readback true), marker occurrences in dump 7 (other 0), held guard checked=true |
| fork (acquisition) | `mch_22fd8d996fedc5436b28` on `twin-acq-iso-1798592588` eth0=none | start 263 ms, address 10.64.0.4, disk copies {"boot":"dsk_9ca1f3e808d3a2bdbe6c","seed":"dsk_053bb20dc15de1d66b0e"}, guest ready 1501 ms, isolation checks {"dns_example_com":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"} |
| acquire | 0.21.0 | dump 2143338528 B sha256 `6e4e93a95047c280ec4f5c8811d2f3c18b657424a7452f94dac83649547440cb` (in==out true), AVML 46640 ms, copy-out 9376 ms, marker occurrences 7 (other 0), provenance_ok=true |
| analyze | Vol3 2.28.2 + YARA | wall 68657 ms, peak RSS 2108108 KiB, banner=true, pslist rows 106, bash rows 8, sockstat rows 231, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 6149, ground_truth_match=true |
| replay | differential 2/2 runs | R1 attempts 5 / answered 0; R2 attempts 10 / answered 16; R1b attempts 12 / answered 14; conntrack `flush` (exit codes 1,1); attempt_log_sha256 `04d68cec96e63647c0de9f93d1846605bcf4ba40f70c88ad12dfb9b715514812` |
| contain | flip 5 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13461, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; YARA proof not requested (--no-reboot-proof) |

## Ledger

- Entries: 8  ·  checkpoint tree_size 8  ·  head `5f3ac0332813c9469b182f0708009641a76d0f30fe0e11efccf2e42aaa367d02`  ·  Merkle root `bd0acf5d40c0f5c8247658f14005d3f2ad04c8944ac311195e4361d22d54a691`
- Offline verify (pinned pubkey `0cdad57e011de060b4cf331633885be088937f165bb38761bce8e565d508dbbc`, key fp `52aea9eb1667217c`): ok=true anchored=true exit=0
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a separate network is the isolation.
- YARA hits on the patched twin's memory are recorded as measured, not as a pass gate: the patch removes the beacon process, files and log and scrubs free memory, but freed-page/slab copies of the beacon protocol line can survive a warm reboot (0-1 rule hit observed). The remediation pass rests on the probe differential (process/files gone, app 200), original untouched, rollback and pslist beacon 0.
- The acquisition dump is a LiME image of non-zero physical ranges acquired inside the disposable fork (not a full RAM image; the point is primary evidence).
- Volatility 3 / YARA ran on the boxd host, not a separate isolated analyst OCI machine.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

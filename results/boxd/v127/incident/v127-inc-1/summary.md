# Twin incident case `dvwa-beacon-1798626113` — dvwa-beacon

- Generated: 2026-12-30T10:27:01Z  ·  Host: twin-a  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_c9fb3513d45977bb16d6` | pause 4 ms, point ready 1694 ms, marker `TWINPROV_f4666315689c13e76fd5ad22ac4384c5` (readback true), marker occurrences in dump 6 (other 0), held guard checked=true |
| fork (acquisition) | `mch_d9a7a42011f8596ab7cd` on `twin-acq-iso-1798626113` eth0=none | start 113 ms, address 10.64.0.4, disk copies {"boot":"dsk_8006146bdcf30c8b0ad0","seed":"dsk_a2a95208904de69f5340"}, guest ready 1388 ms, isolation checks {"dns_example_com":"FAIL","gateway":"10.64.0.1","gateway_ping":"FAIL","gateway_tcp_22":"FAIL","gateway_tcp_443":"FAIL","gateway_tcp_80":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"} |
| acquire | twin-memcap 1.0.0 | dump 2143334496 B sha256 `c808038e8c757a1a971c5b72a649dea72e937d9966fa636f197a72571d88cae6` (in==out true), wall 39956 ms, copy-out 9218 ms, coverage `every_byte_of_system_ram_including_zero_pages` (ok=true, sha `a1b96438e744d885fd6322331d87224546b9b558a11668286229328f177a1291`, omitted 0), marker occurrences 6 (other 0), provenance_ok=true |
| analyze | Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 | wall 72698 ms, peak RSS 2114080 KiB, banner=true, pslist rows 108, bash rows 8, sockstat rows 231, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 79, YARA-X rule hits 1 / string hits 79, agreement=true, ground_truth_match=true |
| replay | differential 1/1 runs | R1 attempts 2 / answered 0; R2 attempts 5 / answered 8; R1b attempts 6 / answered 7; conntrack `flush` (exit codes 0); attempt_log_sha256 `965e0f4ddf55c626d872bdfae8499a44797eac708de1ab892a13d87ee6fd12ba` |
| contain | flip 5 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13437, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; cold-boot proof: boot_kind cold, point_id null, memory_backing fresh_anonymous, marker occurrences 0 (zero true), probe `pid=none bin=no cron=no app=200`, YARA 4.6.0 0 hits / YARA-X 1.25.0 0 hits, Vol3 pslist beacon 0, hash match true, proof_ok true; warm reboot diagnostic only, not a pass gate |

## Ledger

- Entries: 8  ·  checkpoint tree_size 8  ·  head `01e6263df3975e5e2a22f26cb3d18efecf08564134e8f01ae69c4b158d781463`  ·  Merkle root `637b40a9367823ccb3e2501eebd18bea4e1793695cda2c8b399ac9736df408f8`
- Offline verify (pinned pubkey `0586b6d367e6cd30f0622b800f8e74cb0e6875d7d1a565ec7fdd699c61cc4c2d`, key fp `541bb4d7f8ba8b8a`): ok=true anchored=true externally_anchored=true exit=0
- RFC 3161 anchor: gen_time `2026-12-30T10:27:01Z` · TSA `C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37` · policy `1.3.6.1.4.1.6449.2.1.1` · token sha256 `e230552b8e7764848fcaa330515f8afc0b63fa5ea64d2bd191be546f06a435f2` (6636 B) · pinned root sha256 `e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2` · manifest_checked=true
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a fresh dedicated network is the isolation, and `twin contain --isolate` unplugs `eth0` for full network isolation while the machine keeps running (N=20 on twin-a OCI).
- The remediation gate is the cold-boot clean-memory proof: the patched disk is booted as a cold twin without a point on a fresh network (fresh anonymous memory); YARA 4.6.0 and YARA-X 1.25.0 both find 0 hits, Vol3 pslist finds beacon 0, the planted marker is absent, hash matches and boot_id changed. Warm reboot is an opt-in diagnostic only: freed-page/slab copies of the beacon protocol line can survive a warm reboot (residual 0-1 rule hit observed).
- The default acquisition dump is `twin-memcap` full-zero: every byte of every System RAM range including zero pages (2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes on OCI), with a coverage manifest and `coverage_sha256` in the ledger; AVML 0.22.0 is used for cold-boot proof dumps (elides all-zero 16 MiB blocks). The dump is a fork-acquired replica; the point is primary evidence.
- Volatility 3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 ran on the boxd host, not a separate isolated analyst OCI machine; both YARA engines must agree.
- The signed checkpoint is externally timestamped via RFC 3161 with pinned TSA roots (fail closed if no pinned TSA answers); the ledger is tamper-evident, not tamper-proof, and no HSM/admissibility/ISO 27037 claim is made.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

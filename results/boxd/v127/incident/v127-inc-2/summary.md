# Twin incident case `dvwa-beacon-1798633801` — dvwa-beacon

- Generated: 2026-12-30T12:35:57Z  ·  Host: twin-a  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_d24520886fd72f6caf00` | pause 7 ms, point ready 88 ms, marker `TWINPROV_0119ebfb4b1b10de2be08e9e2820a1a8` (readback true), marker occurrences in dump 4 (other 0), held guard checked=true |
| fork (acquisition) | `mch_47d095c1e22ccbf71614` on `twin-acq-iso-1798633801` eth0=none | start 184 ms, address 10.64.0.4, disk copies {"boot":"dsk_38d4a91183e84ed14a54","seed":"dsk_d3aaab6766c543ecefa8"}, guest ready 1494 ms, isolation checks {"dns_example_com":"FAIL","gateway":"10.64.0.1","gateway_ping":"FAIL","gateway_tcp_22":"FAIL","gateway_tcp_443":"FAIL","gateway_tcp_80":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"} |
| acquire | twin-memcap 1.0.0 | dump 2143334496 B sha256 `3b5817bc9cc54abe903439b283074a8b013b158ccb442383211508e82459424e` (in==out true), wall 39512 ms, copy-out 9749 ms, coverage `every_byte_of_system_ram_including_zero_pages` (ok=true, sha `b307fedbf9a88d4a0ef51b1043dc2b44dad6d25f50aabb92e005f9abf2d30ec0`, omitted 0), marker occurrences 4 (other 0), provenance_ok=true |
| analyze | Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 | wall 80001 ms, peak RSS 2115744 KiB, banner=true, pslist rows 160, bash rows 8, sockstat rows 233, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 7716, YARA-X rule hits 1 / string hits 7716, agreement=true, ground_truth_match=true |
| replay | differential 2/2 runs | R1 attempts 6 / answered 0; R2 attempts 12 / answered 14; R1b attempts 10 / answered 12; conntrack `flush` (exit codes 0,0); attempt_log_sha256 `9590185004e4a23c6db46d67db2179bad8c67510e864088b36d15cc112ada185` |
| contain | flip 5 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13437, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; cold-boot proof: boot_kind cold, point_id null, memory_backing fresh_anonymous, marker occurrences 0 (zero true), probe `pid=none bin=no cron=no app=200`, YARA 4.6.0 0 hits / YARA-X 1.25.0 0 hits, Vol3 pslist beacon 0, hash match true, proof_ok true; warm reboot diagnostic only, not a pass gate |

## Ledger

- Entries: 8  ·  checkpoint tree_size 8  ·  head `2beb45441d52022cb6ad17350f67b81e2df4b2b5d67d74c59fa1588c833bee8b`  ·  Merkle root `001f391e3d689847e10618f815012dc4fec92e7e37684c5320c73a0279bc2d7f`
- Offline verify (pinned pubkey `71dc6ebb118595ce217ecfe3d04167059dcf8e4642b891e558b81e9398231455`, key fp `55c4ec94e6128ac6`): ok=true anchored=true externally_anchored=true exit=0
- RFC 3161 anchor: gen_time `2026-12-30T12:35:57Z` · TSA `C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37` · policy `1.3.6.1.4.1.6449.2.1.1` · token sha256 `cb1a65cf9b306868eaed3c96b20c90eadb9f6aac658fa714fae84ce061d96845` (6635 B) · pinned root sha256 `e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2` · manifest_checked=true
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a fresh dedicated network is the isolation, and `twin contain --isolate` unplugs `eth0` for full network isolation while the machine keeps running (N=20 on twin-a OCI).
- The remediation gate is the cold-boot clean-memory proof: the patched disk is booted as a cold twin without a point on a fresh network (fresh anonymous memory); YARA 4.6.0 and YARA-X 1.25.0 both find 0 hits, Vol3 pslist finds beacon 0, the planted marker is absent, hash matches and boot_id changed. Warm reboot is an opt-in diagnostic only: freed-page/slab copies of the beacon protocol line can survive a warm reboot (residual 0-1 rule hit observed).
- The default acquisition dump is `twin-memcap` full-zero: every byte of every System RAM range including zero pages (2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes on OCI), with a coverage manifest and `coverage_sha256` in the ledger; AVML 0.22.0 is used for cold-boot proof dumps (elides all-zero 16 MiB blocks). The dump is a fork-acquired replica; the point is primary evidence.
- Volatility 3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 ran on the boxd host, not a separate isolated analyst OCI machine; both YARA engines must agree.
- The signed checkpoint is externally timestamped via RFC 3161 with pinned TSA roots (fail closed if no pinned TSA answers); the ledger is tamper-evident, not tamper-proof, and no HSM/admissibility/ISO 27037 claim is made.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

# Twin incident case `dvwa-beacon-1798619110` — dvwa-beacon

- Generated: 2026-12-30T08:30:58Z  ·  Host: twin-b  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_6e9ac79cf92bcf0e35df` | pause 6 ms, point ready 91 ms, marker `TWINPROV_d4feb1dbe6be23b23413d57bc6556d30` (readback true), marker occurrences in dump 4 (other 0), held guard checked=true |
| fork (acquisition) | `mch_f9c1ca525bf596d34cab` on `twin-acq-iso-1798619110` eth0=none | start 219 ms, address 10.64.0.4, disk copies {"boot":"dsk_22b0973da6171a638f0a","seed":"dsk_1214fcabdcb517a125a7"}, guest ready 1429 ms, isolation checks {"dns_example_com":"FAIL","gateway":"10.64.0.1","gateway_ping":"FAIL","gateway_tcp_22":"FAIL","gateway_tcp_443":"FAIL","gateway_tcp_80":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"} |
| acquire | twin-memcap 1.0.0 | dump 2143334496 B sha256 `a3abaeead2fd33841568b511f6bbfcd05f16ed5182340068bb2d36380c2e2a8f` (in==out true), wall 46463 ms, copy-out 12937 ms, coverage `every_byte_of_system_ram_including_zero_pages` (ok=true, sha `ac48c2f385f50a333b1dcfccec988a1445abf370c2fe80daa5c8d5c404a2642a`, omitted 0), marker occurrences 4 (other 0), provenance_ok=true |
| analyze | Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 | wall 72185 ms, peak RSS 2116072 KiB, banner=true, pslist rows 112, bash rows 8, sockstat rows 231, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 10623, YARA-X rule hits 1 / string hits 10623, agreement=true, ground_truth_match=true |
| replay | differential 2/2 runs | R1 attempts 5 / answered 0; R2 attempts 10 / answered 16; R1b attempts 12 / answered 14; conntrack `flush` (exit codes 1,1); attempt_log_sha256 `57296c9edc67573c0ad0fee3ae024afbed673d522c96e5b759c4fc0595b374d5` |
| contain | flip 5 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13461, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; cold-boot proof: boot_kind cold, point_id null, memory_backing fresh_anonymous, marker occurrences 0 (zero true), probe `pid=none bin=no cron=no app=200`, YARA 4.6.0 0 hits / YARA-X 1.25.0 0 hits, Vol3 pslist beacon 0, hash match true, proof_ok true; warm reboot diagnostic only, not a pass gate |

## Ledger

- Entries: 8  ·  checkpoint tree_size 8  ·  head `f929c25f27128116c351b1d64533d3e8a2d5fda75395b58bb7f93ad611ebf037`  ·  Merkle root `c8583f22bc7c34f90f3b47510547b24db4173b47e3e98a54e47c869657bebaec`
- Offline verify (pinned pubkey `8a5cc4aba014111bd686392988e8dca86b550ce06b96db652c532254b84ea78b`, key fp `723f6586daef3e4f`): ok=true anchored=true externally_anchored=true exit=0
- RFC 3161 anchor: gen_time `2026-12-30T08:30:58Z` · TSA `C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37` · policy `1.3.6.1.4.1.6449.2.1.1` · token sha256 `8dc09c9e9d37b74a8290c1078a4e59d1bcb4bce5d7b7ac5deedd64f92036c1b0` (6636 B) · pinned root sha256 `e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2` · manifest_checked=true
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a fresh dedicated network is the isolation, and `twin contain --isolate` unplugs `eth0` for full network isolation while the machine keeps running (N=20 on twin-a OCI).
- The remediation gate is the cold-boot clean-memory proof: the patched disk is booted as a cold twin without a point on a fresh network (fresh anonymous memory); YARA 4.6.0 and YARA-X 1.25.0 both find 0 hits, Vol3 pslist finds beacon 0, the planted marker is absent, hash matches and boot_id changed. Warm reboot is an opt-in diagnostic only: freed-page/slab copies of the beacon protocol line can survive a warm reboot (residual 0-1 rule hit observed).
- The default acquisition dump is `twin-memcap` full-zero: every byte of every System RAM range including zero pages (2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes on OCI), with a coverage manifest and `coverage_sha256` in the ledger; AVML 0.22.0 is used for cold-boot proof dumps (elides all-zero 16 MiB blocks). The dump is a fork-acquired replica; the point is primary evidence.
- Volatility 3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 ran on the boxd host, not a separate isolated analyst OCI machine; both YARA engines must agree.
- The signed checkpoint is externally timestamped via RFC 3161 with pinned TSA roots (fail closed if no pinned TSA answers); the ledger is tamper-evident, not tamper-proof, and no HSM/admissibility/ISO 27037 claim is made.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

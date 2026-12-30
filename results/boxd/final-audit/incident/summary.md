# Twin incident case `dvwa-beacon-1798646729` — dvwa-beacon

- Generated: 2026-12-30T16:11:08Z  ·  Host: twin-b  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_b60c4e279762ed95c322` | pause 5 ms, point ready 1644 ms, marker `TWINPROV_6a8ef20d5770754f3377522ab8f41257` (readback true), marker occurrences in dump 7 (other 0), pre marker sha `f3629a1d8e48e1fd26924fcac99c9ebcc525f17d8c2d2fa1cd97e7309753feef`, post marker sha `05970c7491497d47ee6db38dd9a5e7a33bf69c3bd0f636bc9e30e5543fdd5991` written 2026-12-30T16:05:33Z (pre ok true, post absent true, point-in-time true), boot_id `37df296e-d4da-4b80-a2ea-e15d04a9242d` uptime 114 s, held guard checked=true |
| point-proof | point `pnt_b60c4e279762ed95c322` fork `mch_a296da0cd2e6102f97f9` | memory_resumed=true, marker present true (file true, process true), boot_id `37df296e-d4da-4b80-a2ea-e15d04a9242d` matches=true, uptime 129 s ok=true, cold_fallback=false, cold_fallback_authorized=false, fork 144 ms, teardown fork/disk/net true/true/true |
| fork (acquisition) | `mch_f8c9fa86f99c56e069d4` on `twin-acq-iso-1798646729` eth0=none | start 104 ms, address 10.64.0.4, disk copies {"boot":"dsk_ca93555612bf21e7a105","seed":"dsk_502090570522f0465c51"}, guest ready 1516 ms, isolation checks {"dns_example_com":"FAIL","gateway":"10.64.0.1","gateway_ping":"FAIL","gateway_tcp_22":"FAIL","gateway_tcp_443":"FAIL","gateway_tcp_80":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"}, branch_token_unique=true (original checked=true, siblings checked 0, token leaked []) |
| acquire | twin-memcap 1.0.0 | dump 2143334496 B sha256 `a996a63b3bd9133d5c116e44408c3900c6eb592cdb0c13b81d6f444eb85aa7f3` (in==out true), wall 41204 ms, copy-out 9158 ms, coverage `every_byte_of_system_ram_including_zero_pages` (ok=true, sha `d506c5c4de732c8a60a56ce7103b24448a88807913faa933f115dbf720ce9dc3`, omitted 0), marker occurrences 7 (other 0), provenance_ok=true, pre_marker_ok=true, post_marker_absent=true, point_in_time_ok=true |
| analyze | Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 | wall 74540 ms, peak RSS 2114148 KiB, banner=true, pslist rows 109, bash rows 8, sockstat rows 233, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 70, YARA-X rule hits 1 / string hits 70, agreement=true, ground_truth_match=true |
| replay | differential 1/1 runs | R1 attempts 2 / answered 0; R2 attempts 6 / answered 8; R1b attempts 5 / answered 7; conntrack `flush` (exit codes 0); attempt_log_sha256 `748dc2bfb64aeecf2760f00b0d85d628d3d2f8b212ef4ac6bb58b972ac94ef42` |
| contain | flip 4 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13433, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; cold-boot proof: boot_kind cold, point_id null, memory_backing fresh_anonymous, marker occurrences 0 (zero true), probe `pid=none bin=no cron=no app=200`, YARA 4.6.0 0 hits / YARA-X 1.25.0 0 hits, Vol3 pslist beacon 0, hash match true, proof_ok true; warm reboot diagnostic only, not a pass gate |

## Ledger

- Entries: 9  ·  checkpoint tree_size 9  ·  head `9c192e607ccb95fdc0c1b1941357026c7690f9f8bed117c5a64051f82d57fa2b`  ·  Merkle root `a87e3342cfd07e83a61a370d2b9748cf6732bc57d4615d4a6b18936818c23172`
- Offline verify (pinned pubkey `32ddb5575b7077cff8557b5007f5b724ee652126d1c0cfd5cc238204bc32e252`, key fp `f3ee59f0d7b55aae`): ok=true anchored=true externally_anchored=true exit=0
- RFC 3161 anchor: gen_time `2026-12-30T16:11:07Z` · TSA `C=GB, ST=Greater London, O=Sectigo Limited, CN=Sectigo Public Time Stamping Signer R37` · policy `1.3.6.1.4.1.6449.2.1.1` · token sha256 `91fcbddcce59067a7f1909bcc3e188e0be77def449afd16c255ea7070edd72af` (6636 B) · pinned root sha256 `e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2` · manifest_checked=true
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a fresh dedicated network is the isolation, and `twin contain --isolate` unplugs `eth0` for full network isolation while the machine keeps running (N=20 on twin-a OCI).
- The remediation gate is the cold-boot clean-memory proof: the patched disk is booted as a cold twin without a point on a fresh network (fresh anonymous memory); YARA 4.6.0 and YARA-X 1.25.0 both find 0 hits, Vol3 pslist finds beacon 0, the planted marker is absent, hash matches and boot_id changed. Warm reboot is an opt-in diagnostic only: freed-page/slab copies of the beacon protocol line can survive a warm reboot (residual 0-1 rule hit observed).
- The default acquisition dump is `twin-memcap` full-zero: every byte of every System RAM range including zero pages (2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes on OCI), with a coverage manifest and `coverage_sha256` in the ledger; AVML 0.22.0 is used for cold-boot proof dumps (elides all-zero 16 MiB blocks). The dump is a fork-acquired replica; the point is primary evidence.
- Volatility 3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 ran on the boxd host, not a separate isolated analyst OCI machine; both YARA engines must agree.
- The signed checkpoint is externally timestamped via RFC 3161 with pinned TSA roots (fail closed if no pinned TSA answers); the ledger is tamper-evident, not tamper-proof, and no HSM/admissibility/ISO 27037 claim is made.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

# Twin incident case `dvwa-beacon-1798647672` — dvwa-beacon

- Generated: 2026-12-30T16:26:45Z  ·  Host: twin-b  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_33974f4e3d2cb48b1342` | pause 5 ms, point ready 117 ms, marker `TWINPROV_60bfdb3bde4b29debe7814775d758f0c` (readback true), marker occurrences in dump 7 (other 0), pre marker sha `6389ba9927bc580c6d3bbb2c3d2311b3d114d67dfed5a472bb53827ab046b8fa`, post marker sha `40491415f55c74046a1e418447cfd4b4777c788d95d3d1488ec8de4b693dadc6` written 2026-12-30T16:21:14Z (pre ok true, post absent true, point-in-time true), boot_id `37df296e-d4da-4b80-a2ea-e15d04a9242d` uptime 1057 s, held guard checked=true |
| point-proof | point `pnt_33974f4e3d2cb48b1342` fork `mch_83ac5ca7b80445331ec8` | memory_resumed=true, marker present true (file true, process true), boot_id `37df296e-d4da-4b80-a2ea-e15d04a9242d` matches=true, uptime 1072 s ok=true, cold_fallback=false, cold_fallback_authorized=false, fork 139 ms, teardown fork/disk/net true/true/true |
| fork (acquisition) | `mch_60d31d65631d7c64e3e9` on `twin-acq-iso-1798647672` eth0=none | start 122 ms, address 10.64.0.4, disk copies {"boot":"dsk_0af7481547b2d9e40ccb","seed":"dsk_e4772c4099ca3b0453be"}, guest ready 1422 ms, isolation checks {"dns_example_com":"FAIL","gateway":"10.64.0.1","gateway_ping":"FAIL","gateway_tcp_22":"FAIL","gateway_tcp_443":"FAIL","gateway_tcp_80":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"}, branch_token_unique=true (original checked=true, siblings checked 0, token leaked []) |
| acquire | twin-memcap 1.0.0 | dump 2143334496 B sha256 `1ae94183da74b3fcaf2f57e1526dc269a084418e77b009e8346a77fd00ceabad` (in==out true), wall 40932 ms, copy-out 9798 ms, coverage `every_byte_of_system_ram_including_zero_pages` (ok=true, sha `9321df78579bb5715ee6fb763fade102c455495463dd6a695c33f37dc72fbc5c`, omitted 0), marker occurrences 7 (other 0), provenance_ok=true, pre_marker_ok=true, post_marker_absent=true, point_in_time_ok=true |
| analyze | Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 | wall 75312 ms, peak RSS 2114408 KiB, banner=true, pslist rows 105, bash rows 8, sockstat rows 233, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 1808, YARA-X rule hits 1 / string hits 1808, agreement=true, ground_truth_match=true |
| replay | differential 1/1 runs | R1 attempts 2 / answered 0; R2 attempts 6 / answered 8; R1b attempts 6 / answered 7; conntrack `flush` (exit codes 0); attempt_log_sha256 `94b87e5415ed4f498e30a121efd568441a8d7be415b32f21c8745e1b49a117a6` |
| contain | flip 4 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13433, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; cold-boot proof: boot_kind cold, point_id null, memory_backing fresh_anonymous, marker occurrences 0 (zero true), probe `pid=none bin=no cron=no app=200`, YARA 4.6.0 0 hits / YARA-X 1.25.0 0 hits, Vol3 pslist beacon 0, hash match true, proof_ok true; warm reboot diagnostic only, not a pass gate |

## Ledger

- Entries: 9  ·  checkpoint tree_size 9  ·  head `755333affc0bce6b1f68b4dbde48ce522650039af58a8776a659a7c8f2d850fa`  ·  Merkle root `55c07068e772ceddbdefea66f7d6a5b1cddaccbd903c28d7a6046d97527bf5c9`
- Offline verify (pinned pubkey `d3649bf7f1761f197e58e321d09d85322c804420954e052ab237c400e1a1bf09`, key fp `b2ed9208bac36d6b`): ok=true anchored=true externally_anchored=true exit=0
- RFC 3161 anchor: gen_time `2026-12-30T16:26:45Z` · TSA `C=GB, ST=Greater London, O=Sectigo Limited, CN=Sectigo Public Time Stamping Signer R37` · policy `1.3.6.1.4.1.6449.2.1.1` · token sha256 `6cbd7f72e4f573ecb8483ccaae6ddb4a4f1f5ad07b30a8eda816cbea69a6666e` (6636 B) · pinned root sha256 `e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2` · manifest_checked=true
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a fresh dedicated network is the isolation, and `twin contain --isolate` unplugs `eth0` for full network isolation while the machine keeps running (N=20 on twin-a OCI).
- The remediation gate is the cold-boot clean-memory proof: the patched disk is booted as a cold twin without a point on a fresh network (fresh anonymous memory); YARA 4.6.0 and YARA-X 1.25.0 both find 0 hits, Vol3 pslist finds beacon 0, the planted marker is absent, hash matches and boot_id changed. Warm reboot is an opt-in diagnostic only: freed-page/slab copies of the beacon protocol line can survive a warm reboot (residual 0-1 rule hit observed).
- The default acquisition dump is `twin-memcap` full-zero: every byte of every System RAM range including zero pages (2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes on OCI), with a coverage manifest and `coverage_sha256` in the ledger; AVML 0.22.0 is used for cold-boot proof dumps (elides all-zero 16 MiB blocks). The dump is a fork-acquired replica; the point is primary evidence.
- Volatility 3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 ran on the boxd host, not a separate isolated analyst OCI machine; both YARA engines must agree.
- The signed checkpoint is externally timestamped via RFC 3161 with pinned TSA roots (fail closed if no pinned TSA answers); the ledger is tamper-evident, not tamper-proof, and no HSM/admissibility/ISO 27037 claim is made.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

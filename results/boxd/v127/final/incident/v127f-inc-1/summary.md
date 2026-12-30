# Twin incident case `dvwa-beacon-1798640950` — dvwa-beacon

- Generated: 2026-12-30T14:35:06Z  ·  Host: twin-a  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_b862d68a043ea5e89531` | pause 5 ms, point ready 119 ms, marker `TWINPROV_aa3d61df79e2255d6325161054d67466` (readback true), marker occurrences in dump 5 (other 0), pre marker sha `5834e193108cc4522b84fe93875e058da25b606442430d2578fab5d553f44fd4`, post marker sha `86975556e45c2cc091132386f1e0ea293aa35d226a9e142b9245620f21cd6ba7` written 2026-12-30T14:29:12Z (pre ok true, post absent true, point-in-time true), boot_id `b5635b35-eeb9-4e86-921c-5e3f561ede95` uptime 14949 s, held guard checked=true |
| point-proof | point `pnt_b862d68a043ea5e89531` fork `mch_c8764a8ee4bc1ce85ef6` | memory_resumed=true, marker present true (file true, process true), boot_id `b5635b35-eeb9-4e86-921c-5e3f561ede95` matches=true, uptime 14964 s ok=true, cold_fallback=false, cold_fallback_authorized=false, fork 170 ms, teardown fork/disk/net true/true/true |
| fork (acquisition) | `mch_63006abc17b4b94a58e3` on `twin-acq-iso-1798640950` eth0=none | start 185 ms, address 10.64.0.4, disk copies {"boot":"dsk_020d83ea0e581225dd1c","seed":"dsk_aee8830cea72e5b25808"}, guest ready 1424 ms, isolation checks {"dns_example_com":"FAIL","gateway":"10.64.0.1","gateway_ping":"FAIL","gateway_tcp_22":"FAIL","gateway_tcp_443":"FAIL","gateway_tcp_80":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"}, branch_token_unique=true (original checked=true, siblings checked 0, token leaked []) |
| acquire | twin-memcap 1.0.0 | dump 2143334496 B sha256 `64e69dce4a3beb6aff64f691153a9cf7c53b6d7016c7284ecf96e4674c164445` (in==out true), wall 41609 ms, copy-out 9335 ms, coverage `every_byte_of_system_ram_including_zero_pages` (ok=true, sha `88c9bf61076ab5b1a0b968d436f00206ed151ffe12faeca389749f6e9e78e9bc`, omitted 0), marker occurrences 5 (other 0), provenance_ok=true, pre_marker_ok=true, post_marker_absent=true, point_in_time_ok=true |
| analyze | Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 | wall 86703 ms, peak RSS 2117156 KiB, banner=true, pslist rows 163, bash rows 8, sockstat rows 233, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 16247, YARA-X rule hits 1 / string hits 16247, agreement=true, ground_truth_match=true |
| replay | differential 1/1 runs | R1 attempts 3 / answered 0; R2 attempts 6 / answered 7; R1b attempts 5 / answered 6; conntrack `flush` (exit codes 0); attempt_log_sha256 `e6b6bf398ec3dde99cf31f66fcb64ab54add68c503a7da9b6c00cf8fbb911556` |
| contain | flip 6 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13437, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; cold-boot proof: boot_kind cold, point_id null, memory_backing fresh_anonymous, marker occurrences 0 (zero true), probe `pid=none bin=no cron=no app=200`, YARA 4.6.0 0 hits / YARA-X 1.25.0 0 hits, Vol3 pslist beacon 0, hash match true, proof_ok true; warm reboot diagnostic only, not a pass gate |

## Ledger

- Entries: 9  ·  checkpoint tree_size 9  ·  head `5c7167ada4f60eb2f4735a464304a4cbbf866815b59eb388b6d6964725af4911`  ·  Merkle root `a918cdf6c0f96507b2190faec0055bc66a3a79c08575ae964d20527c94181bab`
- Offline verify (pinned pubkey `57b2179b08385e7c8b32c45eb2b1864ca5198b7e881ab24a00999e18df6377c2`, key fp `6e547c31daa54d79`): ok=true anchored=true externally_anchored=true exit=0
- RFC 3161 anchor: gen_time `2026-12-30T14:35:06Z` · TSA `C=GB, ST=Greater London, O=Sectigo Limited, CN=Sectigo Public Time Stamping Signer R37` · policy `1.3.6.1.4.1.6449.2.1.1` · token sha256 `f3e0e457fd08e7e900b7764decdbafbcf0246a859676dc2838874df0f13c09ce` (6636 B) · pinned root sha256 `e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2` · manifest_checked=true
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a fresh dedicated network is the isolation, and `twin contain --isolate` unplugs `eth0` for full network isolation while the machine keeps running (N=20 on twin-a OCI).
- The remediation gate is the cold-boot clean-memory proof: the patched disk is booted as a cold twin without a point on a fresh network (fresh anonymous memory); YARA 4.6.0 and YARA-X 1.25.0 both find 0 hits, Vol3 pslist finds beacon 0, the planted marker is absent, hash matches and boot_id changed. Warm reboot is an opt-in diagnostic only: freed-page/slab copies of the beacon protocol line can survive a warm reboot (residual 0-1 rule hit observed).
- The default acquisition dump is `twin-memcap` full-zero: every byte of every System RAM range including zero pages (2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes on OCI), with a coverage manifest and `coverage_sha256` in the ledger; AVML 0.22.0 is used for cold-boot proof dumps (elides all-zero 16 MiB blocks). The dump is a fork-acquired replica; the point is primary evidence.
- Volatility 3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 ran on the boxd host, not a separate isolated analyst OCI machine; both YARA engines must agree.
- The signed checkpoint is externally timestamped via RFC 3161 with pinned TSA roots (fail closed if no pinned TSA answers); the ledger is tamper-evident, not tamper-proof, and no HSM/admissibility/ISO 27037 claim is made.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

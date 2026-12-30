# Twin incident case `dvwa-beacon-1798618788` — dvwa-beacon

- Generated: 2026-12-30T08:25:09Z  ·  Host: twin-b  ·  Verdict: **PASS**
- Scenario: controlled scenario on EFI Debian 13 victim — benign beacon, mock C2, DVWA, never real malware
- Victim: p1-victim (10.64.0.3)  ·  Mock C2: p1-c2 (10.64.0.2)  ·  Guest transport: ssh

## Stages

| Stage | Result | Key measured values |
|---|---|---|
| capture | point `pnt_14485c23359929fdf774` | pause 4 ms, point ready 100 ms, marker `TWINPROV_9e098efff899287c240728fab6d3e1d9` (readback true), marker occurrences in dump 4 (other 0), held guard checked=true |
| fork (acquisition) | `mch_e661f9087b858099fbd1` on `twin-acq-iso-1798618788` eth0=none | start 251 ms, address 10.64.0.4, disk copies {"boot":"dsk_9a169659cc537c428a7d","seed":"dsk_feba61defb23c0508bc4"}, guest ready 1463 ms, isolation checks {"dns_example_com":"FAIL","gateway":"10.64.0.1","gateway_ping":"FAIL","gateway_tcp_22":"FAIL","gateway_tcp_443":"FAIL","gateway_tcp_80":"FAIL","local_service":"OK HTTP/1.1 200 OK","peer_10.64.0.2:4444":"FAIL","tcp_1.1.1.1:443":"FAIL","tcp_1.1.1.1:80":"FAIL"} |
| acquire | twin-memcap 1.0.0 | dump 2143334496 B sha256 `51517f21a6d784088edf707e160e3246b9787ec8f7f70fe9b0803751cb7fff01` (in==out true), wall 45827 ms, copy-out 10263 ms, coverage `every_byte_of_system_ram_including_zero_pages` (ok=true, sha `5170461f8b8b8fc2a8fdc27e44c92302f165f399a6a6060e5cab663e1aace52c`, omitted 0), marker occurrences 4 (other 0), provenance_ok=true |
| analyze | Vol3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 | wall 71025 ms, peak RSS 2115944 KiB, banner=true, pslist rows 111, bash rows 8, sockstat rows 231, malfind rows 0 (expected empty), YARA rule hits 1 / string hits 10816, YARA-X rule hits 1 / string hits 10816, agreement=true, ground_truth_match=true |
| replay | differential 1/1 runs | R1 attempts 3 / answered 0; R2 attempts 6 / answered 7; R1b attempts 5 / answered 6; conntrack `flush` (exit codes 1); attempt_log_sha256 `10610ad5350bcaebe030a188e6d506387fe0af8f30a415e353f8334218fda88e` |
| contain | flip 8 ms → egress `none` | curl `blocked_timeout`, DNS `nxdomain`, local HTTP 200, same-network peer reachable true, original running true, beacon pid 13461, egress restored true; **egress none is outbound-internet only — NOT lateral isolation** |
| remediate | patched `beacon_absent_app_200` / unpatched `beacon_present_app_200` | probe differential true, original untouched true, rollback true, patch sha `996fb589f2bdf63aa75b66c022db16ff2f69114a38a01dafbf3924347b63c8f4`; cold-boot proof: boot_kind cold, point_id null, memory_backing fresh_anonymous, marker occurrences 0 (zero true), probe `pid=none bin=no cron=no app=200`, YARA 4.6.0 0 hits / YARA-X 1.25.0 0 hits, Vol3 pslist beacon 0, hash match true, proof_ok true; warm reboot diagnostic only, not a pass gate |

## Ledger

- Entries: 8  ·  checkpoint tree_size 8  ·  head `e4e6fdbac30bd55b679d0ed2bcdd866833421afc53c8713ac536cf50e26e4383`  ·  Merkle root `a1fdc87224aa8546649db135705d7c1126717baa8765b8e15bfba89bf0e18ea5`
- Offline verify (pinned pubkey `f352be966b367945a004cf80bf687b8f519c7095b6e803f988c85bb70f2e51ac`, key fp `9c9b786f1f584d45`): ok=true anchored=true externally_anchored=true exit=0
- RFC 3161 anchor: gen_time `2026-12-30T08:25:08Z` · TSA `C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37` · policy `1.3.6.1.4.1.6449.2.1.1` · token sha256 `e8dee3241c494ffc60ac3c4169db5c06c1acc3b0601f66bb64a2ba86b72870f9` (6635 B) · pinned root sha256 `e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2` · manifest_checked=true
- Tamper at line 2: detected=true (payload_hash_mismatch)
- Tail truncation: detected=true (tail_truncation)

## Honest caveats

- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a fresh dedicated network is the isolation, and `twin contain --isolate` unplugs `eth0` for full network isolation while the machine keeps running (N=20 on twin-a OCI).
- The remediation gate is the cold-boot clean-memory proof: the patched disk is booted as a cold twin without a point on a fresh network (fresh anonymous memory); YARA 4.6.0 and YARA-X 1.25.0 both find 0 hits, Vol3 pslist finds beacon 0, the planted marker is absent, hash matches and boot_id changed. Warm reboot is an opt-in diagnostic only: freed-page/slab copies of the beacon protocol line can survive a warm reboot (residual 0-1 rule hit observed).
- The default acquisition dump is `twin-memcap` full-zero: every byte of every System RAM range including zero pages (2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes on OCI), with a coverage manifest and `coverage_sha256` in the ledger; AVML 0.22.0 is used for cold-boot proof dumps (elides all-zero 16 MiB blocks). The dump is a fork-acquired replica; the point is primary evidence.
- Volatility 3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 ran on the boxd host, not a separate isolated analyst OCI machine; both YARA engines must agree.
- The signed checkpoint is externally timestamped via RFC 3161 with pinned TSA roots (fail closed if no pinned TSA answers); the ledger is tamper-evident, not tamper-proof, and no HSM/admissibility/ISO 27037 claim is made.
- The controlled scenario uses a benign beacon and a local mock C2; never real malware.

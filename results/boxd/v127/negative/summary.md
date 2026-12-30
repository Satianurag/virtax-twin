# Item H — fail-closed negative cases (fresh v0.1.27 EFI lab)

| Case | Description | rc | checks | verdict |
|---|---|---:|---:|---|
| case-1 | desc: unknown scenario profile fails closed before any case/ledger/point | 1 | 6 | PASS |
| case-2a | desc: missing scenario file | 1 | 4 | PASS |
| case-2b | desc: malformed scenario JSON | 1 | 4 | PASS |
| case-2c | desc: profile missing victim.name | 1 | 4 | PASS |
| case-2d | desc: profile missing mock_c2.name | 1 | 4 | PASS |
| case-3a | desc: victim nonexistent-victim fails preflight before case/ledger/point | 1 | 6 | PASS |
| case-3b | desc: victim p1-c2 (non-scenario machine) fails preflight before case/ledger/point | 1 | 5 | PASS |
| case-4a | desc: analyze --path bogus rejected (usage) | 2 | 4 | PASS |
| case-4b | desc: analyze --path oci without vol5.py fails closed | 2 | 4 | PASS |
| case-4c | desc: EFI dump with wrong OCI banner expectation fails (banner_match=false, ground_truth_match=false) | 1 | 3 | PASS |
| case-4d | desc: EFI dump forced through --path oci fails banner/ground-truth check | 1 | 3 | PASS |
| case-5a | desc: acquire --tool bogus rejected (usage) | 2 | 4 | PASS |
| case-5b | desc: fork egress eth0=all without --allow-non-none refused | 2 | 3 | PASS |
| case-5c | desc: fork onto existing non-empty network by name without --reuse-network fails closed | 1 | 3 | PASS |
| case-5d | desc: fork onto existing non-empty network id without --reuse-network fails closed | 1 | 3 | PASS |
| case-6a | desc: marker-check refuses cold-boot dump with wrong token (exit 5) | 5 | 3 | PASS |
| case-6b | desc: marker-check accepts the target machine dump and token (positive control) | 0 | 3 | PASS |
| case-7a | desc: EFI capture --transport vx fails closed (guard, exit 6) | 6 | 3 | PASS |
| case-7b | desc: EFI capture --transport ssh with missing key fails closed (guard, exit 6) | 6 | 3 | PASS |

- case-7c (OCI guest + --transport ssh): NOT APPLICABLE in the fresh EFI lab; no OCI guest exists. EFI transport mismatch is covered by case-7a (EFI + --transport vx, exit 6) and case-7b (EFI + --transport ssh missing key, exit 6).

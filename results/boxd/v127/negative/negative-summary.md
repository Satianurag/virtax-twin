# Item H negative cases (twin-a, v0.1.27)

## case-1
- desc: unknown scenario profile fails closed before any case/ledger/point
- rc: 1
- rc_check: OK want=1 got=1
- pattern_check: OK /scenario profile "no-such-profile" not found/
- pattern_check: OK /profiles: dvwa-beacon/
- absent_check: OK /tmp/v127-neg-1 absent
- absent_check: OK /tmp/v127-neg-1/ledger.jsonl absent
- objects_unchanged: true

## case-2a
- desc: missing scenario file
- rc: 1
- rc_check: OK want=1 got=1
- pattern_check: OK /scenario|No such file|missing/
- absent_check: OK /tmp/v127-neg-2a absent
- objects_unchanged: true

## case-2b
- desc: malformed scenario JSON
- rc: 1
- rc_check: OK want=1 got=1
- pattern_check: OK /scenario|parse|JSON|expected/
- absent_check: OK /tmp/v127-neg-2b absent
- objects_unchanged: true

## case-2c
- desc: profile missing victim.name
- rc: 1
- rc_check: OK want=1 got=1
- pattern_check: OK /has no victim\.name/
- absent_check: OK /tmp/v127-neg-2c absent
- objects_unchanged: true

## case-2d
- desc: profile missing mock_c2.name
- rc: 1
- rc_check: OK want=1 got=1
- pattern_check: OK /has no mock_c2\.name/
- absent_check: OK /tmp/v127-neg-2d absent
- objects_unchanged: true

## case-3a
- desc: victim nonexistent-victim fails preflight before case/ledger/point
- rc: 1
- rc_check: OK want=1 got=1
- pattern_check: OK /victim nonexistent-victim/
- pattern_check: OK /not found|no address|no such machine/
- absent_check: OK /tmp/v127-neg-3a absent
- absent_check: OK /tmp/v127-neg-3a/ledger.jsonl absent
- objects_unchanged: true

## case-3b
- desc: victim p1-c2 (non-scenario machine) fails preflight before case/ledger/point
- rc: 1
- rc_check: OK want=1 got=1
- pattern_check: OK /scenario preflight failed|victim|mock C2|not ready|preflight/
- absent_check: OK /tmp/v127-neg-3b absent
- absent_check: OK /tmp/v127-neg-3b/ledger.jsonl absent
- objects_unchanged: true

## case-4a
- desc: analyze --path bogus rejected (usage)
- rc: 2
- rc_check: OK want=2 got=2
- pattern_check: OK /--/
- absent_check: OK /home/boxd/v127/negative/case-4a/out/summary.json absent
- objects_unchanged: true

## case-4b
- desc: analyze --path oci without vol5.py fails closed
- rc: 2
- rc_check: OK want=2 got=2
- pattern_check: OK /vol5\.py not found/
- absent_check: OK /home/boxd/v127/negative/case-4b/out/summary.json absent
- objects_unchanged: true

## case-4c
- desc: EFI dump with wrong OCI banner expectation fails (banner_match=false, ground_truth_match=false)
- rc: 1
- rc_check: OK want=1 got=1
- summary_check: OK banner_match=False ground_truth_match=False
- objects_unchanged: true

## case-4d
- desc: EFI dump forced through --path oci fails banner/ground-truth check
- rc: 1
- summary_check: OK banner_match=False ground_truth_match=False
- nonzero_rc: OK rc=1
- objects_unchanged: true

## case-5a
- desc: acquire --tool bogus rejected (usage)
- rc: 2
- rc_check: OK want=2 got=2
- pattern_check: OK /unsupported acquisition tool/
- absent_check: OK /home/boxd/v127/negative/case-5a/out absent
- objects_unchanged: true

## case-5b
- desc: fork egress eth0=all without --allow-non-none refused
- rc: 2
- rc_check: OK want=2 got=2
- pattern_check: OK /refusing to fork with egress rule/
- objects_unchanged: true

## case-5c
- desc: fork onto existing non-empty network by name without --reuse-network fails closed
- rc: 1
- rc_check: OK want=1 got=1
- pattern_check: OK /already exists/
- objects_unchanged: true

## case-5d
- desc: fork onto existing non-empty network id without --reuse-network fails closed
- rc: 1
- rc_check: OK want=1 got=1
- pattern_check: OK /already has [0-9]+ member|already exists/
- objects_unchanged: true

## case-6a
- desc: marker-check refuses cold-boot dump with wrong token (exit 5)
- rc: 5
- rc_check: OK want=5 got=5
- json_check: OK marker_occurrences=0 provenance_marker_ok=False
- objects_unchanged: true

## case-6b
- desc: marker-check accepts the target machine dump and token (positive control)
- rc: 0
- rc_check: OK want=0 got=0
- json_check: OK marker_occurrences=6 provenance_marker_ok=True
- objects_unchanged: true

## case-7a
- desc: EFI capture --transport vx fails closed (guard, exit 6)
- rc: 6
- rc_check: OK want=6 got=6
- pattern_check: OK /guard:/
- objects_unchanged: true

## case-7b
- desc: EFI capture --transport ssh with missing key fails closed (guard, exit 6)
- rc: 6
- rc_check: OK want=6 got=6
- pattern_check: OK /ssh key not found|guard:/
- objects_unchanged: true

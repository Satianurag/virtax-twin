# E-FIX-7 consistent-cut 2-VM experiment (twin-b EFI)

_Generated 2026-12-30T14:21:57Z_ · A = `p1-victim`, B = `efix7-b` (same EFI base image), witness = `efix7-witness` (third EFI VM on `p1-open`; host-process witness unreachable from guests).

## Summary

| Mode | N | consistent | inconsistent | fail_closed | notes |
|---|---:|---:|---:|---:|---|
| coordinated (barrier) | 10 | 10 | 0 | 0 | zero in flight 10/10; barrier ok 10/10; vm mode vx_machine_pause |
| uncoordinated (negative control) | 10 | 0 | 10 | 10 | orphan_receive_a_to_b 10/10 |

## Gates (coordinated)

- `status_ok`: 10/10 pass
- `consistent`: 10/10 pass
- `zero_in_flight`: 10/10 pass
- `check_exit_0`: 10/10 pass
- `witness_contiguous_covered`: 10/10 pass
- `fork_a_matches_barrier`: 10/10 pass
- `fork_b_matches_barrier`: 10/10 pass
- `journal_a_matches_status`: 10/10 pass
- `journal_b_matches_status`: 10/10 pass
- `journal_a_http_matches_disk`: 10/10 pass
- `journal_b_http_matches_disk`: 10/10 pass
- `fork_a_witness_unreachable`: 10/10 pass
- `fork_b_witness_unreachable`: 10/10 pass
- `fork_a_status_stable`: 10/10 pass
- `fork_b_status_stable`: 10/10 pass
- `witness_quiet_after_forks`: 10/10 pass

## Gates (uncoordinated negative control)

- `status_ok`: 10/10 pass
- `inconsistent`: 10/10 pass
- `fail_closed`: 10/10 pass
- `check_exit_1`: 10/10 pass
- `orphan_receive_a_to_b`: 10/10 pass
- `journal_a_matches_status`: 10/10 pass
- `journal_b_matches_status`: 10/10 pass
- `fork_a_witness_unreachable`: 10/10 pass
- `fork_b_witness_unreachable`: 10/10 pass
- `fork_a_status_stable`: 10/10 pass
- `fork_b_status_stable`: 10/10 pass
- `witness_quiet_after_forks`: 10/10 pass

## Checker fail-closed controls

- `missing_counter`: exit=1 consistent=False fail_closed=True violations=['missing_counter:b_recv_from_a'] caught=True
- `orphan_receive`: exit=1 consistent=False fail_closed=True violations=['orphan_receive_a_to_b:b_recv=13>a_sent=12', 'witness_does_not_cover_receives:A->B:claimed=13>witness=12'] caught=True
- `witness_gap`: exit=1 consistent=False fail_closed=True violations=['witness_gap:A->B:[1, 2, 4, 5, 6, 7, 8, 9, 10, 11]'] caught=True
- `witness_coverage_shortfall`: exit=1 consistent=False fail_closed=True violations=['witness_does_not_cover_receives:A->B:claimed=12>witness=1', 'witness_does_not_cover_receives:B->A:claimed=12>witness=1'] caught=True
- `witness_missing_direction`: exit=1 consistent=False fail_closed=True violations=['witness_missing_direction:A->B'] caught=True

## Timings (ms)

- `coordinated_capture_a`: min 4.0 / median 5.5 / max 7.0 (n=10)
- `coordinated_capture_b`: min 5.0 / median 7.0 / max 12.0 (n=10)
- `coordinated_gap_between_captures`: min 0.0 / median 0.0 / max 1.0 (n=10)
- `coordinated_pause_a`: min 112.0 / median 126.0 / max 159.0 (n=10)
- `coordinated_pause_b`: min 19.0 / median 20.0 / max 21.0 (n=10)
- `uncoordinated_gap_between_captures`: min 1500.0 / median 1500.0 / max 1500.0 (n=10)
- `uncoordinated_wait`: min 1500.0 / median 1500.0 / max 1500.0 (n=10)
- `forks_ready`: min 3290.0 / median 3381.0 / max 8177.0 (n=20)
- `wall_per_run`: min 20995.0 / median 24007.5 / max 28667.0 (n=20)

## score.py local-port fix recheck (E-FIX-5 artifacts)

- main runs: {'pass': 20, 'fail': 0, 'inconclusive': 0}
- wrong-local-port probe: {'run': 'run-01', 'original_local': '0.0.0.0:20022', 'wrong_local': '0.0.0.0:21047', 'verdict': 'fail', 'exit_code': 1, 'caught': True, 'detail': ['expected pid=22288 local=0.0.0.0:21047 remote=0.0.0.0:0 state=LISTEN; observed: 22288 0.0.0.0:20022->0.0.0.0:0:LISTEN']}

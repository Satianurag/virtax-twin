# E-FIX-5 — sentinels + external before/after truth on twin-b EFI

- Generated: 2026-12-30T12:40:41Z UTC
- Commit: `193976ad59b19055a220561224ff2b7c2fc7dbfa`; twin binary sha256 `d7e86713000cc5e5ee4497a08fdb26baf250c012d999dbe19c3d6732056f8874`
- Victim: p1-victim (10.64.0.3); main point `pnt_d993dbdb1dc9b734d5ce` (main_point_ids=['pnt_d993dbdb1dc9b734d5ce']); acquisition tool: twin-memcap twin-memcap 1.0.0 (full-zero)
- N main runs: 20 (ok 20, failed 0)

## Gates (main runs)

| Gate | Pass | N | Fail |
|---|---:|---:|---:|
| acquire_hash_match | 20 | 20 | 0 |
| acquire_marker_ok | 20 | 20 | 0 |
| coverage_ok_full_zero | 20 | 20 | 0 |
| truth_complete | 20 | 20 | 0 |
| sentinel_pslist_pid | 20 | 20 | 0 |
| sentinel_psaux_nonce | 20 | 20 | 0 |
| sentinel_envars_nonce | 20 | 20 | 0 |
| sentinel_yara_tmpfs | 20 | 20 | 0 |
| sentinel_sockstat_listen_port | 20 | 20 | 0 |
| score_pass | 20 | 20 | 0 |
| strict_match | 20 | 20 | 0 |
| between_match | 20 | 20 | 0 |
| banner_match | 20 | 20 | 0 |
| bash_match | 20 | 20 | 0 |
| malfind_match_empty | 20 | 20 | 0 |
| yara_match | 20 | 20 | 0 |
| yara_x_match | 20 | 20 | 0 |
| yara_agreement | 20 | 20 | 0 |
| ground_truth_match | 20 | 20 | 0 |
| isolation_fresh_net_egress_none | 20 | 20 | 0 |

## Controls

- Wrong-answer controls: **5/5 caught (FAIL)**
  - `wrong_cmdline_pid` (wrong sentinel process (pid) in expected truth): expected=fail verdict=fail caught=True
  - `wrong_cmdline_nonce` (wrong sentinel cmdline name/nonce in expected truth): expected=fail verdict=fail caught=True
  - `wrong_env_nonce` (wrong sentinel env name/nonce in expected truth): expected=fail verdict=fail caught=True
  - `wrong_socket_port` (wrong sentinel port (remote) in expected truth): expected=fail verdict=fail caught=True
  - `wrong_socket_pid` (wrong sentinel process (pid) on the LISTEN socket in expected truth): expected=fail verdict=fail caught=True
  - extra probe (not one of the five): wrong local port in expectation -> score.py verdict `pass` (catches=False); run-level strict checker compares the local port.
- Killed-sentinel controls: **3/3 pass** (truth incomplete/absent, Vol3 absent, standard score != pass, expected-present score FAIL)
  - `control-killed-01`: status=control_ok truth_complete=False errors=['sentinel_cmdline_missing pid=22270 nonce=TWIN_SENTINEL_CMDLINE_5a0f82122552a32e71b1e6f6b2f0edc3', 'sentinel_env_missing pid=22271 var=TWIN_SENTINEL_ENV nonce=TWIN_SENTINEL_ENV_48713311f948b4a63e29250ecd318d18', 'expected_socket_missing pid=22288 remote=0.0.0.0:0'] vol3_absent=True standard=inconclusive expected_present=fail
  - `control-killed-02`: status=control_ok truth_complete=False errors=['sentinel_cmdline_missing pid=22272 nonce=TWIN_SENTINEL_CMDLINE_6607c7f7d778e67da22b78b1be1c7929', 'sentinel_env_missing pid=22273 var=TWIN_SENTINEL_ENV nonce=TWIN_SENTINEL_ENV_62d25736bffcd9240ff3283700e5bdfe', 'expected_socket_missing pid=22290 remote=0.0.0.0:0'] vol3_absent=True standard=inconclusive expected_present=fail
  - `control-killed-03`: status=control_ok truth_complete=False errors=['sentinel_cmdline_missing pid=22270 nonce=TWIN_SENTINEL_CMDLINE_abb964bb3f813363ba94a6ff77636c92', 'sentinel_env_missing pid=22271 var=TWIN_SENTINEL_ENV nonce=TWIN_SENTINEL_ENV_e3f9956e0f43e78091c8cfb6447ca4a2', 'expected_socket_missing pid=22288 remote=0.0.0.0:0'] vol3_absent=True standard=inconclusive expected_present=fail
- No-sentinel control: **1/1**, sentinel_process=null, excluded from sentinel gate

## Per-run rows (main)

| Run | Seed | Fixture | Acq | Truth | pslist | psaux | env | YARA tmpfs | LISTEN | Score | strict | between | banner/bash/malfind/YARA/YARA-X/agreement |
|---|---:|---|---|---|---|---|---|---|---|---|---|---|---|---|
| run-01 | 1001 | sentinel-1001-cbf15150 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-02 | 1002 | sentinel-1002-855cdff8 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-03 | 1003 | sentinel-1003-7f51c46e | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-04 | 1004 | sentinel-1004-6bced784 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-05 | 1005 | sentinel-1005-7bad1f68 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-06 | 1006 | sentinel-1006-58bc15e5 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-07 | 1007 | sentinel-1007-db1ed801 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-08 | 1008 | sentinel-1008-85132c85 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-09 | 1009 | sentinel-1009-2e21172d | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-10 | 1010 | sentinel-1010-abc703cc | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-11 | 1011 | sentinel-1011-5dee8521 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-12 | 1012 | sentinel-1012-56a65d64 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-13 | 1013 | sentinel-1013-e7d0a5d1 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-14 | 1014 | sentinel-1014-83fa7ba6 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-15 | 1015 | sentinel-1015-1a90074b | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-16 | 1016 | sentinel-1016-5d65b94b | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-17 | 1017 | sentinel-1017-7b37823b | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-18 | 1018 | sentinel-1018-64db6bb9 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-19 | 1019 | sentinel-1019-08c56871 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |
| run-20 | 1020 | sentinel-1020-1cd9e1d9 | True/True | True | True | True | True | True | True | pass | True | True | True/True/True/True/True/True |

## Cleanup

```json
{
  "schema": "twin-efix5-cleanup-v1",
  "generated_utc": "2026-12-30T12:40:41Z",
  "per_run_created": {
    "machines": 1,
    "disks": 2,
    "networks": 1,
    "points": 1
  },
  "per_run_removed": {
    "machines": 1,
    "disks": 2,
    "networks": 1,
    "points": 1
  },
  "final_cleanup": {
    "machines_removed": 0,
    "points_removed": 1,
    "disks_removed": 0,
    "networks_removed": 0,
    "errors": []
  },
  "remaining_efix5": {
    "machines": [],
    "points": [],
    "disks": [],
    "networks": []
  },
  "preserved": {
    "p1_victim_running": true,
    "p1_c2_running": true,
    "p1_open_exists": true,
    "victim_http": "200",
    "beacon_pid": "13461",
    "victim_marker_cleaned": {
      "removed": true,
      "pid": 22382,
      "file": "/dev/shm/twin-provenance-TWINPROV_7ab30d3f85c9fc0aa8baf1d9f4bfa183"
    }
  },
  "pool_after": {
    "path": "/var/lib/virtax/pool.img",
    "logical_bytes": 51539607552,
    "allocated_bytes": 14645243904,
    "free_est_gib": 34.36
  },
  "host_after": {
    "free_gib": 60.64
  }
}
```

Legacy oracle v1 (kept separate, never merged): 15/20 full match; sockstat 15/20; failed rows ep-aa-004, ep-aa-005, ep-aa-016, ep-aa-017, ep-aa-019.


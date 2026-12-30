# Evidence program summary (generated from `results/boxd/*.csv`)

Generated 2026-12-30T00:03:28Z by `python3 scripts/bench_emit.py summary` (called by `scripts/bench-evidence.sh`).

Stats are computed over the evidence-program rows (`trial_id` prefix `ep-`); legacy P0/EFI rows already in the CSVs are kept and counted separately. p95 is nearest-rank (`sorted[ceil(0.95*N)-1]`), median is the standard middle value, worst is the maximum observed. Success = notes contain `status=ok`.

## 1. Capture / fork trials (E1)

Rows: **200** evidence-program rows = 100 captures + 100 forks (4 legacy P0 row(s) preserved in `results/boxd/capture_fork.csv`). Host: twin-a (boxd 16 vCPU / 32 GiB, fra); CPU steal probe: 0.02%.

| Metric | Rows | Median | p95 | Worst | Min |
|---|---:|---:|---:|---:|---:|
| Capture pause (ms) | 100 | 5 | 8 | 9 | 4 |
| Point ready (ms) | 100 | 41 | 70 | 596 | 33 |
| Point pin wait after ready (ms) | 100 | 2257 | 2268 | 10041 | 2048 |
| Fork → running on fresh network, egress none (ms) | 100 | 98 | 121 | 141 | 74 |
| Fork boot-disk copy (ms) | 100 | 8 | 11 | 14 | 6 |

- Capture success: **100/100**; fork success (started + local HTTP 200 probe): **100/100**.
- Fork isolation checks recorded OK on 100/100 fork rows (dns=FAIL, tcp_1.1.1.1:80=FAIL, local_service=OK); guest la57 seen in 100/100 forks.

## 2. Acquisition runs (E2)

Rows: **20** evidence-program runs (4 legacy twin-b EFI / P0 rows preserved).

| Metric | Rows | Median | p95 | Worst | Min |
|---|---:|---:|---:|---:|---:|
| In-fork AVML wall (ms) | 20 | 30665.5 | 33571 | 33995 | 29951 |
| Copy-out to host (ms) | 20 | 4648 | 6327 | 8186 | 4078 |
| Dump size (MiB, LiME non-zero ranges) | 20 | 2047.6 | 2047.6 | 2047.6 | 2047.6 |
| AVML throughput (MiB/s) | 20 | 66.8 | 68.0 | 68.4 | 60.2 |

- Acquisition success (hash in==out + marker ok): **20/20**; hash_match **20/20**; provenance_marker_ok **20/20**; guest la57 **20/20**.

## 3. Analysis runs (E3)

Rows: **20** evidence-program runs (1 legacy P0 row preserved).

| Metric | Rows | Median | p95 | Worst | Min |
|---|---:|---:|---:|---:|---:|
| Volatility 3 + YARA wall (ms) | 20 | 70561.5 | 84648 | 85352 | 68290 |
| Peak RSS (MiB) | 20 | 2061.9 | 2061.9 | 2061.9 | 2061.9 |
| YARA string hits | 20 | 64 | 67 | 121 | 48 |

- Ground-truth match: **15/20**; banner 20/20; pslist 20/20; bash 20/20; sockstat 15/20.
- pslist rows: median 77 (min 77, max 78).
- bash rows: median 7 (min 7, max 7).
- sockstat rows: median 105 (min 103, max 111).
- malfind rows: median 0 (min 0, max 0).

## 4. Failure injection (E10)

- `RESULT experiment1 fault="SIGKILL fork VMM mid-AVML" fork_id=mch_68ad2613294102151ba1 vmm_pid=542799 fork_phase_after=running acquire_rc=1 original_http_200=true original_phase=running original_unchanged=true point_intact=true retry_fork_ok=true retry_acquire_rc=0 retry_sha256=d5a9eb67be842c06bd023975644bcdb159c5383212e76c044b0c354b4a957e6b retry_size_bytes=2147086368 retry_hash_match=true retry_marker_ok=true recovery_fork_ms=7166 recovery_acquire_ms=50243 data_loss=none`
- `RESULT experiment2 attempt=1 delay_s=0.03 fault="SIGKILL disposable machine VMM mid-capture" capture_rc=0 capture_outcome=completed-before-kill machine_phase=running new_point_created=true held_json_unsure=false worker_active=active`
- `RESULT experiment2 attempt=2 delay_s=0.012 fault="SIGKILL disposable machine VMM mid-capture" capture_rc=0 capture_outcome=completed-before-kill machine_phase=running new_point_created=true held_json_unsure=false worker_active=active`
- `RESULT experiment2 attempt=3 delay_s=0.005 fault="SIGKILL disposable machine VMM mid-capture" capture_rc=0 capture_outcome=completed-before-kill machine_phase=running new_point_created=true held_json_unsure=false worker_active=active`
- `RESULT experiment2 attempt=4 delay_s=0.002 fault="SIGKILL disposable machine VMM mid-capture" capture_rc=0 capture_outcome=completed-before-kill machine_phase=running new_point_created=true held_json_unsure=false worker_active=active`
- `RESULT experiment2_guard victim_capture_after_midcap_kill_rc=0 held_json_unsure_any=false`


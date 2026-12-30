# oracle — deterministic socket helpers + legacy 20-row scorer

Support files for `docs/design/ground-truth.md`. All benign, synthetic, stdlib / POSIX sh.

| File | Purpose |
|---|---|
| `freeze_mid_connect.sh` | Guest-side helper: waits for `<pid>` to hold a TCP socket in `SYN_SENT` toward `<host:port>`, then `SIGSTOP`s the process and prints one JSON line with the exact observed state (pid, local, remote, state, process state, fd, timing, `tcp_syn_retries`). `--resume <pid>` sends `SIGCONT` after the point is captured. `--selftest` checks the `/proc/net/tcp` hex conversions. |
| `hold_socket.py` | Alternative deterministic state: `listen` accepts and never replies; `connect` opens the connection, sends one benign marker line and sleeps holding the socket `ESTABLISHED`. |
| `score_legacy_analysis.py` | Read-only scorer for the existing 20 acquisition/analysis rows (`results/boxd/analysis.csv`, `trial_id` prefix `ep-aa-`). Reproduces legacy oracle v1: 15/20 full match, failed rows `ep-aa-004/005/016/017/019` (all `sockstat`), 20/20 banner/pslist/bash/malfind/YARA. Never rewrites the CSV and never merges legacy rows with the held-out oracle v2 suite. |

## Freeze helper (primary, SYN_SENT)

```bash
# on the victim (OCI via vx machine exec, EFI via host->guest SSH), as root:
./freeze_mid_connect.sh 13859 10.64.0.2:4444 30
# -> {"frozen":true,"pid":13859,"local":"10.64.0.3:4...","remote":"10.64.0.2:4444",
#     "state":"SYN_SENT","process_state":"T","fd":3,"method":"ss","attempts":3,
#     "elapsed_ms":412,"syn_retries":"6"}
# capture the point while frozen (record the latency), fork acq on a fresh egress-none
# network, acquire + analyse, then resume the original:
./freeze_mid_connect.sh --resume 13859
```

Detection prefers `ss -Htanp` and falls back to `/proc/<pid>/net/tcp` + `/proc/<pid>/fd`
inode matching (no `ss` needed). Exit 0 only when the process is stopped (`T`) and the
socket is still `SYN_SENT`; otherwise exit 1 (treat the run as inconclusive, never pass).
Local validation done on the Mac: `bash -n`, `--selftest` (`10.64.0.2:4444` ↔
`0200400A:115C`), `--resume` on a live process, missing-pid error path. The live
`SIGSTOP`-mid-`SYN_SENT` path was already proven on twin-b EFI (`acq3`,
`results/boxd/p1-acq3-summary.txt`); a fresh run of this exact script is a lab-wave item.

## Hold-open helper (alternative, ESTABLISHED)

```bash
# listener (mock-C2 machine or loopback)
python3 hold_socket.py listen --host 0.0.0.0 --port 4444 --log /var/log/hold_listener.jsonl
# victim: hold the connection ESTABLISHED, print pid/local/remote, sleep
python3 hold_socket.py connect --host 10.64.0.2 --port 4444 --nonce TWIN_HOLD_<id> --ttl 3600
```

## Legacy scorer

```bash
python3 score_legacy_analysis.py --verbose [--csv results/boxd/analysis.csv] [--out legacy.json]
# LEGACY-ORACLE-V1 rows=20 full_match=15/20 (75.0%) banner=20/20 pslist=20/20 bash=20/20
#   sockstat=15/20 malfind=20/20 yara=20/20
# LEGACY-ORACLE-V1 failed_rows=ep-aa-004,ep-aa-005,ep-aa-016,ep-aa-017,ep-aa-019
```

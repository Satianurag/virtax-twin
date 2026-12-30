# sentinels — randomized harmless sentinels + external observer truth + strict scoring

Benign, synthetic, offline (Python 3 stdlib). This is the held-out ground-truth oracle
fixture: seeded random nonces are planted in process cmdline, environment, tmpfs and a
disk file; a host-side external observer (never Volatility/YARA) records before/after
truth; the scorer compares that truth against analysis findings with strict
pass / fail / inconclusive rules.

## Files

| File | Purpose |
|---|---|
| `generate.py` | Seeded sentinel generator (`create` / `stop`): 2 harmless sleepers + 2 nonce files + decoy nonce + YARA rule; transports local / vx / ssh |
| `collect.py` | External-observer collector (`snapshot`, `compare`): processes + cmdlines, `TWIN_SENTINEL_*` env, file hashes, TCP socket states; no Volatility/YARA |
| `score.py` | Strict scorer: observer truth vs analysis findings → per-fixture PASS/FAIL/INCONCLUSIVE |
| `findings_from_vol.py` | Converts Volatility 3 text outputs + YARA `-s` output into `twin-analysis-findings-v1` |
| `test_sentinels.py` | 17 tests: channels, socket truth, strict scoring paths, converter on real P0 outputs |
| `run-tests.sh` | `python3 -m unittest -v test_sentinels` |

## Quick local run (loopback)

```bash
python3 generate.py --seed 42 --workdir /tmp/sentinels-42 --out /tmp/sentinels-42/sentinels.json
python3 collect.py snapshot --manifest /tmp/sentinels-42/sentinels.json --phase before --out /tmp/sentinels-42/before.json
# ... incident / capture happens here; for a socket expectation add:
#   --socket-pid <pid> --socket-remote 10.64.0.2:4444
python3 collect.py snapshot --manifest /tmp/sentinels-42/sentinels.json --phase after --out /tmp/sentinels-42/after.json
python3 collect.py compare --manifest /tmp/sentinels-42/sentinels.json \
    --before /tmp/sentinels-42/before.json --after /tmp/sentinels-42/after.json \
    --out /tmp/sentinels-42/truth.json --scope memory
python3 findings_from_vol.py --dir <analysis-dir> --fixture-id sentinel-42-... --out /tmp/sentinels-42/findings.json
python3 score.py --truth /tmp/sentinels-42/truth.json --findings /tmp/sentinels-42/findings.json
python3 generate.py stop --manifest /tmp/sentinels-42/sentinels.json
./run-tests.sh
```

On a lab guest, pass the transport to `generate.py` and `collect.py`:
`--transport vx --machine <oci-machine-id>` (OCI, `vx machine exec`) or
`--transport ssh --ssh-target twin@<ip> [--ssh-key ~/.ssh/twin_efi]` (EFI, `sudo sh -s`).
`generate.py` writes the manifest + `sentinels.yar` on the host; `collect.py` runs a POSIX
`sh` probe on the guest (no guest python3 needed; `/proc` on Linux, `ps`/`lsof` fallback
for local macOS tests).

## What is planted (benign, synthetic)

- **cmdline**: `sh -c 'sleep TTL & wait' twin-sentinel-cmdline TWIN_SENTINEL_CMDLINE_<32hex>`
- **env**: a sleeper with `TWIN_SENTINEL_ENV=TWIN_SENTINEL_ENV_<32hex>` in its environment
- **tmpfs**: `/dev/shm/twin-sentinel-<fixture>-tmpfs.txt` (or fallback dir) containing
  `TWIN_SENTINEL_FILE TWIN_SENTINEL_TMPFS_<32hex>`
- **file**: `<workdir>/files/twin-sentinel-<fixture>-file.txt` containing
  `TWIN_SENTINEL_FILE TWIN_SENTINEL_FILE_<32hex>`
- **decoy** (`TWIN_SENTINEL_DECOY_<32hex>`): never written to the target; negative control
- **YARA**: `Twin_Sentinel_Nonces` matches the four sentinel nonces;
  `Twin_Sentinel_Decoy_Negative_Control` matches the decoy (a hit is a contradiction)

All nonces are derived deterministically from `--seed` (same seed → same manifest/nonces);
the detector/analysis is blind to the seed. `stop` kills only processes whose cmdline/env
contains `twin-sentinel` or a recorded nonce and removes only the manifest's files.

## Observer truth (`twin-observer-truth-v1`)

`collect.py snapshot` records the target's kernel/filesystem view:
`processes` (pid, comm, cmdline), `env` (only `TWIN_SENTINEL_*` vars — never full env),
`files` (path, exists, size, sha256, nonce_present), `sockets` (pid, comm, local, remote,
state, inode), plus transport/hostname/uname and probe hash. `collect.py compare` requires
every manifest sentinel to be observed in the `after` snapshot (cmdline nonce in the
recorded pid's cmdline, env var exact value, file hash + nonce, socket for
`--socket-pid`/`--socket-remote`); if anything is missing the truth is marked
`complete:false` and the command exits 2 (fail-closed; scoring then returns INCONCLUSIVE,
never PASS). It emits `expectations`:

| Expectation | Kind | Channel | Required |
|---|---|---|---|
| `cmdline-<pid>` | `process_cmdline` | pslist + cmdline | yes |
| `env-<pid>` | `process_env` | pslist + envars | yes |
| `file-tmpfs` | `string_in_memory` | yara | yes |
| `file-disk` | `file_hash` | files | only with `--scope full` |
| `socket-<pid>-...` | `socket` | sockstat | yes when `--socket-pid` given |
| `decoy-absent` | `absent` | yara (+ scans all findings) | yes |
| `malfind-empty` | `empty` | malfind | yes |

`--scope memory` (memory-dump analysis: disk file content not guaranteed in RAM) makes the
disk file hash an optional expectation; `--scope full` (default) requires it.

## Findings schema (`twin-analysis-findings-v1`)

```json
{
  "schema": "twin-analysis-findings-v1",
  "fixture_id": "sentinel-42-...",
  "source": "vol3+yara",
  "channels": {"pslist": "ok", "cmdline": "ok", "envars": "ok", "sockstat": "ok",
               "malfind": "ok", "yara": "ok", "files": "missing", "bash": "ok"},
  "incomplete_channels": [],
  "pslist":   [{"pid": 123, "comm": "sh"}],
  "cmdline":  [{"pid": 123, "comm": "sh", "args": "sh -c ... TWIN_SENTINEL_CMDLINE_..."}],
  "envars":   [{"pid": 124, "comm": "python3", "args": "TWIN_SENTINEL_ENV=TWIN_SENTINEL_ENV_..."}],
  "sockstat": [{"pid": 13859, "comm": "beacon", "local": "10.64.0.5:49076",
                "remote": "10.64.0.2:4444", "state": "SYN_SENT"}],
  "malfind":  [],
  "yara":     [{"rule": "Twin_Sentinel_Nonces", "strings": ["TWIN_SENTINEL_TMPFS_..."]}],
  "bash":     [],
  "files":    [{"path": "...", "sha256": "..."}]
}
```

Channel values: `ok` (present and parsed; an empty list is a valid "nothing found" result),
`missing` (not collected), `error`/`partial`/`inconclusive` (unusable). `incomplete_channels`
forces INCONCLUSIVE for those channels even if rows exist.

## Strict scoring rules (`score.py`)

Per fixture: **FAIL** > **INCONCLUSIVE** > **PASS** (for required expectations only).

- **PASS**: observer truth `complete:true`, findings fixture matches, and every required
  expectation is positively matched (pid + nonce for cmdline/env; pid in pslist; nonce in a
  YARA match for tmpfs; socket row pid + normalized local port (when the expectation carries
  one) + remote + state; decoy nonce absent everywhere; malfind empty; disk file hash matches
  when in scope).
- **FAIL**: a required expectation is contradicted or absent in a channel that was
  present (`ok`): nonce missing, pid absent, channel present but empty, wrong socket
  local port/state/remote (or a socket row without a local port when one is expected), wrong
  file hash, decoy nonce found anywhere, malfind non-empty.
- **INCONCLUSIVE**: evidence is missing or unusable: channel `missing`/`error`,
  `incomplete_channels`, observer truth `complete:false`, fixture id mismatch, unknown
  expectation kind, findings malformed. Missing evidence is never a pass.

Exit codes: `score.py` 0 = all fixtures PASS, 1 = any FAIL, 2 = no FAIL and any
INCONCLUSIVE, 3 = error. Output is a text block per fixture plus `SUMMARY`; `--json-out`
writes the full `twin-score-batch-v1` JSON.

## Why this is honest

- The observer never calls Volatility or YARA and never reads analysis output; truth is
  the target's own kernel/filesystem state before/after the incident.
- The seed/nonces are held out from the detector; `sentinels.yar` is generated from the
  same manifest only for the analysis step.
- The decoy nonce is never written to the target: any hit is a contradiction.
- Missing evidence fails closed (inconclusive), and `--scope` is explicit about what a
  memory-only analysis can and cannot prove.
- Local macOS tests use a `dir-fallback` tmpfs directory (recorded in the manifest as
  `storage: dir-fallback`); the Linux guest uses real `/dev/shm`.

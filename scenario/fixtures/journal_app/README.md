# journal_app — benign synthetic journal service (Virtax Twin fixture)

A small, deterministic, **benign** HTTP service (Python 3 stdlib only, loopback by default) used to
reproduce Uchron/ForkProof-style exact record-ID/response oracles and ForkProof's cold-restored vs
memory-warm fork behaviour on our own lab. It is synthetic: no real orders, no payments, no external
network calls, no malware. Everything runs offline on `python3` stdlib.

## Files

| File | Purpose |
|---|---|
| `journal_app.py` | The service: `/health`, `/op`, `/hold`, `/held`, `/flush`, `/journal` |
| `client.py` | Seeded driver: issues a request sequence and records exact record IDs + responses to JSON |
| `replay_oracle.py` | Uchron-style oracle: `replay` a recorded request sequence against a target fork, `compare` reference vs candidate (responses, record IDs, final journal/held, first divergence) |
| `trace_diff.py` | ForkDiff-style deterministic trace comparison and first divergence |
| `test_journal_app.py` | 18 loopback tests proving every invariant below + the Uchron branches + trace diff |
| `run-tests.sh` | `python3 -m unittest -v test_journal_app` |

## Run

```bash
# start the service (journal path override: --journal or env JOURNAL_PATH)
python3 journal_app.py --host 127.0.0.1 --port 8787 --journal /tmp/journal.log
# in another shell: seeded client run -> run.json
python3 client.py --base-url http://127.0.0.1:8787 --seed 42 --out run.json
# tests (no server needed; tests spawn their own on loopback)
./run-tests.sh
```

Environment variables: `JOURNAL_PATH` (default `/var/lib/journal/journal.log`), `JOURNAL_PORT`
(default `8787`), `JOURNAL_HOST` (default `127.0.0.1`), `JOURNAL_DEDUPE_BY_ID` (patch mode, off by
default). `--port 0` binds an ephemeral port and prints
`JOURNAL_APP_READY host=... port=<actual> journal=<abs path>` on stdout.

**Patch mode** (`--dedupe-by-id` or `JOURNAL_DEDUPE_BY_ID=1`) is the fix variant for the Uchron-style
patched branch: a blind retry (same `id`, no `key`) returns the existing record's result with
`"duplicate": true` and appends nothing. Default mode is unchanged (blind retry appends a duplicate
record).

## Contract

| Method + path | Request | Response |
|---|---|---|
| `GET /health` | — | `200 {"ok": true}` |
| `POST /op` | `{"id": str, "key": str\|null (optional), "op": str}` | `200 {"id": str, "result": {...}, "duplicate": false}` — executes `op`, appends **one** record `{"seq","id","key","op","result","status"}` to the append-only, fsynced journal |
| `POST /op` (same `key` again) | same or different `id`/`op` | `200 {"id": <request id>, "result": <original result>, "duplicate": true}` — **no** new journal record |
| `POST /op` (same `id`, no `key`) | `{"id": str, "op": str}` | `200 {"id": str, "result": {...}, "duplicate": false}` — executes again and appends a **new** record (blind retry duplicates) |
| `POST /hold` | `{"id": str}` | `200 {"id": str, "result": {"kind":"hold","token": hex16}, "queued": true}` — reply queued **in RAM only**; never written to disk |
| `GET /held` | — | `200 {"held": [ids in queue order]}` |
| `POST /flush` | `{}` | `200 {"flushed": n, "ids": [...]}` — writes one journal record per held id (`op="hold"`, `key=null`, `status="ok"`), clears the RAM queue |
| `GET /journal` | — | `200 {"records": [...]}` — all records in `seq` order |
| other | — | `400 {"error": ...}` for malformed bodies (no journal write); `404`/`405` for unknown path/method |

### Journal file

- One JSON object per line, `seq` starts at 1 and increases by 1, append-only (`O_APPEND`), never
  rewritten or truncated; every append is followed by `fsync` before the HTTP response is sent.
- Record fields exactly: `seq`, `id`, `key` (`null` when absent), `op`, `result`, `status`
  (`ok`, or `rejected` for the deterministic `fail:<reason>` op).
- On restart the service rebuilds `seq` and the key→record idempotency index from the journal file;
  the RAM-only `held` queue is empty after a restart.

### Deterministic ops

`op` is a string `<verb>:<arg>`; the result depends only on `(id, op)`:

| `op` | `result` |
|---|---|
| `charge:<int>` | `{"kind":"charge","amount":n,"receipt":hex16}` |
| `reserve:<int>` | `{"kind":"reserve","qty":n,"receipt":hex16}` |
| `refund:<int>` | `{"kind":"refund","amount":n,"receipt":hex16}` |
| `note:<text>` | `{"kind":"note","text":...,"receipt":hex16}` |
| `fail:<reason>` | `{"kind":"fail","reason":...,"receipt":hex16}`, record `status="rejected"` |
| anything else | `{"kind":"echo","op":op,"receipt":hex16}` |

`receipt = sha256("journal-v1|<id>|<op>")[:16]`, so a keyed retry and a blind retry of the same
`(id, op)` return the same result — the blind retry is detectable as a second record with the same
`id`.

## Invariants proved by the tests

1. `GET /health` returns `200 {"ok": true}`.
2. `POST /op` appends exactly one record with fields `seq,id,key,op,result,status`; the response has
   exactly `{"id","result","duplicate"}` with `duplicate:false`; the journal file is fsynced before
   the response (read back immediately).
3. Same `key` again → same result, `duplicate:true`, **no** new record, journal file byte-identical.
4. Keyed retry with a different `id`/`op` still returns the original result and appends nothing.
5. Same `id` with no `key` → `duplicate:false`, a new record is appended (duplicate `id` in journal).
6. Distinct keys execute and append; results are deterministic for the same `(id, op)`.
7. `POST /hold` returns a computed reply, `GET /held` lists it, journal count and bytes unchanged,
   hold token absent from the journal file (RAM only).
8. `POST /flush` writes held replies as journal records (`op="hold"`, `key=null`), clears `/held`;
   a second flush is a no-op.
9. Restart loses unflushed held replies (`/held` empty, journal lacks them).
10. Restart preserves the journal and key idempotency (same key after restart → `duplicate:true`, no
    new record; next new op continues `seq`).
11. Journal is append-only: every later file starts with the exact previous bytes.
12. Eight concurrent requests with the same key produce exactly one journal record and one
    `duplicate:false` response; all eight return the same result.
13. Malformed requests / unknown paths / wrong methods return 400/404/405 and write no journal record.
14. `client.py` records exact record IDs (`seq,id,key`) and every response; its final `record_ids`
    equal `GET /journal`; the keyed retry is the only `duplicate:true` response; the blind retry adds
    one record with the same `id`.
15. Patch mode (`JOURNAL_DEDUPE_BY_ID=1`): blind retry returns `duplicate:true`, the original result,
    and appends nothing; a new id still appends.
16. Uchron branches (local): a fresh unpatched app replaying the attack journal matches the original
    recorded run exactly (`compare --check-requests` pass); a patched app (dedupe-by-id) replaying
    the attack journal answers exactly like a fresh unpatched app replaying the benign journal
    (keyed retry instead of blind retry) — responses, record IDs and final journal equal; an
    unpatched app replaying the attack journal diverges from the benign reference at the retry step.
17. ForkDiff trace diff: two fresh apps replaying the same seeded sequence produce identical
    traces; a preseeded app diverges at the first step whose journal counts/record IDs differ.

## Uchron-style replay oracle (`replay_oracle.py`)

```bash
python3 replay_oracle.py replay --base-url http://127.0.0.1:8787 --run run-orig.json --out run-witness.json
python3 replay_oracle.py compare --reference run-orig.json --candidate run-witness.json --check-requests
python3 replay_oracle.py compare --reference run-benign.json --candidate run-patched.json
```

`compare` checks per step: `http_status`, `response`, `new_record_ids`, journal counts (and request
bodies with `--check-requests`), then final journal records and held list. Exit 0 = pass, 1 = fail
(with `first_divergence` and `journal_divergence`), 3 = error.

## ForkDiff trace diff (`trace_diff.py`)

```bash
python3 trace_diff.py --left run-a.json --right run-b.json [--out diff.json]
```

Exit 0 = identical, 1 = divergent with typed `first_divergence` (`step_index`, `field`, `left`,
`right`).

## Why this shape

- **Uchron-style witness/unmodified/patch oracle:** replaying the recorded request journal against a
  fork must reproduce the exact record IDs and responses; the idempotent keyed retry is the
  negative control (no new record), the blind retry is the positive case (new record, same `id`).
- **ForkProof cold-restored vs memory-warm:** `/hold` keeps a computed reply in RAM only; a
  memory-warm fork still has it in `/held`, a cold-restored fork (process restarted from disk) does
  not, while the journal and key index survive on disk.
- **Causal fixture:** the seeded trace generator/replay driver in `../causal/` replays event subsets
  against this service (including `restart` events) and compares typed outcome signatures.

## Safety

Benign synthetic service; binds loopback by default; no external network calls; no secrets; default
journal path `/var/lib/journal/journal.log` is created `0600`; tests use temporary directories.

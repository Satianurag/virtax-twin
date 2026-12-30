# Virtax Twin — offline incident command center (`viewer/`)

A single self-contained HTML case viewer + typed bundle (`case-bundle-v1`) + two independent
offline verifiers (Python and JavaScript) for Virtax Twin incident cases. It opens with a
double-click (`file://`), makes **zero network requests**, needs **no login, no cluster
credentials, no pip/npm installs**, and never reports a cryptographically valid but
un-anchored ledger as `VALID`.

- Spec: [`docs/spec/case-bundle-v1.md`](../docs/spec/case-bundle-v1.md)
- Schema: [`viewer/schema/case-bundle-v1.schema.json`](schema/case-bundle-v1.schema.json)
- Tests: [`viewer/tests/test.sh`](tests/test.sh) (375 checks + optional headless-Chrome smoke)

---

## Open a case (offline)

Open any file in `viewer/dist/` in a browser:

| Case | HTML | Bundle JSON | State |
|---|---|---|---|
| P0 `p0-1229215503-279870` (`evidence/p0`) | `viewer/dist/case-p0-1229215503-279870.html` | `viewer/dist/p0-1229215503-279870.bundle.json` | `UNANCHORED` (`anchor_absent`) — 7 entries |
| inc-2 `dvwa-beacon-1798592155` | `viewer/dist/case-dvwa-beacon-1798592155.html` | `viewer/dist/dvwa-beacon-1798592155.bundle.json` | `UNANCHORED` (`anchor_absent`) — 8 entries |
| inc-3 `dvwa-beacon-1798592588` | `viewer/dist/case-dvwa-beacon-1798592588.html` | `viewer/dist/dvwa-beacon-1798592588.bundle.json` | `UNANCHORED` (`anchor_absent`) — 8 entries |

Click **Start 30-second tour** in the top bar for the guided five-step read (What happened →
DAG → Timeline → Evidence → Verify; auto-play ~30 s, arrow keys / Next / Back / Esc).
Tabs: Overview, DAG, Timeline, Evidence, Records, Outcomes, Verify. Everything is keyboard
accessible (skip link, tab list with arrow keys, focusable DAG nodes and rows).

Why `UNANCHORED` on the real cases? At base commit `681652b` none of the three cases has an
RFC 3161 external timestamp (`checkpoint.tsr` / `checkpoint.anchor.json`). The ledger chain,
Ed25519 signatures, checkpoint and Merkle root verify, but the checkpoint is only signed by
the case key — not externally timestamped. The viewer says so explicitly instead of showing a
green badge. The `clean` test fixture adds a **test-only** RFC 3161 token to exercise the
`VALID` path offline (see `tests/fixtures/test-tsa/` — no private key is committed).

### State labels you will see

- **LIVE** — computed in this browser now by the in-page JavaScript verifier (no network).
- **RECORDED** — sealed case artifact reconstructed from ledger/receipts/recorded files.
- **SIMULATED** — controlled scenario fixture (benign beacon, mock C2, DVWA); never real
  malware or a real C2.
- **NOT RUN** — stage/artifact absent from this case (missing / not recorded). P0 has replay,
  containment, remediation, cold-boot proof, coverage and anchor NOT RUN; inc-2 has coverage,
  cold-boot proof, controls and anchor NOT RUN; inc-3 has cold-boot proof NOT RUN
  (`--no-reboot-proof`), controls and anchor NOT RUN.

Verification states: `VALID` (0), `INVALID` (1), `UNANCHORED` (3), `INCOMPLETE` (4),
`UNKNOWN` (5). See the spec for reason codes and precedence.

---

## Verify a bundle yourself (offline)

```bash
# Python (stdlib only) — full JSON result
python3 viewer/verify.py viewer/dist/p0-1229215503-279870.bundle.json --json

# Human-readable + exit code (0 valid, 1 invalid, 2 usage, 3 unanchored, 4 incomplete, 5 unknown)
python3 viewer/verify.py viewer/dist/p0-1229215503-279870.bundle.json

# JavaScript (Node, zero dependencies)
node -e "const v=require('./viewer/verify.js'); const b=require('./viewer/dist/p0-1229215503-279870.bundle.json'); const r=v.verifyBundle(b); console.log(r.state, r.reason_code, r.entries, r.reason)"
```

Both verifiers ignore the recorded `verification.state` / `verification.result` and recompute
everything from the embedded sealed artifacts:

1. strict ledger parse + TCJ v1 canonicalization (no floats / out-of-range integers);
2. `payload_hash` / `entry_hash` recomputation and chain/seq/prev/case checks;
3. strict Ed25519 (RFC 8032) verification of every entry and the checkpoint;
4. checkpoint hash recomputation + signature, `tree_size` / `head_hash` coverage (tail
   truncation detection);
5. RFC 6962 Merkle root + inclusion proofs;
6. RFC 3161 anchor: `TimeStampResp` → `TSTInfo` messageImprint == raw `checkpoint_hash`
   bytes, manifest cross-check, CMS `SignedData` RSA/ECDSA signature, certificate chain to a
   pinned TSA root, `timeStamping` EKU, validity at `genTime`;
7. embedded artifact hash cross-checks (ledger, checkpoint, token).

For an independent third check of the anchor, the Verify panel shows and copies:

```bash
openssl ts -verify -in checkpoint.tsr -digest <checkpoint_hash> -CAfile <pinned-tsa-root.pem> -attime <gen_time_unix>
```

The in-page JavaScript verifier and the Python build-time result are compared side by side in
the Verify tab; a mismatch is shown as `VERIFIERS DISAGREE` and must be treated as unverified.
The test suite asserts they agree on every fixture.

---

## Rebuild outputs

`viewer/build.py` accepts a case directory (`evidence/p0`, `results/boxd/incident/inc-2`, …)
or an existing `<id>.bundle.json`:

```bash
# Rebuild the committed real-case outputs (writes viewer/dist/)
python3 viewer/build.py evidence/p0 --out-dir viewer/dist
python3 viewer/build.py results/boxd/incident/inc-2 --out-dir viewer/dist
python3 viewer/build.py results/boxd/incident/inc-3 --out-dir viewer/dist

# Build from an existing bundle JSON (recomputes verification + redaction)
python3 viewer/build.py viewer/dist/p0-1229215503-279870.bundle.json --out-dir /tmp/out

# Build a fixture (the clean fixture embeds its own public test TSA root as tsa-root.pem)
python3 viewer/build.py viewer/tests/fixtures/clean --out-dir /tmp/out
```

Outputs per case: `<id>.bundle.json` + `case-<id>.html`. `--tsa-root <pem>` adds pinned public
TSA root certificate(s) for offline CMS verification; a case directory may also contain
`tsa-root.pem`, `checkpoint.tsr` and `checkpoint.anchor.json` (HOME-332 optional hardening
fields). No network is used.

---

## Files

```
viewer/
  build.py                       case dir / bundle.json -> bundle + single-file HTML
  verify.py                      independent Python verifier (TCJ, Ed25519, Merkle, DER/CMS/TSR, RFC 3161)
  verify.js                      independent JavaScript verifier (same algorithm; browser global + Node module)
  schema/case-bundle-v1.schema.json   typed JSON Schema (draft 2020-12)
  ui/template.html               HTML shell (CSP, tabs, tour overlay, inlined placeholders)
  ui/app.css                     dark incident-command theme
  ui/app.js                      pure-DOM renderer (no innerHTML; textContent only)
  dist/                          committed outputs for the 3 real cases
  tests/
    test_viewer.py               offline test matrix (Python + Node)
    test.sh                      test runner (+ optional headless-Chrome smoke)
    browser_smoke.mjs            headless Chrome CDP smoke test (tabs, tour, verify, hostile XSS)
    fixtures/                    8 case fixtures + public test-tsa material (no private keys)
    out/<fixture>/               committed bundle + HTML outputs for every fixture
```

The HTML embeds `verify.js`, `app.js`, `app.css` and the bundle JSON inline. The bundle JSON
is escaped (`<`, `>`, `&`, U+2028/2029 and bidi controls → `\uXXXX`), all data is rendered via
`textContent`/`setAttribute`, and the CSP meta tag blocks every network fetch. Raw memory
dumps and private keys are never included — hashes/sizes only.

---

## Tests

```bash
./viewer/tests/test.sh
# or
python3 viewer/tests/test_viewer.py
```

`test_viewer.py` rebuilds every fixture into `viewer/tests/out/`, then checks:

- all 8 fixture states + reason codes + exact failure locations (`line 4 seq 3`
  `payload_hash_mismatch`, `line 1 seq 0` `key_mismatch`, `seq 6` `tail_truncation`, …);
- Python vs JavaScript agreement on state, reason_code, entries, case, head_hash,
  merkle_root and the full check id/status list for every fixture;
- schema validation of every fixture bundle, dist bundle and roundtrip bundle, plus negative
  schema cases;
- TCJ v1, Merkle (n = 0..5, RFC 6962 inclusion) and RFC 8032 Ed25519 vectors in both languages;
- clean anchored fixture: CMS signature + chain to the pinned test root, manifest cross-check,
  `openssl ts -verify` cross-check when `openssl` is available;
- redaction canaries: 10 canary strings absent from HTML + JSON, `[REDACTED:*]` markers,
  skipped `case.key` / fake PEM log / fake `mem.lime`, sealed ledger/checkpoint/pubkey/token/
  pinned-root fields byte-exact, benign TWINPROV/TWIN_BENIGN tokens preserved;
- hostile-XSS escaping: raw `<script>`, `<img onerror>`, `<svg onload>`, `<iframe>`, raw
  `onerror="`, raw bidi controls absent; exactly 3 inline script tags; 0 img/iframe; payload
  rendered as literal text;
- zero-network HTML checks on every output (CSP, no `<script src>`, `<link>`, `<img>`,
  `<iframe>`, `@import`, `url(http…)`, `href="http`, `fetch(`, `XMLHttpRequest`, `WebSocket`,
  dynamic `import()`);
- CLI exit codes (0/1/2/3/4/5), bundle.json roundtrip, committed `viewer/dist/` outputs,
  fixture hygiene (no private keys in fixtures/outputs).

When a local Chrome/Chromium binary is found, `test.sh` also runs `browser_smoke.mjs`, which
loads `clean`, `unanchored`, `hostile-XSS` and `dist/inc-2` in headless Chrome, clicks every
tab, re-runs the in-page verifier, walks the 5-step tour, asserts verifier agreement and
confirms the hostile fixture executes no script and renders the payload as text.

Current result: **375/375 checks passed**, `node --check` OK, browser smoke OK (4 pages).
(On a machine without Chrome the browser step is skipped with a clear message.)

---

## Redaction and sealed fields

Before anything is written, `build.py` excludes private key files (`*.key`, `*.seed`,
`case.key`, `tsa.key`, `ca.key`), raw memory dumps (`*.lime`, `*.raw`, `*.dmp`, `*.mem`,
`*.vmem`, `*.core`), binary artifacts, files > 2 MB, and any file containing a PEM private-key
block. Secret-looking values are redacted (`private-key`, AWS/GitHub/Slack/OpenAI-style/
Stripe keys, JWT, Bearer, `secret=`/`password=`/`token=` assignments) and counted in
`redaction.counts`. Sealed cryptographic fields — `verification.ledger.content`,
`verification.checkpoint.content`, `verification.pubkey.pinned`,
`verification.anchor.tsr_base64`, `verification.anchor.pinned_roots[*].pem` — are preserved
byte-exact so the offline verifier can check them. If a private-key block appears in the
ledger, the build refuses to write anything.

The `redaction-canary` fixture proves this end to end: fake password/token/GitHub/AWS/
OpenAI/JWT/Bearer canaries in a log + stage receipt, a fake `case.key`, a fake PEM block in
`logs/leaked-notes.log` and a fake `mem.lime` are excluded/redacted (7 redactions, 3 skipped
files), while the sealed ledger/checkpoint/token/pinned root still verify `VALID` against the
test anchor and benign `TWINPROV_*` / `TWIN_BENIGN_*` markers survive.

---

## Fixtures

See [`viewer/tests/fixtures/README.md`](tests/fixtures/README.md) and the spec §9. Fixtures are
built from the real P0 case (`evidence/p0`, 7 entries, checkpoint hash `c7cd6af1…499f90`):

| Fixture | Expected |
|---|---|
| `clean` | `valid` / `ok` (test TSA anchor, CMS chain to pinned test root) |
| `unanchored` | `unanchored` / `anchor_absent` |
| `tail-truncated` | `invalid` / `tail_truncation` (seq 6) |
| `altered-entry` | `invalid` / `payload_hash_mismatch` (line 4 seq 3) |
| `wrong-key` | `invalid` / `key_mismatch` (line 1 seq 0) |
| `missing-artifact` | `incomplete` / `missing_ledger` |
| `hostile-XSS` | `valid` / `ok` (payloads escaped, no script execution) |
| `redaction-canary` | `valid` / `ok` (canaries absent, sealed fields preserved) |

`fixtures/test-tsa/` holds public test-only material: test root cert, test signer cert, the
DER token and `checkpoint.anchor.json`. No private key is committed anywhere.

---

## Honest limits (must stay attached)

- **Tamper-evident, not tamper-proof.** Verification relies on the public key pinned
  out-of-band and the signed checkpoint; case-key or checkpoint-store compromise is out of
  scope. An RFC 3161 anchor binds the checkpoint hash to an external timestamp, but only when
  the TSA root is pinned (and revocation/OCSP is not checked offline).
- **Unanchored ≠ valid.** The real cases at `681652b` are `UNANCHORED` because no RFC 3161
  token exists yet. Do not present them as `VALID`.
- **Controlled scenario.** All three cases are the benign beacon / mock-C2 / DVWA scenario;
  the `SIMULATED` label and the recorded caveats (analysis on the boxd host, AVML/LiME
  non-zero-range image, egress cuts outbound internet only) stay attached.
- **Raw dumps / keys never included.** Hashes and sizes only.
- **Browser verification is an independent implementation of the same offline checks**, not
  an external trust anchor. Use the printed `openssl ts -verify` command for a third check of
  the anchor.
- **Test TSA is not a public TSA.** `test-tsa` is self-signed test material for the VALID
  path only.

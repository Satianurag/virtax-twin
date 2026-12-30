# Virtax Twin — offline incident command center (`viewer/`)

A single self-contained HTML case viewer + typed bundle (`case-bundle-v1`) + two independent
offline verifiers (Python and JavaScript) for Virtax Twin incident cases. It opens with a
double-click (`file://`), makes **zero network requests**, needs **no login, no cluster
credentials, no pip/npm installs**, and never reports a cryptographically valid but
un-anchored ledger as `VALID`.

- Spec: [`docs/spec/case-bundle-v1.md`](../docs/spec/case-bundle-v1.md)
- Schema: [`viewer/schema/case-bundle-v1.schema.json`](schema/case-bundle-v1.schema.json)
- Tests: [`viewer/tests/test.sh`](tests/test.sh) (736 checks + optional headless-Chrome smoke)

---

## Open a case (offline)

Open any file in `viewer/dist/` in a browser:

| Case | HTML | Bundle JSON | State |
|---|---|---|---|
| P0 `p0-1229215503-279870` (`evidence/p0` + anchor from `results/boxd/hardening/anchors/p0`) | `viewer/dist/case-p0-1229215503-279870.html` | `viewer/dist/p0-1229215503-279870.bundle.json` | **`VALID`** (`ok`) — 7 entries, **externally anchored** (Sectigo R37, genTime `2026-12-30T07:42:56Z`) |
| inc-4 `dvwa-beacon-1798618788` (`results/boxd/incident/inc-4`) | `viewer/dist/case-dvwa-beacon-1798618788.html` | `viewer/dist/dvwa-beacon-1798618788.bundle.json` | **`VALID`** (`ok`) — 8 entries, **externally anchored** (Sectigo R37, genTime `2026-12-30T08:25:08Z`); coverage, cold-boot proof, isolation, YARA-X |
| inc-5 `dvwa-beacon-1798619110` (`results/boxd/incident/inc-5`) | `viewer/dist/case-dvwa-beacon-1798619110.html` | `viewer/dist/dvwa-beacon-1798619110.bundle.json` | **`VALID`** (`ok`) — 8 entries, **externally anchored** (Sectigo R37, genTime `2026-12-30T08:30:58Z`); coverage, cold-boot proof, isolation, YARA-X |
| inc-2 `dvwa-beacon-1798592155` (`results/boxd/incident/inc-2`) | `viewer/dist/case-dvwa-beacon-1798592155.html` | `viewer/dist/dvwa-beacon-1798592155.bundle.json` | `UNANCHORED` (`anchor_absent`) — 8 entries (pre-hardening, no anchor) |
| inc-3 `dvwa-beacon-1798592588` (`results/boxd/incident/inc-3`) | `viewer/dist/case-dvwa-beacon-1798592588.html` | `viewer/dist/dvwa-beacon-1798592588.bundle.json` | `UNANCHORED` (`anchor_absent`) — 8 entries (pre-hardening, no anchor; cold-boot NOT RUN) |

Click **Start 30-second tour** in the top bar for the guided five-step read (What happened →
DAG → Timeline → Evidence → Verify; auto-play ~30 s, arrow keys / Next / Back / Esc).
Tabs: Overview, DAG, Timeline, Evidence, Records, Outcomes, Verify. Everything is keyboard
accessible (skip link, tab list with arrow keys, focusable DAG nodes and rows).

Why are some cases `VALID` and others `UNANCHORED`? P0, inc-4 and inc-5 carry a real RFC 3161
`checkpoint.tsr` + `checkpoint.anchor.json` (Sectigo public timestamping; the pinned TSA root
is `certs/tsa/sectigo-usertrust-rsa.pem`, sha256 `e793c9b0…`). Both verifiers check the token
imprint against the checkpoint hash, the manifest fields (including `policy_oid`), the CMS
signature and the certificate chain to an **out-of-band pinned** root, so these three cases
verify **`VALID` / externally anchored** — the viewer shows the anchor state, TSA
subject/signer CN, genTime, policy OID, messageImprint, token SHA-256/bytes, pinned root
SHA-256 and `openssl ts -verify` command in the Verify tab, the anchor stage, and the ledger
node detail. For P0 the anchor files live in `results/boxd/hardening/anchors/p0` and are
attached at build time with `--anchor-dir` (`evidence/p0` itself is untouched).

**Trust anchors are out-of-band and required.** The bundle embeds the case public key and
public TSA root certificates as sealed provenance, but verifiers never trust them as anchors:

- The case public key must be supplied out-of-band: `--pubkey <64-hex | case.pub>` on
  `verify.py` (required), `options.pubkey` on `verify.js`, or the page config
  `window.__VIRTAX_PINS__` embedded by `build.py` from `case.pub` / `--pubkey` (never read
  from the bundle). A bundle whose embedded `verification.pubkey.pinned` differs from the pin
  is `INVALID` (`pubkey_pin_mismatch`); no pin at all is `UNKNOWN` (`missing_pubkey_pin`).
- The pinned TSA roots must be supplied out-of-band: repeatable `--tsa-root <pem>` on
  `verify.py` (restrictive/replacing — bundle-embedded roots are ignored as a trust store),
  `options.tsa_root_pem` / `options.tsa_roots` on `verify.js`, or the page pins from
  `build.py` (case `tsa-root.pem` + `certs/tsa/*.pem`, or explicit `--tsa-root` which
  replaces them). The pinned root fingerprints used for real cases are the four public roots
  in `certs/tsa/`: Sectigo `e793c9b0…`, DigiCert Trusted Root G4 `552f7bdc…`, DigiCert
  Assured ID Root CA `3e9099b5…`, FreeTSA `a6379e7c…`; the `clean` fixture pins the test root
  `4eed6a6e…` from `fixtures/test-tsa/test-tsa-root.pem`.
- A bundle that embeds a root or manifest `tsa_root_sha256` outside the out-of-band pin set,
  or whose token chain does not terminate at a pinned root, is `INVALID`
  (`anchor_chain_untrusted`). A valid PEM that is not among the pinned roots therefore fails
  with `anchor_chain_untrusted`; a `--tsa-root` file with no PEM certificate / unparseable PEM
  fails with `anchor_invalid`. No out-of-band TSA root pin gives `UNANCHORED`
  (`anchor_signature_unverified`) and prints the `openssl ts -verify` command — never green.
- Forged-bundle fixtures (`forged-key`, `forged-tsa`) prove an attacker-signed ledger/attacker
  self-signed TSA root is rejected against genuine pins in Python and JavaScript, and the
  in-page verifier receives its pins from the HTML page config, not the bundle JSON.

inc-2 and inc-3 are pre-hardening cases from `681652b` with no RFC 3161 anchor: the ledger
chain, Ed25519 signatures, checkpoint and Merkle root verify, but the checkpoint is only
signed by the case key — not externally timestamped. They are shown as `UNANCHORED`
(`anchor_absent`), never `VALID`. The `clean` test fixture also exercises the `VALID` path
with a **test-only** RFC 3161 token (`tests/fixtures/test-tsa/`, no private key committed).

### Hardening fields shown when present

- **Anchor:** state (`valid`), externally anchored flag, TSA URL, TSA signer CN + full subject,
  genTime + unix, policy OID, hash algorithm, messageImprint, token SHA-256/bytes, TSA root
  SHA-256, signer cert SHA-256, CMS signature verified, manifest checked, `openssl` command.
- **Coverage (`coverage.json`):** mode (`every_byte_of_system_ram_including_zero_pages`),
  system RAM bytes, emitted bytes, headers bytes, LIME records, zero chunks elided, omitted
  nonzero ranges, full-zero flag, coverage tool/version, `coverage_sha256`; checks
  `coverage_ok`, `coverage_sha256`, and `coverage_file` (`evidence/coverage.json` sha256
  matches the ledger hash).
- **Cold-boot proof:** fresh zeroed RAM without `--point`, YARA + YARA-X zero hits, pslist
  beacon rows 0, marker occurrences 0, boot_id changed, cold dump hash; checks `yara_zero`,
  `yara_x_zero`, `pslist_zero`, `marker_zero`, `fresh_ram`.
- **Isolation:** fresh network, single member, zero public ports, gateway probes, DNS/TCP/
  peer probes (9/9 on inc-4/inc-5), egress rule.
- **YARA-X:** version, rule/string hits, agreement, wall time; analysis check `yara_x` and
  `YARA-X` in the tools table (`twin-memcap` also listed as the acquisition tool).

### State labels you will see

- **LIVE** — computed in this browser now by the in-page JavaScript verifier (no network).
- **RECORDED** — sealed case artifact reconstructed from ledger/receipts/recorded files.
- **SIMULATED** — controlled scenario fixture (benign beacon, mock C2, DVWA); never real
  malware or a real C2.
- **NOT RUN** — stage/artifact absent from this case (missing / not recorded). P0 has replay,
  containment, remediation, cold-boot proof and coverage NOT RUN (anchor is now RECORDED);
  inc-2 and inc-3 have coverage, cold-boot proof, controls and anchor NOT RUN; inc-3 also
  records `--no-reboot-proof`. inc-4/inc-5 have controls NOT RUN; their coverage, cold-boot
  proof, isolation and anchor stages are RECORDED.

Verification states: `VALID` (0), `INVALID` (1), `UNANCHORED` (3), `INCOMPLETE` (4),
`UNKNOWN` (5). See the spec for reason codes and precedence.

---

## Verify a bundle yourself (offline)

```bash
# Python (stdlib only) — full JSON result. --pubkey and --tsa-root are out-of-band pins.
python3 viewer/verify.py viewer/dist/p0-1229215503-279870.bundle.json \
  --pubkey evidence/p0/case.pub --tsa-root certs/tsa/sectigo-usertrust-rsa.pem --json

# Human-readable + exit code (0 valid, 1 invalid, 2 usage, 3 unanchored, 4 incomplete, 5 unknown)
python3 viewer/verify.py viewer/dist/dvwa-beacon-1798618788.bundle.json \
  --pubkey results/boxd/incident/inc-4/case.pub --tsa-root certs/tsa/sectigo-usertrust-rsa.pem

# JavaScript (Node, zero dependencies) — pins passed in options, never read from the bundle
node -e "const v=require('./viewer/verify.js'), fs=require('fs');
  const b=require('./viewer/dist/dvwa-beacon-1798618788.bundle.json');
  const r=v.verifyBundle(b, {pubkey: fs.readFileSync('results/boxd/incident/inc-4/case.pub','utf8').trim(),
    tsa_roots: [fs.readFileSync('certs/tsa/sectigo-usertrust-rsa.pem','utf8')]});
  console.log(r.state, r.reason_code, r.entries, r.reason)"
```

`--pubkey` accepts 64 hex characters or a file containing it (e.g. `case.pub`). `--tsa-root`
is repeatable and replaces any roots embedded in the bundle. For the fixture test root use
`--pubkey viewer/tests/fixtures/clean/case.pub --tsa-root viewer/tests/fixtures/test-tsa/test-tsa-root.pem`.
The CLI rejects a missing `--pubkey` with exit 2; an anchored bundle with no `--tsa-root`
returns `UNANCHORED`/`anchor_signature_unverified` (exit 3). The in-page verifier gets the
same pins from `window.__VIRTAX_PINS__` (emitted into the HTML at build time from `case.pub`
and `tsa-root.pem`/`certs/tsa/*.pem`, or from explicit `--pubkey`/`--tsa-root`).

Both verifiers ignore the recorded `verification.state` / `verification.result` and recompute
everything from the embedded sealed artifacts against the out-of-band pins:

1. schema gate, then pin gate: out-of-band public key required (no pin → `unknown`/
   `missing_pubkey_pin`); bundle-embedded `verification.pubkey.pinned` must equal the pin
   (else `invalid`/`pubkey_pin_mismatch`);
2. strict ledger parse + TCJ v1 canonicalization (no floats / out-of-range integers);
3. `payload_hash` / `entry_hash` recomputation and chain/seq/prev/case checks;
4. strict Ed25519 (RFC 8032) verification of every entry and the checkpoint under the pinned key;
5. checkpoint hash recomputation + signature, `tree_size` / `head_hash` coverage (tail
   truncation detection);
6. RFC 6962 Merkle root + inclusion proofs;
7. RFC 3161 anchor: `TimeStampResp` → `TSTInfo` messageImprint == raw `checkpoint_hash`
   bytes, manifest cross-check (including `policy_oid`), CMS `SignedData` RSA/ECDSA
   signature, certificate chain to an out-of-band pinned TSA root, `timeStamping` EKU,
   validity at `genTime`; bundle-embedded root claims must intersect the pin set (else
   `invalid`/`anchor_chain_untrusted`);
8. embedded artifact hash cross-checks (ledger, checkpoint, token).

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
python3 viewer/build.py evidence/p0 --out-dir viewer/dist --anchor-dir results/boxd/hardening/anchors/p0
python3 viewer/build.py results/boxd/incident/inc-4 --out-dir viewer/dist
python3 viewer/build.py results/boxd/incident/inc-5 --out-dir viewer/dist
python3 viewer/build.py results/boxd/incident/inc-2 --out-dir viewer/dist
python3 viewer/build.py results/boxd/incident/inc-3 --out-dir viewer/dist

# Build from an existing bundle JSON (recomputes verification + redaction; --pubkey required)
python3 viewer/build.py viewer/dist/p0-1229215503-279870.bundle.json --out-dir /tmp/out \
  --pubkey evidence/p0/case.pub --tsa-root certs/tsa/sectigo-usertrust-rsa.pem

# Build a fixture (the clean fixture embeds its own public test TSA root as tsa-root.pem)
python3 viewer/build.py viewer/tests/fixtures/clean --out-dir /tmp/out
```

Outputs per case: `<id>.bundle.json` + `case-<id>.html`. The HTML embeds the out-of-band pin
config (`window.__VIRTAX_PINS__`: pinned public key hex + pinned TSA root PEMs + source labels)
separately from the bundle JSON. By default a case directory pins its own `case.pub` and its
`tsa-root.pem` plus the public roots in `certs/tsa/*.pem`; `--pubkey <hex|file>` overrides the
key pin and `--tsa-root <pem>` (repeatable) **replaces** the TSA root pins. Building from a
bundle JSON requires `--pubkey` (the bundle-embedded key is never trusted as a pin); its TSA
pins come from `--tsa-root` or `certs/tsa/*.pem`. `--anchor-dir <dir>` attaches
`checkpoint.tsr` / `checkpoint.anchor.json` / `tsa-root.pem` from another directory (used for
P0's anchor from `results/boxd/hardening/anchors/p0`) without copying files into the case
directory; the path is recorded as `generator.source.anchor_dir`. The bundle records public
TSA roots as sealed provenance; verifiers only trust pins supplied out-of-band. No network is
used.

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
  dist/                          committed outputs for the 5 real cases
  tests/
    test_viewer.py               offline test matrix (Python + Node)
    test.sh                      test runner (+ optional headless-Chrome smoke)
    browser_smoke.mjs            headless Chrome CDP smoke test (tabs, tour, verify, hostile XSS)
    fixtures/                    12 case fixtures + public test-tsa material (no private keys)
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

`test_viewer.py` rebuilds every fixture into a temporary output directory (`VIEWER_TEST_OUT`, default `mktemp -d`; never the tracked tree), then checks:

- all 12 fixture states + reason codes + exact failure locations (`line 4 seq 3`
  `payload_hash_mismatch`, `line 1 seq 0` `key_mismatch`, `seq 6` `tail_truncation`,
  `anchor_manifest_mismatch`, `anchor_message_imprint_mismatch`, `pubkey_pin_mismatch`,
  `anchor_chain_untrusted`, …);
- Python vs JavaScript agreement on state, reason_code, entries, case, head_hash,
  merkle_root and the full check id/status list for every fixture;
- schema validation of every fixture bundle, dist bundle and roundtrip bundle, plus negative
  schema cases;
- TCJ v1, Merkle (n = 0..5, RFC 6962 inclusion) and RFC 8032 Ed25519 vectors in both languages;
- clean anchored fixture: CMS signature + chain to the pinned test root, manifest cross-check,
  `openssl ts -verify` cross-check when `openssl` is available;
- forged-bundle negative fixtures against genuine out-of-band pins: `forged-key` (attacker
  Ed25519 key re-signs ledger+checkpoint; bundle claims attacker key → `invalid`/
  `pubkey_pin_mismatch`, page pins stay genuine) and `forged-tsa` (attacker self-signed TSA
  root + valid RFC 3161 token over the real p0 checkpoint; bundle/manifest claim attacker root
  → `invalid`/`anchor_chain_untrusted`, page pins stay test root). Also: no pins → `unknown`/
  `missing_pubkey_pin` in Python and JS; wrong key pin → `pubkey_pin_mismatch`; manifest
  `policy_oid` tamper → `anchor_manifest_mismatch` in Python and JS;
- redaction canaries: 29 canary strings absent from HTML + JSON, `[REDACTED:*]` markers,
  skipped `case.key` / fake PEM log / fake `mem.lime`, sealed ledger/checkpoint/pubkey/token/
  pinned-root fields byte-exact, benign TWINPROV/TWIN_BENIGN tokens preserved; new shapes
  prove `DB_PASSWORD=`, `AWS_SECRET_ACCESS_KEY=`, `AWS_SESSION_TOKEN=`, `MYSQL_PASSWORD=`,
  `MY_TOKEN=`, bare `token:`, `Authorization: Basic`, URI userinfo `scheme://user:pass@`,
  `Cookie:`, Slack webhook URL, JSON-quoted `password`/`api_key`, a PGP private-key block,
  and lowercase hyphen/underscore bare-key values (`password=my-secret-value`,
  `token=abc-def123`, `secret=foo-bar`, `password: correct-horse-battery-staple`,
  `password=not-a-secret`) are redacted (25 redactions); only explicit benign placeholders
  (`not-set`, `not-applicable`, `n/a`, `none`, `null`, `missing`, `unknown`, `redacted`,
  `unset`) are preserved; sealed-content secret matches are reported in `redaction.warnings`
  and sealed bytes stay byte-exact;
- hostile-XSS escaping: raw `<script>`, `<img onerror>`, `<svg onload>`, `<iframe>`, raw
  `onerror="`, raw bidi controls absent; exactly 3 inline script tags; 0 img/iframe; payload
  rendered as literal text;
- zero-network HTML checks on every output (CSP, no `<script src>`, `<link>`, `<img>`,
  `<iframe>`, `@import`, `url(http…)`, `href="http`, `fetch(`, `XMLHttpRequest`, `WebSocket`,
  dynamic `import()`);
- CLI exit codes (0/1/2/3/4/5), pin enforcement (`--pubkey` required → exit 2; no `--tsa-root`
  → `unanchored`/`anchor_signature_unverified` exit 3; valid unpinned PEM root →
  `anchor_chain_untrusted` exit 1; non-PEM `--tsa-root` → `anchor_invalid` exit 1), bundle.json
  roundtrip with pins (and refusal without `--pubkey`), committed `viewer/dist/` outputs for
  all 5 cases with page pin checks, `--anchor-dir` build of P0, fixture hygiene (no private
  keys in fixtures/outputs, no PGP blocks in outputs);
- hardening assertions on inc-4/inc-5 (coverage checks + `coverage.json` hash, cold-boot proof
  checks, 9/9 isolation probes, YARA-X check/tool, cold-boot caveat, anchor stage
  `externally anchored` detail, TSA signer/genTime/token SHA-256, pinned TSA root) and on
  anchored P0 (anchor RECORDED/pass, coverage/replay/containment/remediation/cold-boot NOT RUN);
- real anchored case tampering: `anchor-mismatch` (inc-4 manifest `checkpoint_hash` edited →
  `invalid`/`anchor_manifest_mismatch`, anchor stage `fail`, `anchor_manifest` check fail) and
  `anchor-token-mismatch` (inc-4 token replaced by P0's real token → `invalid`/
  `anchor_message_imprint_mismatch`, `anchor_imprint` check fail).

When a local Chrome/Chromium binary is found, `test.sh` also runs `browser_smoke.mjs`, which
loads `clean`, `hostile-XSS`, `anchor-token-mismatch`, `forged-tsa`, `dist/inc-4`,
`dist/inc-5`, `dist/p0` and `dist/inc-2` in headless Chrome, clicks every tab, re-runs the
in-page verifier, walks the 5-step tour, asserts verifier agreement, checks the anchored pages
show `externally anchored` + TSA/genTime and the hardening stages, and confirms the hostile
fixture executes no script and renders the payload as text.

Current result: **736/736 checks passed**, `node --check` OK, browser smoke OK (8 pages).
(On a machine without Chrome the browser step is skipped with a clear message.)

---

## Redaction and sealed fields

Before anything is written, `build.py` excludes private key files (`*.key`, `*.seed`,
`case.key`, `tsa.key`, `ca.key`), raw memory dumps (`*.lime`, `*.raw`, `*.dmp`, `*.mem`,
`*.vmem`, `*.core`), binary artifacts, files > 2 MB, and any file containing a PEM private-key
block. Secret-looking values are redacted and counted in `redaction.counts`. Rules:
`private-key`, `pgp-private-key`, `aws-access-key-id`, `github-token`, `slack-token`,
`openai-style-key`, `stripe-key`, `jwt`, `webhook-url` (Slack/Discord/webhook.site/Zapier/
Outlook/Telegram), `authorization-basic`, `bearer-token`, `uri-userinfo` (`scheme://user:pass@`),
`cookie-header`, `secret-assignment` (quoted or bare keys ending in password/passwd/pwd/
passphrase/secret/token/api_key/access_key/secret_key/private_key/credential(s)/cookie/
session_id, including underscore env prefixes such as `DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`,
`MYSQL_PASSWORD`, `MY_TOKEN`, JSON-quoted keys, and lowercase hyphen/underscore values such
as `password=my-secret-value`, `token=abc-def123`, `secret=foo-bar`,
`password: correct-horse-battery-staple`) and `token-assignment` (JSON `"token"`). Only
explicit benign placeholders (`not-set`, `not-applicable`, `n/a`, `none`, `null`, `missing`,
`unknown`, `redacted`, `unset`), 32–64 hex values, `[REDACTED:*]` markers and
`TWINPROV_*`/`TWIN_BENIGN_*` tokens are preserved.

**Sealed-ledger exception (explicit):** sealed cryptographic fields —
`verification.ledger.content`, `verification.checkpoint.content`,
`verification.pubkey.pinned`, `verification.anchor.tsr_base64`,
`verification.anchor.pinned_roots[*].pem` — are preserved **byte-exact** so the offline
verifier can check hashes/signatures. They cannot be redacted without breaking the ledger
chain and checkpoint; a secret written into sealed ledger content therefore ships verbatim.
The build fails closed if a PEM or PGP private-key block appears in the ledger (writes
nothing), and any other secret-like pattern found in sealed ledger/checkpoint content is
reported in `redaction.warnings` so the producer can see it.

The `redaction-canary` fixture proves this end to end: fake password/token/GitHub/AWS/
OpenAI/JWT/Bearer canaries in `logs/operator-notes.log` plus `logs/redaction-canaries.log`
(underscore env keys, bare `token:`, JSON-quoted keys, `Authorization: Basic`, URI userinfo,
`Cookie:`, Slack webhook URL, PGP private-key block) and `logs/redaction-lowercase.log`
(lowercase hyphen/underscore bare-key values, including `not-a-secret` canaries, with
`password=not-set` / `password=N/A` placeholders preserved), a fake `case.key`, a fake PEM
block in `logs/leaked-notes.log` and a fake `mem.lime` are excluded/redacted (29 canary
strings absent, 25 redactions across 12 rules, 3 skipped files), while the sealed ledger/
checkpoint/token/pinned root still verify `VALID` against the test anchor and benign
`TWINPROV_*` / `TWIN_BENIGN_*` markers survive.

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
| `anchor-mismatch` | `invalid` / `anchor_manifest_mismatch` (real anchored inc-4 with edited manifest `checkpoint_hash`) |
| `anchor-token-mismatch` | `invalid` / `anchor_message_imprint_mismatch` (real anchored inc-4 with P0's real token: imprint ≠ checkpoint hash) |
| `forged-key` | `invalid` / `pubkey_pin_mismatch` (attacker Ed25519 key re-signs ledger+checkpoint; verified against genuine P0 pin) |
| `forged-tsa` | `invalid` / `anchor_chain_untrusted` (attacker self-signed TSA root + valid token over real p0 checkpoint; verified against test root pin) |
| `hostile-XSS` | `valid` / `ok` (payloads escaped, no script execution) |
| `redaction-canary` | `valid` / `ok` (canaries absent, sealed fields preserved) |

`fixtures/test-tsa/` holds public test-only material: test root cert, test signer cert, the
DER token and `checkpoint.anchor.json`. No private key is committed anywhere.

---

## Honest limits (must stay attached)

- **Tamper-evident, not tamper-proof.** Verification relies on the public key pinned
  out-of-band and the signed checkpoint; case-key or checkpoint-store compromise is out of
  scope. An RFC 3161 anchor binds the checkpoint hash to an external timestamp, but only when
  the TSA root is pinned out-of-band (and revocation/OCSP is not checked offline). For the
  anchored cases the pinned root is `certs/tsa/sectigo-usertrust-rsa.pem` (sha256
  `e793c9b0…`), matching each manifest's `tsa_root_sha256`; the anchor manifest/token mismatch
  fixtures prove that editing either the manifest hash or the token fails closed as `INVALID`.
  A forged bundle (attacker key or attacker self-signed TSA root) is rejected against genuine
  pins (`pubkey_pin_mismatch` / `anchor_chain_untrusted`); a valid PEM root that is not in the
  out-of-band pin set fails with `anchor_chain_untrusted`, while a non-PEM/unparseable
  `--tsa-root` fails with `anchor_invalid`. Pinning the attacker's own key/root would of
  course make the attacker's bundle verify — that is what choosing a pin means.
- **Unanchored ≠ valid.** inc-2 and inc-3 (pre-hardening, `681652b`) are `UNANCHORED` because
  they have no RFC 3161 token. P0, inc-4 and inc-5 are `VALID` only because their RFC 3161
  tokens verify offline against pinned TSA roots. Do not present inc-2/inc-3 as `VALID`.
- **Controlled scenario.** All five cases are the benign beacon / mock-C2 / DVWA scenario;
  the `SIMULATED` label and the recorded caveats (analysis on the boxd host, AVML/LiME
  non-zero-range image, egress cuts outbound internet only) stay attached.
- **Raw dumps / keys never included.** Hashes and sizes only. Sealed ledger/checkpoint bytes
  are preserved byte-exact and cannot be redacted without breaking hashes; see the sealed
  exception above.
- **Browser verification is an independent implementation of the same offline checks**, with
  pins embedded in the HTML page config at build time. The HTML is a self-contained artifact:
  trusting the page means trusting the build-time pins in that file. For an independent trust
  check, run `verify.py` / `verify.js` with your own `--pubkey` / `--tsa-root` pins and use the
  printed `openssl ts -verify` command for a third check of the anchor.
- **Test TSA is not a public TSA.** `test-tsa` is self-signed test material for the VALID
  path only.

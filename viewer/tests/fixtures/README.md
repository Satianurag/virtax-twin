# Viewer test fixtures

Most case fixtures are derived from the real P0 case (`evidence/p0`, 7 ledger entries, case id
`p0-1229215503-279870`, checkpoint tree_size 7, checkpoint_hash
`c7cd6af113ffb8e90ad08267b0c73cf315eff5d72ef8d5cf1122e3a9f5499f90`). The two anchor-tamper
fixtures (`anchor-mismatch`, `anchor-token-mismatch`) are copies of the real anchored inc-4
case (`results/boxd/incident/inc-4`, 8 entries, case id `dvwa-beacon-1798618788`, checkpoint
hash `65f25ef6629ac23764997f4fc809273da47df31873ca9d09abd62e322bfe77a6`) with the anchor
tampered. The two forged-bundle fixtures (`forged-key`, `forged-tsa`) are P0-based negative
fixtures: `forged-key` re-signs the ledger + checkpoint with an attacker Ed25519 key (its
`case.pub` is the attacker public key; no attacker private key is committed), and `forged-tsa`
replaces the test anchor with an attacker self-signed TSA root/signer + valid RFC 3161 token
over the real p0 checkpoint hash (manifest claims the attacker root; no attacker private key is
committed). Tests build/verify them against genuine out-of-band pins (`clean/case.pub` for
`forged-key`; `test-tsa/test-tsa-root.pem` only for `forged-tsa`) so they must be `invalid`
(`pubkey_pin_mismatch` / `anchor_chain_untrusted`), while their HTML page pins carry the
genuine pins rather than the forged bundle claims. They are committed as complete case
directories so `viewer/tests/test_viewer.py` can rebuild them offline with `viewer/build.py`
into a temporary output directory (`$VIEWER_TEST_OUT/<fixture>/`, default `mktemp -d`).

The anchored fixtures add the public test-only RFC 3161 material from `test-tsa/`:
`checkpoint.tsr` (DER TimeStampResp), `checkpoint.anchor.json` (manifest) and `tsa-root.pem`
(the test root certificate, public only). **No private key is committed anywhere.**

| Fixture | Base | Mutation | Expected verification state / reason |
|---|---|---|---|
| `clean` | p0 + test anchor | none | `valid` / `ok` — ledger, checkpoint, Merkle and RFC 3161 anchor (CMS RSA signature + chain to the pinned test root + manifest) all verify offline |
| `unanchored` | p0 | no anchor files | `unanchored` / `anchor_absent` — never reported as valid |
| `tail-truncated` | p0 + test anchor | last ledger line (seq 6) removed | `invalid` / `tail_truncation`, reason names seq 6 |
| `altered-entry` | p0 + test anchor | acquisition payload (`size_bytes`) at line 4, seq 3 edited | `invalid` / `payload_hash_mismatch`, reason names line 4 seq 3 |
| `wrong-key` | p0 + test anchor | `case.pub` replaced with inc-2's valid Ed25519 public key (`ec23fcac…2cbb`) | `invalid` / `key_mismatch`, reason names line 1 seq 0 |
| `missing-artifact` | p0 | `ledger.jsonl` removed | `incomplete` / `missing_ledger` |
| `anchor-mismatch` | inc-4 (real anchored case) | `checkpoint.anchor.json` `checkpoint_hash` edited (first hex digit changed) | `invalid` / `anchor_manifest_mismatch` — token imprint still matches the checkpoint, CMS valid, but manifest disagrees with the token on `checkpoint_hash`; anchor stage `fail`, `anchor_manifest` check fail |
| `anchor-token-mismatch` | inc-4 (real anchored case) | `checkpoint.tsr` replaced with P0's real Sectigo token (imprint `c7cd6af1…499f90`) | `invalid` / `anchor_message_imprint_mismatch` — token parses and CMS is valid, but imprint ≠ inc-4 checkpoint hash `65f25ef6…77a6`; anchor stage `fail`, `anchor_imprint` check fail |
| `forged-key` | p0 + test anchor | ledger entries + checkpoint re-signed with attacker Ed25519 key; `case.pub` = attacker key (`23b225a7…4295`); built/verified with genuine P0 key pin `clean/case.pub` | `invalid` / `pubkey_pin_mismatch` — bundle self-consistent under attacker key, but bundle key ≠ out-of-band pin; `pubkey_pin` check fail; page pins stay genuine; no pins → `unknown` / `missing_pubkey_pin` |
| `forged-tsa` | p0 + attacker TSA anchor | attacker self-signed root + timeStamping signer, valid RFC 3161 token over real p0 checkpoint hash, manifest claims attacker root `d36c50f9…36cc`; built/verified with test-root pin only | `invalid` / `anchor_chain_untrusted` — token parses/CMS valid under attacker root, but embedded/manifest root is outside the out-of-band pin set; `anchor_pinned_root` check fail; page pins stay test root |
| `hostile-XSS` | p0 + test anchor | XSS/bidi/long-string payloads in `state.json` fork names, `stage-capture.json` `operator_note`, `logs/operator-notes.log`, appended mock-C2 sample line, appended `analysis/bash.txt` line | `valid` / `ok` (crypto unaffected); HTML escapes every payload, 3 inline scripts, 0 img/iframe/onerror/onload, no script execution in headless Chrome |
| `redaction-canary` | p0 + test anchor | fake canary secrets in `logs/operator-notes.log` (password/token/GitHub/AWS/OpenAI-style/JWT/Bearer), `logs/redaction-canaries.log` (underscore env keys, bare `token:`, JSON-quoted keys, `Authorization: Basic`, URI userinfo, `Cookie:`, Slack webhook URL, PGP private-key block) and `logs/redaction-lowercase.log` (lowercase hyphen/underscore bare-key values incl. `not-a-secret`, with `not-set`/`N/A` placeholders preserved); fake `case.key`; fake PEM block in `logs/leaked-notes.log`; fake `mem.lime` | `valid` / `ok`; all 29 canaries absent from HTML + bundle JSON, 25 redactions across 12 rules, 3 skipped files, sealed fields byte-exact, benign `TWINPROV_*` / `TWIN_BENIGN_*` markers and explicit placeholders preserved; sealed-content secret matches warned |

`test-tsa/` holds the public test TSA material (see its own README):
`test-tsa-root.pem`, `test-tsa-signer.pem`, `checkpoint.tsr`, `checkpoint.anchor.json`.
It is a self-signed test root/signer created only for this test suite; `tsa_url` is
`fixture://test-tsa`. It is **not** a trusted public timestamp authority and its private key
is not committed.

The fake private-key block in `redaction-canary/logs/leaked-notes.log` and the fake
`redaction-canary/case.key` / `redaction-canary/mem.lime` are clearly labelled fixture
material ("FAKE FIXTURE … NOT A SECRET", base64 body decodes to `FAKEFIXTURENOTREALKEY`).
They exist to prove that `build.py` skips private-key files, files containing a PEM
private-key block and raw memory dumps; they are never included in any built bundle or HTML
output. Because the repository `.gitignore` excludes `*.key` and `*.lime`, those two fake
canary files are materialized by `test_viewer.py` at test time rather than committed.

Regenerate outputs: `python3 viewer/tests/test_viewer.py` (or `./viewer/tests/test.sh`).

# Virtax Twin case bundle v1 — offline incident command center

Status: implemented in `viewer/` (schema `viewer/schema/case-bundle-v1.schema.json`).
Scope: a single self-contained, zero-network HTML viewer plus a typed JSON bundle and two
independent offline verifiers (Python and JavaScript) for one Virtax Twin case.

The viewer answers one question in 30 seconds and lets a reviewer prove it offline:
*what happened on the original machine, what was recorded and sealed, what was not run,
and does the evidence still verify without a cluster, login, network or package install?*

---

## 1. Design goals and guarantees

1. **One HTML file opens offline.** `viewer/build.py` emits `case-<id>.html` with all CSS,
   JavaScript, the bundle JSON and the independent in-page verifier (`viewer/verify.js`)
   inlined. No `<script src>`, `<link>`, `<img>`, `<iframe>`, `@import`, `fetch()`,
   `XMLHttpRequest`, `WebSocket` or dynamic `import()` is emitted or referenced. A
   `Content-Security-Policy` meta tag (`default-src 'none'; style-src 'unsafe-inline';
   script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';
   connect-src 'none'; font-src 'none'`) blocks every network fetch even if a future edit
   tried one.
2. **Everything shown is reconstructed from recorded artifacts.** Missing values render as
   `missing / not recorded`; absent stages render as `NOT RUN`; the mock-C2 scenario renders
   as `SIMULATED`. No event, timing, hash or artifact is invented or back-filled.
3. **Verification is never trusted from the bundle, and neither are its anchors.** Both
   `viewer/verify.py` and `viewer/verify.js` ignore `verification.state` / `verification.result`
   and recompute TCJ, payload/entry hashes, Ed25519 signatures, checkpoint hash/signature,
   Merkle root/inclusion, RFC 3161 messageImprint and CMS signature/certificate chain from the
   embedded sealed artifacts. Trust anchors are out-of-band and required: the caller supplies
   the pinned case public key (`--pubkey <hex|file>`, e.g. `case.pub`; `options.pubkey` in JS)
   and the pinned TSA root PEMs (`--tsa-root <pem>` repeatable, replacing any bundle roots;
   `options.tsa_root_pem` / `options.tsa_roots` in JS). Bundle-embedded `verification.pubkey.pinned`
   and `verification.anchor.pinned_roots` are sealed provenance only: a bundle whose embedded key
   differs from the pin is rejected (`pubkey_pin_mismatch`), embedded root claims must intersect
   the pin set (`anchor_chain_untrusted`), and embedded roots are never used as a trust store.
   The build-time Python result is shown as **RECORDED**; the in-browser JavaScript
   recomputation is shown as **LIVE** and compared side by side, using the page pin config
   (`window.__VIRTAX_PINS__`) emitted by `build.py` from `case.pub`/`--pubkey` and
   `tsa-root.pem`/`certs/tsa/*.pem`/`--tsa-root` — never read from the bundle JSON.
4. **No green badge when not anchored.** A cryptographically valid ledger without an
   RFC 3161 external timestamp is `UNANCHORED`, never `VALID`. An anchor whose CMS signature
   cannot be verified against an out-of-band pinned TSA root is `UNANCHORED`
   (`anchor_signature_unverified`), never green. A valid PEM root outside the pins, or a
   bundle-embedded root/manifest root outside the pins, is `INVALID` (`anchor_chain_untrusted`);
   a `--tsa-root` input with no PEM certificate/unparseable PEM is `INVALID` (`anchor_invalid`).
5. **Secrets never ship, except sealed bytes that cannot be altered.** Private keys (`*.key`,
   `*.seed`, PEM private-key blocks, PGP private-key blocks), raw memory dumps (`*.lime`,
   `*.raw`, `*.dmp`, `*.mem`, `*.vmem`, `*.core`) and binary artifacts are excluded or
   redacted; secret-looking values are redacted (see §6). Sealed cryptographic fields
   (`verification.ledger.content`, `verification.checkpoint.content`,
   `verification.pubkey.pinned`, `verification.anchor.tsr_base64`,
   `verification.anchor.pinned_roots[*].pem`) are preserved byte-exact and never redacted
   because altering them would break hashes/signatures; a secret written into sealed ledger
   content therefore ships verbatim. The build fails closed if a PEM or PGP private-key block
   is found in the ledger, and reports other secret-like matches inside sealed content in
   `redaction.warnings`.
6. **Untrusted text is text, never markup.** `viewer/ui/app.js` builds every DOM node with
   `document.createElement` / `textContent` / `setAttribute`; no `innerHTML` is used anywhere.
   The embedded bundle JSON escapes `<`, `>`, `&`, U+2028/2029 and bidi control characters.

---

## 2. State labels and verification states

### 2.1 Evidence labels (shown on every view)

| Label | Meaning |
|---|---|
| **LIVE** | Computed in this browser now (in-page JavaScript verifier, zero network). |
| **RECORDED** | Sealed case artifact reconstructed from the case directory / ledger / receipts. |
| **SIMULATED** | Controlled scenario fixture: benign beacon, mock C2, DVLA/benign fixtures — never real malware or a real C2. |
| **NOT RUN** | Stage or artifact not present in this case (missing / not recorded). |

Per-view labels (`bundle.views`): overview, DAG, timeline, evidence, records and outcomes are
`RECORDED`; verify is `LIVE` (in-page recomputation) with the build-time Python result shown
as `RECORDED`. The mock-C2 node/edges are `SIMULATED`; absent stages are `NOT RUN`.

### 2.2 Verification states

| State | CLI exit | Meaning |
|---|---|---|
| `valid` | 0 | Out-of-band key/TSA pins supplied; bundle key matches the pin; ledger chain, Ed25519 signatures, checkpoint signature, Merkle root + RFC 6962 inclusion proofs and the RFC 3161 anchor all verify offline, including CMS signature + certificate chain to an out-of-band pinned TSA root and manifest cross-check (including `policy_oid`). |
| `invalid` | 1 | A cryptographic or structural check failed: tampered payload/body/signature, wrong key, bundle key pin mismatch (`pubkey_pin_mismatch`), tail truncation, rewritten history, bad Merkle root, bad anchor token/imprint/manifest/signature/chain, or an embedded/manifest TSA root outside the pins (`anchor_chain_untrusted`). `reason_code` names the exact failure. |
| `unanchored` | 3 | Ledger + checkpoint + Merkle verify, but external timestamping is missing or unverified: `anchor_absent` (no token/manifest), `no_checkpoint` (no signed checkpoint, tail truncation undetectable), or `anchor_signature_unverified` (token imprint matches, but no out-of-band pinned TSA root was supplied to verify the CMS signature). Never reported as valid. |
| `incomplete` | 4 | A required artifact is missing from the bundle: `missing_ledger`, `missing_pubkey`, `missing_checkpoint` (present flag with no content), `missing_anchor_token`. |
| `unknown` | 5 | Malformed/unsupported input or missing pin: not a JSON object, wrong `schema` / `schema_version`, no `verification` block (`malformed_bundle`, `unsupported_schema`), or no out-of-band public-key pin / malformed pin (`missing_pubkey_pin`, `invalid_pubkey_pin`). |

`verify.py` also accepts `--expect-state <state>` and exits 6 on mismatch; CLI usage / unreadable
file exits 2.

### 2.3 Reason codes

Ledger/checkpoint failures mirror `docs/ledger.md`: `empty_ledger`, `invalid_json`,
`empty_line`, `unsupported_version`, `seq_mismatch`, `prev_mismatch`, `payload_not_canonical`,
`payload_hash_mismatch`, `entry_not_canonical`, `entry_hash_mismatch`, `key_mismatch`,
`signature_invalid`, `invalid_time`, `invalid_field`, `case_mismatch`,
`checkpoint_hash_mismatch`, `checkpoint_signature_invalid`, `checkpoint_unsupported_version`,
`checkpoint_invalid`, `checkpoint_case_mismatch`, `tail_truncation`,
`ledger_longer_than_checkpoint`, `history_rewritten`, `merkle_root_mismatch`.

Bundle/anchor failures: `artifact_sha256_mismatch`, `anchor_parse`, `anchor_invalid`
(non-PEM/unparseable pinned root or malformed token), `anchor_unsupported`,
`anchor_time_invalid`, `anchor_message_imprint_mismatch`, `anchor_manifest_mismatch`,
`anchor_pinned_root` (check id), `anchor_signature_invalid`, `anchor_chain_untrusted`
(valid unpinned PEM / token chain does not terminate at an out-of-band pinned root / embedded
or manifest root outside the pin set), `anchor_signature_unverified`, `anchor_absent`,
`no_checkpoint`, `missing_ledger`, `missing_pubkey`, `missing_checkpoint`,
`missing_anchor_token`, `missing_pubkey_pin`, `invalid_pubkey_pin`, `pubkey_pin_mismatch`,
`malformed_bundle`, `unsupported_schema`.

---

## 3. Bundle envelope

`schema`: `virtax-twin.case-bundle/v1`, `schema_version`: `1`.
JSON Schema: `viewer/schema/case-bundle-v1.schema.json` (draft 2020-12).
Files emitted per case: `<id>.bundle.json` and `case-<id>.html` (same `<id>`).

| Field | Type | Description |
|---|---|---|
| `schema`, `schema_version` | string, int | Fixed identifiers above. |
| `bundle_id` | string | Case id (same as `case.id`). |
| `generated_at` | string | UTC build timestamp (`YYYY-MM-DDTHH:MM:SSZ`). |
| `generator` | object | `{name, version, source:{kind, path, commit, anchor_dir?}}` — `viewer/build.py`, build version, source case dir/bundle, short git commit, and optional external anchor directory (`--anchor-dir`). |
| `case` | object | Case metadata, scenario, host/victim/mock-C2, tools, verdict, caveats, labels (§4.1). |
| `views` | array | `{view, label, state, reason}` for the seven views. |
| `dag` | object | `{nodes, edges}` reconstructed from recorded receipts (§4.2). |
| `stages` | array | All measured stages, including explicit `NOT RUN` stages (§4.3). |
| `timeline` | array | Recorded events with source, time, title, detail, evidence IDs (§4.4). |
| `evidence` | array | Evidence registry: IDs, kinds, relative paths, SHA-256, bytes, present flag, excerpts (§4.5). |
| `records` | object | Replay/isolation branches, request/response records, first divergence, missing/duplicate records (§4.6). |
| `outcomes` | array | Per-stage outcome cards with state/status/summary/evidence IDs (§4.7). |
| `verification` | object | Sealed crypto artifacts + recorded Python result + tamper self-checks + artifact inventory (§4.8). |
| `claims` | array | Claims → evidence IDs → recorded artifacts with hashes (§4.9). |
| `missing_evidence` | array | Explicit list of missing evidence / NOT RUN items. |
| `redaction` | object | Applied rules, counters, skipped files, sealed fields preserved, warnings (§6). |
| `source` | object | Source kind/path, file inventory `{path, sha256, bytes}`, skipped files `{path, reason}`. |

### 4. Section details

#### 4.1 `case`

`id`, `title`, `scenario {id, label, controlled, description}`, `created_at`, `completed_at`,
`virtax_version`, `twin_version`, `host {name, size, region}`, `victim {name, machine_id, ip}`,
`mock_c2 {name, machine_id, ip, port}`, `tools [{name, version, sha256, source}]`,
`verdict {overall, basis}`, `caveats[]`, `labels {scenario, evidence, verification_in_page,
not_run_stages[]}`. `controlled` is true for the benign beacon/mock-C2 scenarios; the viewer
then labels the scenario `CONTROLLED SCENARIO · SIMULATED`.

#### 4.2 `dag`

Nodes: `{id, kind, role, label, subtitle, state, status, detail, stage_ids[], evidence_ids[],
attrs}`. Kinds include `original`, `point`, `fork`, `branch`, `analyst`, `mock_c2`,
`stage_placeholder`, `control`, `patched_twin`, `cold_boot_twin`, `ledger`.
Edges: `{id, from, to, kind, label, status, state, evidence_ids[], style}`.
Edge styles: solid = RECORDED, violet dashed = SIMULATED mock C2, grey dashed/dotted = NOT RUN
or seal. Node outline encodes pass/fail/inconclusive; absent stages are dashed.
The viewer lays out the DAG in columns (original → point → forks/branches → analyst/controls →
ledger), shows short edge-kind labels in the SVG with full labels on hover/`<title>` and in the
node detail **Connections** list, and supports keyboard navigation (Tab to nodes, Enter/Space
select, arrow keys move, Escape blurs).

#### 4.3 `stages`

Every stage in the case is listed, including `NOT RUN` ones:
`{id, kind, title, state, status, status_detail, seq, ledger_entry_hash, ledger_payload_hash,
timestamp, evidence_ids[], timings{}, metrics[{label, value, unit, note?}],
checks[{id, label, status, detail?}], missing[], artifact{path, sha256, bytes} | null,
receipt}`.
States: `RECORDED`, `SIMULATED`, `NOT RUN`. Statuses: `pass`, `fail`, `inconclusive`,
`not-run` (checks may also be `missing`, `absent`, `unverified`).
Recorded stages include: `capture`, `fork-acquisition`, `isolation-probe`, fork control/probe
stages, `acquisition`, optional `coverage`, `analysis`, optional `replay`, `containment`,
`remediation`, optional `cold-boot-proof`, `self-checks`, optional `controls`, optional
`anchor`. `receipt` carries the recorded stage receipt payload (untrusted text; rendered with
`textContent` only).

#### 4.4 `timeline`

Events: `{id, time, source, kind, title, detail, evidence_ids[], stage_id, state, status}`.
`source` ∈ `guest`, `host`, `mock-c2`, `observer`. Events come from recorded ledger
timestamps, recorded guest output (e.g. bash history from the analysis receipt) and the
committed mock-C2 sample — never synthesized. The viewer provides source filters, keyboard
navigation and a recorded causal-chain summary derived only from recorded data.

#### 4.5 `evidence`

Items: `{id, kind, label, path, sha256, hash_kind?, bytes, present, stage_id?, time?, note?,
excerpt?, match?, file_sha256?}`.
Kinds: `ledger_entry`, `checkpoint`, `pubkey`, `stage_receipt`, `analysis_output`,
`case_artifact`, `artifact`, `log`, `evidence_file`, `tamper_fixture`, `anchor_token`,
`anchor_manifest`, `memory_dump_metadata`, `excluded_private_key`.
Paths are relative to the case directory (or `ledger.jsonl#seq=N` for entries). Excerpts are
bounded (≤ 1400 chars) and redacted. Raw memory dumps are never included — only metadata and
hashes (`ev:dump-metadata`). When a recorded output hash is known, `match` records whether the
file still matches; the viewer shows a mismatch note when it does not.

#### 4.6 `records`

`note`, `request_response[{id, time, source, request, response, peer, host, matched,
evidence_ids[]}]`, `request_response_total_recorded` (e.g. total C2 connection count recorded
in `evidence/summary.json` / `controls.log`), `branches[{id, label, branch, outcome, result,
expected, attempts, answered, status, egress, network, twin_ids[], matched_records[],
missing_records[], duplicate_records[], note, evidence_ids[]}]`, `first_divergence {present,
branch, label, detail, fields{}, evidence_ids[]}`, `missing_records[]`, `duplicate_records[]`,
`replay_not_run`.
When a case has no replay entry (`replay_not_run: true`), the viewer shows an explicit
NOT RUN banner and reports the isolation-probe / mock-C2-sample comparison as the first
divergence instead of inventing R1/R2/R1b attempt counts.

#### 4.7 `outcomes`

Cards: `{id, stage_id, label, status, state, summary, evidence_ids[]}`. Derived from recorded
payload fields; NOT RUN stages remain `not-run`. The viewer also lists the recorded negative
control self-checks (tamper, truncation, marker guard) and the case caveats.

#### 4.8 `verification` (sealed artifacts + recorded result)

| Field | Description |
|---|---|
| `state`, `reason_code`, `reason` | Build-time Python verifier outcome (recomputed by the in-page verifier; never trusted by verifiers). |
| `result` | Full recorded `verify_bundle` result: `verifier`, `verifier_version`, `schema`, `state`, `reason_code`, `reason`, `checks[]`, `ledger`, `checkpoint`, `pubkey`, `anchor`, `pins` (out-of-band pins used: `{pubkey, pubkey_fingerprint, tsa_roots:[sha256...]}`), `openssl_command`, `entries`, `case`, `head_hash`, `head_seq`, `merkle_root`, `tsa_signature_verified`, `missing`. |
| `ledger` | `{present, path, sha256, bytes, content}` — **sealed** `content` is the exact ledger text. |
| `checkpoint` | `{present, path, sha256, content_sha256, bytes, content}` — **sealed** checkpoint object. |
| `pubkey` | `{present, path, sha256, pinned, fingerprint, note}` — **sealed** case public key claim (fingerprint = first 16 hex of SHA-256 of the 32 raw key bytes). Verifiers require the same key out-of-band and reject a bundle whose `pinned` differs from the pin (`pubkey_pin_mismatch`). |
| `anchor` | Optional RFC 3161 anchor: `{present, state, kind, tsr_path, tsr_base64, tsr_sha256, manifest_path, manifest, pinned_roots[{name, pem, sha256}], openssl_command, signature_verified?, manifest_checked?, gen_time?, gen_time_unix?, policy_oid?, imprint_alg?, imprint_hex?, tsa_signer_cn?, tsa_signer_sha256?, tsa_root_sha256?}`. `tsr_base64` and `pinned_roots[*].pem` are **sealed**. `pinned_roots` is embedded provenance only, never a trust store: verifiers trust only out-of-band pinned root PEMs (`--tsa-root` / page pins) and reject embedded roots or manifest `tsa_root_sha256` outside the pin set (`anchor_chain_untrusted`). `state` is `absent`, `valid`, `invalid`, or `unanchored`. |
| `artifacts` | Inventory `{role, path, sha256, bytes, present}` for ledger entries, checkpoint, pubkey, receipts, analysis outputs, artifacts, logs, evidence files, tamper fixtures, anchor token/manifest. |
| `missing` | Explicit missing artifact list. |
| `tamper_self_checks` | Recorded negative-control results: tamper detected/code/line/seq/artifact, truncation detected/code/seq/artifact, optional marker negative control. |

**Anchor manifest** (optional `checkpoint.anchor.json`, compatible with HOME-332):
`v` (1), `kind` (`rfc3161`), `checkpoint_hash`, `tsa_url`, `gen_time`, `gen_time_unix`,
`policy_oid`, `hash_alg`, `token_sha256`, `token_bytes`, `tsa_root_sha256`, `tsa_subject`,
`query_sha256` (optional, recorded but not required for verification).

**Optional HOME-332 hardening fields** consumed by the builder when present in a case:
`checkpoint.tsr` (raw DER or base64), `checkpoint.anchor.json`, `tsa-root.pem` (public certs
pinned into the bundle), acquisition `coverage` manifest (`coverage_ok`, `coverage_sha256`,
`coverage.json`), analysis `yara_x` second scanner (`version`, `binary_sha256`, `rule_hits`,
`string_hits`, `agreement`), remediation `yara_proof.cold_boot` (`cold-boot-proof` stage),
and isolation fields (`network_fresh`, `members`, `public_ports`, `isolate_requested`,
`isolate_ok`). When absent, the corresponding stages/fields are shown as NOT RUN / missing.

#### 4.9 `claims`

`{claim_id, text, status, evidence_ids[], artifacts[{path, sha256, bytes}], stage_ids[]}`.
Every claim points at evidence IDs and the exact recorded artifacts + hashes backing it.

---

## 5. Verification algorithm (identical in `verify.py` and `verify.js`)

Both implementations are pure (stdlib Python / zero-dependency JavaScript) and independent of
the build; neither reads `verification.result` to decide the state.

1. **Bundle schema gate.** JSON object, `schema == "virtax-twin.case-bundle/v1"`,
   `schema_version == 1`, `verification` object present → else `unknown`.
1b. **Out-of-band public-key pin gate.** `verify_bundle(bundle, pubkey, tsa_roots=...)` /
   `verifyBundle(bundle, {pubkey, tsa_root_pem|tsa_roots})` requires a 64-hex pinned public key;
   missing → `unknown` (`missing_pubkey_pin`), malformed → `unknown` (`invalid_pubkey_pin`).
   The bundle-embedded key is never used as a pin.
2. **Artifact presence.** Ledger content, bundle public key claim, checkpoint content (if
   `checkpoint.present`), anchor token (if `anchor.present`) → else `incomplete`
   (`missing_*`).
2b. **Public-key pin match.** Bundle `verification.pubkey.pinned` must equal the out-of-band
   pin → else `invalid` (`pubkey_pin_mismatch`, check `pubkey_pin`).
3. **Embedded artifact hashes.** `sha256(ledger text) == ledger.sha256`;
   `sha256(TCJ(checkpoint)) == checkpoint.content_sha256`; `sha256(TSR bytes) ==
   anchor.tsr_sha256` → else `invalid` (`artifact_sha256_mismatch`).
4. **Ledger chain.** Parse each line strictly (exact field set, `v == 1`, integer `seq`,
   timestamp format, non-empty strings, no floats / integers outside `±(2^53−1)` anywhere in
   the payload). For each entry:
   - `payload_hash = SHA-256("virtax-twin:payload:v1\n" || TCJ(payload))`;
   - `entry_hash = SHA-256("virtax-twin:entry:v1\n" || TCJ(body))` where `body = {v, case,
     seq, prev, time, kind, actor, payload_hash}`;
   - `prev` equals previous `entry_hash` (64 zeros at seq 0), `seq` contiguous, case constant;
   - `key` equals pinned pubkey;
   - Ed25519 strict verification of `sig` over `"virtax-twin:sig:v1\n" || entry_hash_bytes`
     (RFC 8032: canonical point encodings, `S < L`, small-order/cofactor checks, no
     malleability).
5. **Checkpoint.** If present: strict schema, `v == 1`, recompute
   `checkpoint_hash = SHA-256("virtax-twin:checkpoint:v1\n" ||
   TCJ({v, case, tree_size, head_seq, head_hash, root, time}))`, verify Ed25519 signature over
   `"virtax-twin:checkpoint-sig:v1\n" || checkpoint_hash_bytes` under the pinned key,
   `tree_size == len(entries)`, `head_seq == tree_size − 1`, `head_hash == last entry_hash`,
   `case` matches. Missing checkpoint → chain-only result is `unanchored` (`no_checkpoint`).
6. **Merkle root + inclusion (RFC 6962).** Leaves `SHA-256(0x00 || entry_hash_bytes)`; node
   `SHA-256(0x01 || left || right)`; split at the largest power of two below `n`; empty root
   `SHA-256("")`. Recompute root from all entries and compare with checkpoint `root`; verify
   every inclusion proof `seq 0..tree_size−1` against the checkpoint root.
7. **RFC 3161 external anchor (optional).** If no anchor files: `unanchored`
   (`anchor_absent`). Otherwise:
   - strict base64 decode + DER parse of `TimeStampResp`; status must be Granted (0);
   - parse `TSTInfo`: version 1, policy OID, hash algorithm `sha256`, `messageImprint`
     equals the **raw 32 bytes of `checkpoint_hash`** (matching HOME-332 `anchor.rs` and
     `openssl ts -query -digest <hex>`), genTime;
   - manifest cross-check (when present): `v == 1`, `kind == rfc3161`, `checkpoint_hash`,
     `token_sha256`, `token_bytes`, `gen_time`, `gen_time_unix`, `policy_oid`, `hash_alg`,
     `tsa_root_sha256`, and `tsa_subject` containing the signer CN → else `invalid`
     (`anchor_manifest_mismatch`);
   - pinned TSA roots come **only** from caller-supplied out-of-band PEMs (`--tsa-root`
     repeatable, replacing any bundle roots; `options.tsa_root_pem`/`options.tsa_roots` in
     JS); if none: `unanchored` (`anchor_signature_unverified`) with the printed
     `openssl ts -verify` command — never green. A supplied PEM with no certificate /
     unparseable PEM is `invalid` (`anchor_invalid`);
   - bundle-embedded root claims (`pinned_roots`, `pinned_root_pem`/`pinned_root_sha256`,
     manifest `tsa_root_sha256`) are checked against the out-of-band pin set: an embedded
     root PEM/declared sha mismatch or a declared root/manifest root outside the pin set is
     `invalid` (`anchor_chain_untrusted`, check `anchor_pinned_root`). Embedded roots are
     never added to the trust store;
   - CMS `SignedData` verification: `SignerInfo` signed attributes (`contentType ==
     id-ct-TSTInfo`, `messageDigest == H(TSTInfo)`), signature over the DER `SET OF`
     signed attributes (tag `0x31`) using RSA PKCS#1 v1.5 (SHA-256/384/512, SHA-1 legacy) or
     ECDSA P-256/P-384 (SHA-256/384/512), with SHA-256/384/512 digests;
   - certificate chain backtracking from the signer certificate to an out-of-band pinned
     root (signature + validity at `genTime` + issuer/subject chaining; critical
     `timeStamping` EKU `1.3.6.1.5.5.7.3.8` on the signer). A token chain that does not
     terminate at a pinned root is `invalid` (`anchor_chain_untrusted`);
   - on success → `valid` (`ok`), with `openssl_command` shown for an independent check:
     `openssl ts -verify -in checkpoint.tsr -digest <checkpoint_hash> -CAfile
     <pinned-tsa-root.pem> -attime <gen_time_unix>`.

### 5.1 Precedence

`unknown` (schema) → `incomplete` (missing artifact) → `invalid` (artifact hash / ledger /
checkpoint / anchor failures) → `unanchored` (no checkpoint, anchor absent, or anchor
signature unverified) → `valid` (all checks pass including CMS chain). Invalid beats
unanchored: a tampered anchored bundle is `invalid`, not `unanchored`.

### 5.2 TCJ v1 (Twin Canonical JSON)

Objects: keys sorted by UTF-8 byte order, no whitespace, `:` / `,` separators. Strings: escape
`"`, `\`, control characters (`\n`, `\r`, `\t`, `\b`, `\f`, `\u00XX`); keep non-ASCII UTF-8
raw. Integers only (no floats; `1.0` is rejected in Python; JavaScript has one number type and
rejects non-integer / out-of-range values), range `±(2^53 − 1)`. Booleans/null literals
lowercase. Cross-language vectors: `{"Z":3,"a":2,"aa":4,"b":1,"é":5}`,
`{"a":{},"z":[1,true,null,{"b":-2,"y":"x"}]}`,
`{"s":"a\"b\\c\n\r\t\b\f\u0001é😀"}`, `{"x":9007199254740991}`.
Merkle vectors `n = 0..5` over leaves `SHA-256("leaf-i")` match `tests/merkle_vectors.rs`.
Ed25519 test vector 1 from RFC 8032 (empty message) verifies in both languages.

---

## 6. Redaction and sealed fields

Rules (`redaction.rules`): `private-key`, `pgp-private-key`, `aws-access-key-id`,
`github-token`, `slack-token`, `openai-style-key`, `stripe-key`, `jwt`, `webhook-url`,
`authorization-basic`, `bearer-token`, `uri-userinfo`, `cookie-header`, `secret-assignment`,
`token-assignment`.

- **Excluded files** (never read into the bundle; listed in `redaction.skipped_files` and
  `source.skipped`): `case.key`, `tsa.key`, `ca.key`, any `*.key` / `*.seed`; raw memory
  dumps `*.lime`, `*.raw`, `*.dmp`, `*.mem`, `*.vmem`, `*.core`; binary/unsupported suffixes
  (`.pem` except the public `tsa-root.pem`, `.bin`, images, archives, `.so`, `.o`, `.a`,
  `.rlib`); any file containing a PEM private-key block; files larger than 2 MB; dotfiles and
  `__pycache__`.
- **Redaction pass** over the assembled bundle: secret-looking values become
  `[REDACTED:<rule>]`; counters are reported in `redaction.counts` / `redaction.redactions`.
  `secret-assignment` matches quoted or bare keys ending in password/passwd/pwd/passphrase/
  secret/token/api_key/access_key/secret_key/private_key/credential(s)/cookie/session_id,
  including underscore env prefixes (`DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`,
  `MYSQL_PASSWORD`, `MY_TOKEN`, `AWS_SESSION_TOKEN`), JSON-quoted keys, and lowercase
  hyphen/underscore values (`password=my-secret-value`, `token=abc-def123`, `secret=foo-bar`,
  `password: correct-horse-battery-staple`, `password=not-a-secret`); `token-assignment`
  matches JSON `"token"`; `authorization-basic` matches `Authorization: Basic ...`;
  `uri-userinfo` redacts `scheme://user:pass@`; `cookie-header` redacts `Cookie:` values;
  `webhook-url` redacts Slack/Discord/webhook.site/Zapier/Outlook/Telegram webhook URLs;
  `pgp-private-key` redacts PGP private-key blocks. Only explicit benign placeholders
  (`not-set`, `not-applicable`, `n/a`, `none`, `null`, `missing`, `unknown`, `redacted`,
  `unset`), benign provenance tokens (`TWINPROV_<hex>`, `TWIN_BENIGN…`, `TWIN-BENIGN…`),
  32–64 hex values and `[REDACTED:*]` markers are preserved.
- **Sealed fields preserved byte-exact** (never redacted, explicit exception):
  `verification.ledger.content`, `verification.checkpoint.content`,
  `verification.pubkey.pinned`, `verification.anchor.tsr_base64`,
  `verification.anchor.pinned_roots[*].pem`. Altering sealed content would break hashes and
  signatures, so a secret written into sealed ledger/checkpoint content ships verbatim;
  `redaction.warnings` reports any secret-like pattern found in sealed content (rule names,
  not values).
- **Fail closed:** if the ledger text contains a PEM or PGP private-key block, `build.py`
  raises and writes nothing. If the bundle JSON is built from an existing bundle, the same
  sealed fields are preserved and verification is recomputed with the caller's out-of-band
  pins.
- `build.py` emits a warning/`missing_evidence` note when private key material was excluded
  by design.

---

## 7. CLI and API reference

### `viewer/build.py`

```
python3 viewer/build.py <case-dir | <id>.bundle.json> [--out-dir viewer/dist]
                        [--pubkey <hex|file>] [--tsa-root <pem>]... [--anchor-dir <dir>]
                        [--commit <sha>] [--quiet]
```

- Case directory input: reads files, skips excluded material, extracts ledger/checkpoint/
  receipts/analysis/state, builds DAG/stages/timeline/evidence/records/outcomes/claims,
  runs `verify.py` with out-of-band pins, applies redaction, writes `<id>.bundle.json` +
  `case-<id>.html` (with the pin config `window.__VIRTAX_PINS__` in the HTML, separate from
  the bundle JSON).
- Bundle JSON input: requires `--pubkey`; validates schema, recomputes verification with the
  supplied pins, re-applies redaction, writes outputs (`generator.source` keeps the original
  provenance).
- Pins: for a case dir, default `--pubkey` is `case.pub`; default TSA pins are the case's
  `tsa-root.pem` (if present) plus `certs/tsa/*.pem`. `--pubkey <hex|file>` overrides the key
  pin; `--tsa-root <pem>` (repeatable) replaces the TSA pins. For bundle JSON input, TSA pins
  come from `--tsa-root` or `certs/tsa/*.pem`. Bundle-embedded roots are recorded as sealed
  provenance only.
- `--anchor-dir <dir>` attaches `checkpoint.tsr` / `checkpoint.anchor.json` / `tsa-root.pem`
  from another directory (e.g. P0's anchor from `results/boxd/hardening/anchors/p0`) without
  modifying the case directory; the path is recorded as `generator.source.anchor_dir`.
- Exit 0 success; 1 build refusal / invalid input; 2 usage / unreadable file / missing
  required `--pubkey` for bundle input.

### `viewer/verify.py`

```
python3 viewer/verify.py <id>.bundle.json --pubkey <hex|file> [--tsa-root <pem>]...
                         [--json] [--expect-state valid|invalid|incomplete|unanchored|unknown]
```

`--pubkey` is required (64 hex or a file such as `case.pub`); `--tsa-root` is repeatable and
replaces any roots embedded in the bundle. `--json` prints the full result. Exit codes:
0 valid, 1 invalid, 2 usage/IO (including missing `--pubkey`), 3 unanchored, 4 incomplete,
5 unknown, 6 `--expect-state` mismatch.

### `viewer/verify.js`

Global `VirtaxVerify` in the browser or `require('./viewer/verify.js')` in Node:
`verifyBundle(bundle, {pubkey, tsa_root_pem?, tsa_roots?})` → result object with `state`,
`reason_code`, `reason`, `checks[]`, `anchor`, `pins`, `openssl_command`, etc.; missing or
invalid `options.pubkey` returns `unknown` (`missing_pubkey_pin` / `invalid_pubkey_pin`);
`stateExit(state)`; `STATE_LABEL`; `_internals` for unit tests (TCJ, SHA-1/256/384/512,
Ed25519 strict, Merkle root/inclusion, DER/CMS/TSR parsers, base64). The browser page passes
`window.__VIRTAX_PINS__` (emitted by `build.py`), never values from the bundle.

### `viewer/tests/test.sh`

Runs `test_viewer.py` (builds all 12 fixtures into a temporary output dir via `VIEWER_TEST_OUT`, cross-checks Python
vs JavaScript states/checks on every fixture, TCJ/Merkle/Ed25519 vectors, schema validation,
clean anchor + openssl cross-check, forged-bundle negative fixtures + missing/wrong pins +
`policy_oid` manifest tamper, redaction canaries (29 canaries, 25 redactions, 12 rules) +
sealed-content warnings, hostile-XSS/offline HTML checks, CLI exit codes + pin enforcement,
bundle roundtrip with pins, committed `viewer/dist/` outputs for all 5 cases with page pin
checks, `--anchor-dir` build of P0, hardening field assertions on inc-4/inc-5, real anchored
tamper fixtures, fixture hygiene), then `node --check`, then an optional headless-Chrome smoke
test (`browser_smoke.mjs`, 8 pages including `forged-tsa`) when a Chrome/Chromium binary is
available. Current result: 736/736 checks passed, node --check OK, browser smoke OK (8 pages).

---

## 8. Viewer UI

Single HTML file, dark incident-command theme, keyboard accessible (skip link, tab list with
arrow-key navigation, focusable DAG nodes, timeline rows and evidence rows, Escape closes
tour, reduced-motion friendly). Views:

1. **Overview** — 30-second hero strip (incident → capture → isolated forensic copy →
   evidence & analysis → replay/containment/remediation → verification), metadata + verdict +
   caveats (external anchor shows `externally anchored · TSA <signer> · genTime <time>`;
   hero verification step adds TSA, genTime and token SHA-256 when valid), tools with
   versions/hashes, all measured stages including NOT RUN with a **Checks & metrics** column
   (check pass counts, first metrics), claims → evidence → artifacts, missing evidence.
2. **DAG** — SVG original → point → forks/branches → analyst/controls → ledger; per-node
   detail drawer with stage receipt, checks, metrics, evidence IDs, incoming/outgoing
   connections; keyboard navigation. The ledger node detail shows `externally anchored — TSA
   <signer> · genTime <time> · token sha256 <…>` when the anchor verifies.
3. **Timeline** — recorded events, source filters (all / guest / host / mock-c2 / observer),
   recorded causal chain summary, arrow-key navigation, Enter jumps to evidence.
4. **Evidence** — searchable table of evidence IDs, kinds, paths, SHA-256, bytes, stage,
   presence; row expand for full hash, excerpt, note; `focusEvidence` highlight.
5. **Records** — replay NOT RUN banner when applicable, first divergence, branch cards
   (matched/missing/duplicate records), request/response table, explicit missing records.
6. **Outcomes** — per-stage outcome cards, negative-control self-checks, caveats & limits.
7. **Verify** — LIVE vs RECORDED verifier comparison with agreement badge, checks table
   (Python + JavaScript columns, including all `anchor_*` checks), ledger/checkpoint/key/anchor
   facts (anchor state, externally anchored yes/no, TSA URL, token path/SHA-256/bytes,
   genTime, policy OID, messageImprint, TSA signer, pinned root SHA-256, TSA signature,
   manifest checked), anchor box with `openssl` command + copy, tamper self-checks, artifact
   inventory, offline commands.

**30-second tour:** 5 steps (What happened → DAG → Timeline → Evidence → Verify), manual
Next/Back, auto-play 6 s/step (~30 s), progress bar, Esc to close, highlights the target
element on the active view. Labels: RECORDED on static views, LIVE on the in-page verifier,
SIMULATED on the mock C2, NOT RUN on absent stages.

---

## 9. Test fixtures (committed under `viewer/tests/fixtures/`; test outputs go to a temporary dir via `VIEWER_TEST_OUT`, never committed)

Most fixtures derive from the real P0 case (`evidence/p0`, 7 entries, checkpoint_hash
`c7cd6af1…499f90`). The anchored P0 fixtures add a **test-only** RFC 3161 token
(`fixtures/test-tsa/checkpoint.tsr`, manifest, test root + signer public certs; **no private
key committed**) over the real p0 checkpoint hash. `tsa_url` is `fixture://test-tsa`; the test
TSA is not a trusted public timestamp authority and exists only to prove the VALID path offline.
The two anchor-tamper fixtures (`anchor-mismatch`, `anchor-token-mismatch`) are copies of the
real anchored inc-4 case (`dvwa-beacon-1798618788`, 8 entries) with the anchor tampered.

| Fixture | Mutation | Expected state / reason | Key assertions |
|---|---|---|---|
| `clean` | p0 + test anchor (`checkpoint.tsr`, `checkpoint.anchor.json`, `tsa-root.pem`) | `valid` / `ok` | CMS RSA signature + chain to pinned test root verified in Python and JS; manifest checked; `openssl ts -verify` OK |
| `unanchored` | plain p0 (no anchor) | `unanchored` / `anchor_absent` | Never valid; HTML shows UNANCHORED |
| `tail-truncated` | anchored, last ledger line (seq 6) removed | `invalid` / `tail_truncation` (seq 6) | Reason names seq 6; Python/JS check lists identical |
| `altered-entry` | anchored, acquisition payload (line 4, seq 3) edited | `invalid` / `payload_hash_mismatch` (line 4 seq 3) | Exact line/seq reported |
| `wrong-key` | anchored, `case.pub` replaced with inc-2's valid Ed25519 key | `invalid` / `key_mismatch` (line 1 seq 0) | Fails at first entry |
| `missing-artifact` | p0 with `ledger.jsonl` removed | `incomplete` / `missing_ledger` | Missing list + HTML NOT RUN |
| `anchor-mismatch` | real inc-4; `checkpoint.anchor.json` `checkpoint_hash` edited | `invalid` / `anchor_manifest_mismatch` | Token imprint matches checkpoint and CMS verifies, but manifest disagrees with token on `checkpoint_hash`; anchor stage `fail`, `anchor_manifest` check fail |
| `anchor-token-mismatch` | real inc-4; `checkpoint.tsr` replaced with P0's real Sectigo token | `invalid` / `anchor_message_imprint_mismatch` | Token parses/CMS valid but imprint `c7cd6af1…499f90` ≠ inc-4 checkpoint hash `65f25ef6…77a6`; anchor stage `fail`, `anchor_imprint` check fail |
| `forged-key` | p0 + test anchor re-signed with an attacker Ed25519 key (ledger entries + checkpoint; `case.pub` attacker key); built/verified with genuine P0 key pin `clean/case.pub` | `invalid` / `pubkey_pin_mismatch` | Self-consistent under attacker key, but bundle key ≠ out-of-band pin; page pins stay genuine; `pubkey_pin` check fail; forged bundle without pins → `unknown`/`missing_pubkey_pin` |
| `forged-tsa` | p0 ledger/checkpoint + attacker self-signed TSA root/signer and a valid RFC 3161 token over the real p0 checkpoint hash; manifest claims attacker root; built/verified with test-root pin only | `invalid` / `anchor_chain_untrusted` | Token parses/CMS valid under attacker root, but embedded/manifest root is outside the out-of-band pin set; `anchor_pinned_root` check fail; page pins stay test root |
| `hostile-XSS` | anchored, payloads (`<script>`, `<img onerror>`, `<svg onload>`, `<iframe srcdoc>`, `javascript:`, bidi controls, 600-char string) injected into state fork names, stage receipt, `logs/operator-notes.log`, mock-C2 sample, `analysis/bash.txt` | `valid` / `ok` | Raw payloads absent/escaped in HTML; exactly 3 inline scripts, 0 img/iframe/onerror/onload; no `window.__xss` in headless Chrome; literal payload rendered as text |
| `redaction-canary` | anchored, fake secrets (password, JSON token, GitHub/AWS/OpenAI-style/JWT/Bearer canaries in `logs/operator-notes.log`; underscore env keys, bare token, JSON-quoted keys, Basic auth, URI userinfo, Cookie, Slack webhook, PGP private-key block in `logs/redaction-canaries.log`; lowercase hyphen/underscore bare-key values incl. `not-a-secret` canaries with `not-set`/`N/A` placeholders preserved in `logs/redaction-lowercase.log`); fake `case.key`, fake PEM block in `logs/leaked-notes.log`, fake `mem.lime` | `valid` / `ok` | All 29 canaries absent from HTML + JSON; `[REDACTED:*]` present; 25 redactions across 12 rules; 3 files skipped; sealed fields byte-exact; benign TWINPROV/TWIN_BENIGN tokens and explicit placeholders preserved; sealed-content secret matches warned in `redaction.warnings` |

Real cases in `viewer/dist/` (built after merging main `7dd6228`):

| Case | Entries | State / reason | Notes |
|---|---|---|---|
| `p0-1229215503-279870` (`evidence/p0` + anchor from `results/boxd/hardening/anchors/p0`) | 7 | **`valid`** / `ok` | Externally anchored (Sectigo R37, genTime `2026-12-30T07:42:56Z`, token sha256 `b3d1bfb4…`); anchor stage RECORDED/pass; replay/containment/remediation/cold-boot/coverage NOT RUN; 22 controls; 10-line mock-C2 sample + 35,427 recorded connections |
| `dvwa-beacon-1798618788` (`results/boxd/incident/inc-4`) | 8 | **`valid`** / `ok` | Externally anchored (Sectigo R37, genTime `2026-12-30T08:25:08Z`, token sha256 `e8dee324…`); coverage RECORDED/pass (every byte of system RAM, `coverage.json` sha matches ledger); cold-boot proof RECORDED/pass (YARA + YARA-X 0 hits, pslist beacon 0, marker 0, fresh RAM); isolation-probe 9/9 pass; YARA-X 1.25.0 agreement; replay/containment/remediation pass; controls NOT RUN |
| `dvwa-beacon-1798619110` (`results/boxd/incident/inc-5`) | 8 | **`valid`** / `ok` | Externally anchored (Sectigo R37, genTime `2026-12-30T08:30:58Z`, token sha256 `8dc09c9e…`); same hardening stages as inc-4 (coverage, cold-boot proof, isolation 9/9, YARA-X) |
| `dvwa-beacon-1798592155` (`results/boxd/incident/inc-2`) | 8 | `unanchored` / `anchor_absent` | Pre-hardening, no anchor; replay/containment/remediation recorded; warm-reboot YARA caveat; coverage/cold-boot/anchor NOT RUN |
| `dvwa-beacon-1798592588` (`results/boxd/incident/inc-3`) | 8 | `unanchored` / `anchor_absent` | Pre-hardening, no anchor; `--no-reboot-proof`: cold-boot NOT RUN; replay/containment/remediation recorded |

Anchored cases pin the public TSA roots out-of-band from `certs/tsa/*.pem` (the Sectigo root
`e793c9b0…` matches each manifest's `tsa_root_sha256`); the `openssl ts -verify` command shown
in the Verify tab reproduces the anchor check independently. Each case's public key pin is its
`case.pub`; the HTML page config pins that key plus the four `certs/tsa/*.pem` roots, while
the bundle embeds the same key/roots only as sealed provenance. CLI verification requires
`--pubkey <case.pub>` and `--tsa-root <pinned-root.pem>`.

---

## 10. Limits and non-goals

- **Tamper-evident, not tamper-proof.** The ledger is signed by the case key; verification
  requires the public key pinned out-of-band (`--pubkey` / page pins) and a signed checkpoint.
  Key compromise and checkpoint-store compromise are out of scope; an attacker who holds the
  case key and rewrites the checkpoint can forge history (the RFC 3161 anchor raises the bar
  by binding the checkpoint hash to an external timestamp, but only when the TSA root is
  pinned out-of-band). Forged bundles signed with an attacker key or an attacker self-signed
  TSA root fail closed against genuine pins (`pubkey_pin_mismatch` / `anchor_chain_untrusted`).
- **Unanchored is not failure and not success.** inc-2 and inc-3 (pre-hardening, `681652b`)
  have no RFC 3161 anchor: the viewer shows `UNANCHORED` and says the checkpoint is signed but
  not externally timestamped. P0 (with the hardening anchor attached via `--anchor-dir`),
  inc-4 and inc-5 are `VALID` because their Sectigo tokens verify offline against the
  out-of-band pinned TSA root; the `clean` fixture uses a test-only anchor for the same path.
- **TSA root pinning is explicit and out-of-band.** Bundle-embedded `pinned_roots` are sealed
  provenance only and never a trust store. Verifiers trust only caller-supplied PEMs
  (`--tsa-root`, repeatable/replacing; `options.tsa_root_pem`/`tsa_roots`; page pins from
  `build.py`); a valid PEM root outside the pin set or a token chain not terminating at a
  pinned root is `invalid`/`anchor_chain_untrusted`; a non-PEM/unparseable `--tsa-root` is
  `invalid`/`anchor_invalid`; without any pinned root the result is
  `unanchored`/`anchor_signature_unverified` with the printed `openssl ts -verify` command.
  Revocation/OCSP/CRL and public TSA trust lists are not checked offline.
- **Controlled scenario only.** All five cases are the benign beacon / mock-C2 / DVWA
  scenario; SIMULATED labels and the caveats must stay attached. No real malware, no real C2.
- **Analysis ran on the boxd host** (`analyst_location: boxd-host`), not an isolated analyst
  OCI machine; acquisition dumps are AVML/LiME images of non-zero physical ranges, not
  bit-exact RAM images; the point is retained as primary evidence.
- **Raw dumps and private keys never ship.** The viewer shows hashes/sizes only. Sealed
  ledger/checkpoint bytes are preserved byte-exact and cannot be redacted; a secret written
  into sealed content ships verbatim (warned in `redaction.warnings`; PEM/PGP private-key
  blocks fail closed).
- **Browser verification is the same algorithm, with build-time page pins.** The JavaScript
  verifier is an independent implementation and agrees with Python on every fixture, and it
  reads its pins from `window.__VIRTAX_PINS__` embedded in the HTML page config at build time
  (never from the bundle JSON). Trusting the HTML therefore means trusting the pins in that
  file; for an independent trust check run `verify.py`/`verify.js` with your own
  `--pubkey`/`--tsa-root` pins and use `openssl ts -verify` for a third check of the anchor.
- **Test TSA is not a public TSA.** The `test-tsa` fixture has a self-signed test root and a
  test signer; its private key is not committed and it must never be presented as production
  timestamping.

---

## 11. Relation to HOME-332 hardening fields

The bundle schema and builder consume HOME-332's optional hardening payloads: anchor manifest
(`checkpoint.anchor.json` fields above), `checkpoint.tsr` raw DER or base64, `tsa-root.pem`
public root(s), acquisition `coverage` (`coverage_ok`, `coverage_sha256`, `coverage.json`
manifest with `system_ram_bytes`, `bytes_emitted`, `zero_chunks_elided_count`,
`omitted_nonzero`, `record_count`), analysis `yara_x` second-scanner agreement (version,
binary sha256, rule/string hits, wall ms), remediation `yara_proof.cold_boot` (cold-boot proof
twin: YARA/YARA-X hits, pslist beacon rows, marker occurrences, `created_with_point`,
`boot_id_changed`, hash_match), and isolation metadata (`network_fresh`, `network_members`,
`public_port_count`, `public_ports`, gateway probes). These are surfaced as stages
(`coverage`, `cold-boot-proof`, `isolation-probe`, `anchor`), checks and metrics, while the
full raw sub-objects are preserved in `stages[].receipt` (free-form JSON). When fields are
absent (P0's replay/containment/remediation/cold-boot/coverage; inc-2/inc-3 anchor and
hardening stages), the builder emits explicit `NOT RUN` stages or `missing / not recorded`
values and lists them in `missing_evidence`; nothing is fabricated. The schema does not
deep-type the free-form `stages[].receipt` sub-objects (coverage manifest, yara_x, cold_boot,
isolation metadata); their surfaced checks/metrics/stage fields are typed.

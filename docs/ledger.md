# Evidence ledger, checkpoints and offline verifier

Specification for the Virtax Twin case ledger (`ledger.jsonl`), signed Merkle checkpoints
(`checkpoint.json`) and the offline verifier (`twin verify`). Implemented in `src/ledger.rs`,
`src/verify.rs`, `src/anchor.rs`, `src/merkle.rs`, `src/canonical.rs`; independently re-implemented
in `scripts/verify_reference.py` and tested by `tests/tamper.rs` (33 cases: 21 ledger/checkpoint +
12 RFC 3161 anchor cases), `tests/ledger_roundtrip.rs` and `tests/merkle_vectors.rs`.

Status: **implemented and tested in this repository.** Boxd-stage entry payloads (point id, dump
hash, analysis findings, …) are defined in `docs/architecture.md` §7.2. One controlled P0 loop on
`twin-a` sealed 7 entries (`evidence/p0/ledger.jsonl`: `case.open`, `point.captured`, 3×
`fork.created`, `acquisition`, `analysis`), verified anchored against a pinned public key and
signed checkpoint, and refused a tampered payload at line 4 seq 3 (`payload_hash_mismatch`) and a
tail truncation (`tail_truncation`). Repeated-trial evidence remains `TODO(evidence)`.

## 1. Model

- One **case** = one append-only JSONL file of entries (`ledger.jsonl`) + one Ed25519 **case key**
  + one or more **signed Merkle checkpoints** stored outside the ledger directory.
- Entry `seq = 0` is `case.open`; every later entry binds to the previous entry's hash (`prev`).
- Each entry carries a canonical payload, `payload_hash`, `entry_hash`, the signing public key
  (`key`) and an Ed25519 signature (`sig`) over a domain-separated `entry_hash`.
- A checkpoint commits to the first `tree_size` entries via an RFC 6962-style Merkle root, the head
  entry hash and seq, signed with the same case key.
- `twin verify` needs only the ledger file, the checkpoint file, and the **pinned public key** passed
  out-of-band. It needs no network, no cluster, no boxd credentials, and never reads a key from the
  ledger directory.

The ledger is **tamper-evident, not tamper-proof**. See §9 for what is and is not detected.

## 2. Twin Canonical JSON (TCJ v1)

Used for `payload` and for every hashed body. Implemented in `src/canonical.rs` and
`scripts/verify_reference.py` (must stay byte-identical).

- No whitespace between tokens.
- Object keys sorted by **UTF-8 byte order**.
- Strings: `"` → `\"`, `\` → `\\`, control characters below `0x20` → `\b \f \n \r \t` or `\u00xx`
  (lowercase hex); every other character is emitted as raw UTF-8 (non-ASCII is not `\u`-escaped).
- Numbers: **integers only**, within ±(2^53 − 1) = ±9007199254740991. Floating-point numbers are
  rejected (`payload_not_canonical` on verify; exit 2 on append). This removes cross-language float
  formatting ambiguity.
- `true`, `false`, `null` spelled literally.

## 3. Entry format

One line per entry, canonical JSON (sorted keys, no whitespace) terminated by `\n`:

```json
{"actor":"operator","case":"incident-1","entry_hash":"<64hex>","key":"<64hex pubkey>","kind":"case.open","payload":{...},"payload_hash":"<64hex>","prev":"<64hex>","seq":0,"sig":"<128hex>","time":"2026-12-30T00:00:00Z","v":1}
```

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | format version, must be `1` |
| `case` | string | case id, constant across the ledger |
| `seq` | integer | 0-based contiguous sequence number |
| `prev` | 64 hex | previous entry's `entry_hash`; 64 zeros for `seq = 0` |
| `time` | string | `YYYY-MM-DDTHH:MM:SSZ` (UTC) |
| `kind` | string | stage kind (`case.open`, `point.captured`, `fork.created`, `acquisition`, `analysis`, `yara`, `replay`, `containment`, `remediation`, …) |
| `actor` | string | who/what produced the entry (e.g. `operator`, `twin-cli`) |
| `payload` | JSON | stage-specific data (TCJ-compatible: no floats) |
| `payload_hash` | 64 hex | `SHA-256("virtax-twin:payload:v1\n" \|\| TCJ(payload))` |
| `entry_hash` | 64 hex | `SHA-256("virtax-twin:entry:v1\n" \|\| TCJ(body))` |
| `key` | 64 hex | Ed25519 public key of the case (must equal the pinned key) |
| `sig` | 128 hex | Ed25519 signature over `"virtax-twin:sig:v1\n" \|\| entry_hash_bytes` |

where `body` is the object `{v, case, seq, prev, time, kind, actor, payload_hash}` (note:
`payload` itself is bound through `payload_hash`).

All hex fields are **lowercase**; uppercase hex is rejected.

### Domain separation strings

```
virtax-twin:payload:v1\n        payload_hash
virtax-twin:entry:v1\n          entry_hash
virtax-twin:sig:v1\n            signature message prefix (then 32 raw entry_hash bytes)
virtax-twin:checkpoint:v1\n     checkpoint_hash
virtax-twin:checkpoint-sig:v1\n checkpoint signature message prefix (then 32 raw checkpoint_hash bytes)
virtax-twin:key:v1\n            key fingerprint prefix (then 32 raw pubkey bytes)
```

Key fingerprint: first 16 hex chars of `SHA-256("virtax-twin:key:v1\n" || pubkey_bytes)`.

## 4. Checkpoint format

```json
{"case":"incident-1","checkpoint_hash":"<64hex>","head_hash":"<64hex>","head_seq":5,"root":"<64hex>","sig":"<128hex>","time":"2026-12-30T00:00:09Z","tree_size":6,"v":1}
```

| Field | Meaning |
|---|---|
| `v` | `1` |
| `case` | case id (must match the ledger) |
| `tree_size` | number of entries committed (≥ 1) |
| `head_seq` | must equal `tree_size - 1` |
| `head_hash` | `entry_hash` of entry `tree_size - 1` |
| `root` | Merkle root over entries `0..tree_size` (see §5) |
| `time` | `YYYY-MM-DDTHH:MM:SSZ` |
| `checkpoint_hash` | `SHA-256("virtax-twin:checkpoint:v1\n" \|\| TCJ({v, case, tree_size, head_seq, head_hash, root, time}))` |
| `sig` | Ed25519 over `"virtax-twin:checkpoint-sig:v1\n" \|\| checkpoint_hash_bytes` |

`twin ledger checkpoint` re-verifies the whole chain under the key before signing a checkpoint; it
refuses to checkpoint an invalid or empty ledger.

## 5. Merkle tree (Twin Merkle v1, RFC 6962-style)

- Leaf hash: `SHA-256(0x00 || entry_hash_bytes)` (32 raw bytes, decoded from hex).
- Node hash: `SHA-256(0x01 || left || right)`.
- Empty tree: `SHA-256("")` (empty ledgers are rejected before this matters).
- `MTH(D[n])`: `n = 1` → leaf hash; otherwise `H(0x01 || MTH(D[0:k]) || MTH(D[k:n]))` where `k` is
  the largest power of two strictly less than `n`.
- Inclusion proofs follow RFC 6962 `PATH(m, D[n])`; `twin ledger proof --seq N` emits
  `{v, case, seq, tree_size, leaf, root, path}` and self-checks the proof before writing.

Cross-language vectors for `n = 0..5` (leaves `SHA-256("leaf-i")`) are hard-coded in
`tests/merkle_vectors.rs` and were computed independently with Python `hashlib`.

## 6. Verification algorithm (`twin verify`)

Inputs: `--ledger <file>`, `--pubkey <64hex | @file>` (required, pinned out-of-band),
`--checkpoint <file>` (strongly recommended; required for tail-truncation detection), optional
`--case <id>`, `--allow-unanchored`, `--anchor <checkpoint.tsr>`, `--tsa-root <pinned-root.pem>`,
`--anchor-manifest <checkpoint.anchor.json>`, `--require-anchor`, `--json`.

For each line `i` (1-based `line`, expected `seq = i - 1`) in order:

1. valid UTF-8, valid JSON, exact schema (`deny_unknown_fields`);
2. `v == 1`;
3. `seq == expected_seq`;
4. `prev == previous entry_hash` (or 64 zeros at seq 0);
5. `payload_hash == SHA-256(domain || TCJ(payload))`;
6. `entry_hash == SHA-256(domain || TCJ(body))`;
7. `key == pinned pubkey`;
8. Ed25519 `verify_strict(sig, "virtax-twin:sig:v1\n" || entry_hash_bytes)`;
9. `time` syntactically valid; `kind`, `actor`, `case` non-empty;
10. `case` equals `--case` (if given) and never changes mid-ledger.

The first failure stops verification and is reported with its **exact 1-based line and seq** (when
known) plus a stable failure code. If all entries pass and a checkpoint is supplied:

11. checkpoint schema, `v == 1`, `checkpoint_hash` recomputed, Ed25519 signature under the pinned key;
12. `tree_size ≥ 1`, `head_seq == tree_size - 1`, timestamp and hex valid;
13. `entries.len() == tree_size` — fewer → `tail_truncation` (names the missing seq range);
    more → `ledger_longer_than_checkpoint` (names the uncovered seq range);
14. `checkpoint.case == ledger case`;
15. `checkpoint.head_hash == entry[tree_size - 1].entry_hash` → else `history_rewritten`;
16. recomputed Merkle root over entries `0..tree_size` equals `checkpoint.root` → else
    `merkle_root_mismatch`.

If an RFC 3161 anchor is supplied (`--anchor <checkpoint.tsr>`):

17. parse the TimeStampResp/TimeStampToken via `openssl ts -reply -text`; check `messageImprint`
    equals SHA-256(`checkpoint.checkpoint_hash`), `genTime` is a valid UTC time, and the token
    verifies with `openssl ts -verify -digest <checkpoint_hash> -CAfile <pinned root> -attime <genTime>`;
18. trust is **pinned**: the CA file is either the bundled `certs/tsa/*.pem` roots (DER SHA-256
    fingerprints compiled into `src/anchor.rs`) or a `--tsa-root` PEM whose certificates all match
    a pinned fingerprint; an unpinned root or an unpinned token fails `anchor_chain_untrusted`
    (non-PEM / malformed `--tsa-root` input fails `anchor_invalid`);
19. when `--anchor-manifest` is supplied, the manifest's `v`, `kind`, `checkpoint_hash`, `gen_time`,
    `gen_time_unix`, `token_sha256`, `token_bytes`, `tsa_subject`, `tsa_root_sha256`, `policy_oid`,
    `hash_alg`, `tsa_url` and `query_sha256` must match the token → else
    `anchor_manifest_mismatch`. `tsa_subject` is compared as a canonical DN (whitespace around `=`
    and `,` normalized, attribute types case-folded, so OpenSSL 3 `C = GB` and OpenSSL 4 `C=GB`
    both match); `tsa_url` must be a known pinned TSA endpoint whose pinned root validated the
    token; `query_sha256` is recomputed as the SHA-256 of the DER TimeStampReq built from
    `checkpoint_hash` and the nonce echoed in the token TSTInfo (as sent by `openssl ts -query
    -digest <hash> -sha256 -cert`).

`--require-anchor` makes a missing anchor a verification failure (`anchor_missing`, exit 3): it
covers both `--require-anchor` with a checkpoint and no `--anchor`, and `--require-anchor` without
`--checkpoint` (the anchor timestamps `checkpoint_hash`). Without `--require-anchor`, a
checkpoint-only verify keeps its original semantics (exit 0 when the chain and checkpoint verify)
and adds warning `external_anchor_absent`. `twin incident` anchors the final checkpoint
automatically and fails closed if no pinned TSA answers; it writes `checkpoint.tsr`,
`checkpoint.anchor.json` and verifies with `--require-anchor`. Manifest verification was checked
cross-version on OpenSSL 4.1.1 with canonical manifests: `results/boxd/hardening/anchors/
manifest-verify.log` records the OpenSSL version and rc=0 `manifest_checked=true` for `inc-4`,
`inc-5`, the P0/DigiCert/FreeTSA anchors and the test fixture; `edge-cases.log` records the
missing-anchor, missing-checkpoint, unpinned-PEM (`anchor_chain_untrusted`) and non-PEM
(`anchor_invalid`) cases.

### Exit codes

| Exit | Meaning |
|---:|---|
| 0 | verified anchored (checkpoint supplied and valid), or unanchored with explicit `--allow-unanchored` |
| 1 | verification failed (tamper, truncation, rewrite, bad signature, bad checkpoint) |
| 2 | usage / I/O error (unreadable file, invalid pubkey, bad args) |
| 3 | chain intact but **unanchored** (no checkpoint supplied), or `--require-anchor` with no `--anchor` or no `--checkpoint` — tail truncation is not detectable / external anchor missing |

Exit 3 fails closed on purpose: a script that only checks for exit 0 cannot silently accept an
unanchored ledger. `--allow-unanchored` exists for development and is labelled `OK (unanchored)`.

### Failure codes

| Code | Cause | Reported location |
|---|---|---|
| `empty_ledger` | no entries | — |
| `invalid_utf8`, `invalid_json` | corrupt line / schema mismatch / unknown field | `line` |
| `empty_line` | blank line inside the file | `line` |
| `unsupported_version` | entry `v != 1` | `line`, `seq` |
| `seq_mismatch` | reordered, removed, duplicated or inserted entry | `line`, `seq` |
| `prev_mismatch` | chain broken at this entry | `line`, `seq` |
| `payload_not_canonical` | payload contains a float / out-of-range integer | `line`, `seq` |
| `payload_hash_mismatch` | payload edited after sealing | `line`, `seq` |
| `entry_not_canonical`, `entry_hash_mismatch` | body field edited after sealing | `line`, `seq` |
| `key_mismatch` | entry signed with a different key than the pinned one | `line`, `seq` |
| `signature_invalid` | signature edited / wrong key / invalid encoding | `line`, `seq` |
| `invalid_time`, `invalid_field` | malformed time / empty kind, actor, case | `line`, `seq` |
| `case_mismatch` | `--case` mismatch or case changed mid-ledger | `line`, `seq` |
| `checkpoint_hash_mismatch` | checkpoint body edited after signing | — |
| `checkpoint_signature_invalid` | checkpoint signed with another key / bad encoding | — |
| `checkpoint_unsupported_version`, `checkpoint_invalid` | bad checkpoint fields | — |
| `checkpoint_case_mismatch` | checkpoint belongs to another case | — |
| `tail_truncation` | ledger has fewer entries than the checkpoint commits to | `seq` (first missing) |
| `ledger_longer_than_checkpoint` | entries appended after the checkpoint | `seq` (first uncovered) |
| `history_rewritten` | key-holder rewrote history; head hash differs from checkpoint | `seq` (checkpoint head) |
| `merkle_root_mismatch` | recomputed root differs from checkpoint root | `seq` (checkpoint head) |
| `anchor_missing` | `--require-anchor` given without `--anchor` (or without `--checkpoint`) | — |
| `anchor_invalid` | unreadable/malformed token, bad `openssl ts` output, or non-PEM/malformed `--tsa-root` input | — |
| `anchor_message_imprint_mismatch` | token `messageImprint` is not SHA-256(`checkpoint_hash`) (e.g. old token against a re-signed checkpoint) | — |
| `anchor_chain_untrusted` | token does not verify against the bundled pinned roots / pinned `--tsa-root`, or `--tsa-root` is a valid PEM whose certificate is not pinned | — |
| `anchor_time_invalid` | `genTime` missing/malformed or verification time outside the token validity | — |
| `anchor_signature_invalid` | token signature/certificate invalid (`openssl ts -verify` failure) | — |
| `anchor_manifest_mismatch` | manifest fields disagree with the token | — |

`--json` prints the full `Report` (`ok`, `anchored`, `externally_anchored`, `anchor`, `warnings`,
`entries`, `case`, `head_hash`, `merkle_root`, `checkpoint_tree_size`,
`failure{code,line,seq,message}`, `exit_code`, `pinned_key_fingerprint`) to stdout. `anchor` is
`null` or `{checkpoint_hash, gen_time, gen_time_unix, hash_alg, kind, manifest_checked, policy_oid,
token_bytes, token_sha256, tsa_root_sha256, tsa_subject}`.

## 7. Key custody and out-of-band pinning

- `twin keygen --out case-1` writes `case-1.key` (64-char hex seed, mode 0600) and `case-1.pub`.
  `*.key` and `keys/` are gitignored. Never commit, log, paste or record a seed.
- Pin the public key **out-of-band** before sealing: keep it in a separate trusted place (a different
  repository, a signed message, a printed card, the submission text) and pass it to the verifier via
  `--pubkey <hex>` or `--pubkey @/path/pinned.pub`. A key stored next to the ledger is not pinned —
  an attacker who swaps both the ledger and the adjacent key would otherwise pass.
- One key per case. Do not reuse a key across cases.
- The verifier rejects keys that are not valid Ed25519 points and uses `verify_strict` to reject
  malleable / small-order signatures.

## 8. Checkpoint anchoring (RFC 3161, implemented)

- Store `checkpoint.json` **outside** the ledger directory. Take a checkpoint at every phase
  (after capture, after acquisition, after analysis, at seal) so a key-holder rewrite is bounded to
  the last interval.
- **External trusted time:** `twin ledger anchor --checkpoint checkpoint.json --out checkpoint.tsr
  [--manifest checkpoint.anchor.json] [--tsa <url>] [--tsa-root <pem>]` sends an RFC 3161
  TimeStampReq over `checkpoint_hash` (SHA-256) and stores the TimeStampResp plus a manifest
  `{checkpoint_hash, gen_time, hash_alg, kind:"rfc3161", policy_oid, query_sha256, token_bytes,
  token_sha256, tsa_root_sha256, tsa_subject, tsa_url}`. The default fallback list is Sectigo
  HTTPS (`https://timestamp.sectigo.com`, primary), DigiCert HTTP (`http://timestamp.digicert.com`)
  and FreeTSA HTTPS (`https://freetsa.org/tsr`); the anchor fails closed if no pinned TSA answers
  or if the returned token does not verify. `twin ledger checkpoint --anchor <url|auto>
  --anchor-manifest <path>` can checkpoint and anchor in one call.
- **Pinned roots, offline verification:** `certs/tsa/` bundles the Sectigo USERTrust RSA root,
  DigiCert Trusted Root G4, DigiCert Assured ID Root CA and FreeTSA root; their DER SHA-256
  fingerprints are compiled into `src/anchor.rs` and `--tsa-root` is accepted only if every
  certificate in it matches a pinned fingerprint. `twin verify --anchor checkpoint.tsr
  [--tsa-root <pem>] [--anchor-manifest <json>] --require-anchor` verifies the token offline with
  the bundled `openssl` CLI: `messageImprint == SHA-256(checkpoint_hash)`, `genTime` valid, and
  `openssl ts -verify -digest <checkpoint_hash> -CAfile <pinned-root> -attime <genTime>`. A third
  party can verify the timestamp token with only the TSA root, without our Ed25519 key. Manifest
  comparison canonicalizes `tsa_subject` (DN spacing/type case) and verifies `policy_oid`,
  `tsa_url`, `query_sha256` and the other token fields; OpenSSL 4.1.1 re-verification is recorded in
  `results/boxd/hardening/anchors/manifest-verify.log`.
- **What the anchor proves:** that `checkpoint_hash` (and therefore the ledger prefix and its
  Merkle root, signed by the case key) existed at or before `genTime` according to the TSA. It does
  not prove the entries are truthful or that the case key was uncompromised before the first
  timestamp; a key-holder rewrite is detectable when the verifier holds an earlier anchored
  checkpoint/token copy. TSA proves existence/time, not truth. TSA root rotation requires updating
  the pinned roots; anchoring needs network access to the TSA at anchor time, verification does not.
- A root-only checkpoint cannot localize a key-holder rewrite to a single entry (it reports
  `history_rewritten` at the checkpoint head). Periodic checkpoints bound the rewrite window;
  inclusion proofs (`twin ledger proof`) let a verifier show one entry is included in a checkpoint
  root without shipping the whole ledger.
- Still out of scope: witness co-signing by a second key, a transparency log, HSM key custody.
  Measured live anchors over the P0 `checkpoint_hash` `c7cd6af1…9f90` on 2026-12-30: Sectigo
  HTTPS (`2026-12-30T07:42:56Z`, 6,637 B, `openssl ts -verify` OK), DigiCert HTTP
  (`2026-12-30T07:43:01Z`, 6,007 B, OK), FreeTSA HTTPS (`2026-12-30T07:43:02Z`, 4,662 B, OK);
  raw tokens/manifests/logs in `results/boxd/hardening/anchors/`.

## 9. Threat model

| Attack | Detected? | How |
|---|---|---|
| Edit a payload byte in one entry | Yes, exact line/seq | `payload_hash_mismatch` |
| Edit `kind`/`time`/`seq`/`prev` in one entry | Yes, exact line/seq | `seq_mismatch` / `entry_hash_mismatch` |
| Edit a signature byte | Yes, exact line/seq | `signature_invalid` |
| Reorder two entries | Yes, first out-of-order line | `seq_mismatch` |
| Delete a middle entry | Yes, at the gap | `seq_mismatch` |
| Duplicate an entry | Yes, at the duplicate | `seq_mismatch` |
| Truncate the tail | Yes **with checkpoint** (`tail_truncation`); unanchored → exit 3 | `entries.len() < tree_size` |
| Append entries after a checkpoint | Yes | `ledger_longer_than_checkpoint` |
| Edit + re-sign the whole chain with a different key | Yes, at entry 0 | `key_mismatch` (pinned key) |
| Edit + re-sign the whole chain with the **real** key | Yes **with an earlier checkpoint** | `history_rewritten` |
| Forge an appended entry with another key | Yes, at that line | `key_mismatch` |
| Tamper with the checkpoint body or signature | Yes | `checkpoint_hash_mismatch` / `checkpoint_signature_invalid` |
| Corrupt JSON / insert an empty line | Yes, exact line | `invalid_json` / `empty_line` |
| Replace the ledger and its adjacent key with attacker's own | Yes if the key is pinned out-of-band | pinned `--pubkey` |
| Key compromise **and** control of all checkpoint copies | **No** — out of scope | document, use per-case keys, anchor checkpoints externally |
| Rewrite the whole chain/checkpoint after a checkpoint was RFC 3161 timestamped | Yes, if the verifier holds the earlier `.tsr` + pinned TSA root | `anchor_message_imprint_mismatch` (token commits to the old `checkpoint_hash`) |
| Forge/replace a timestamp token, or trust an unpinned TSA/root | Yes | `anchor_signature_invalid` / `anchor_chain_untrusted` |
| TSA backdates or lies about time | Out of scope of the cryptography | TSA is a trusted time authority; pinned roots and public TSA accountability |
| Roll back to an older valid ledger + older valid checkpoint | No, unless newer checkpoints are kept/anchored | keep checkpoints per phase and anchor the latest |
| Denial of service / deletion of the whole file | Detected as failure (missing file / `empty_ledger`) | fail closed |

## 10. Tamper suite → test map (`tests/tamper.rs`, 33 tests)

| Attack / case | Test | Expected result |
|---|---|---|
| Clean ledger | `clean_ledger_verifies_anchored` | exit 0, `VERIFIED`; `twin ledger verify` alias works |
| Edit payload byte | `edit_payload_byte_fails_at_exact_entry` | exit 1, line=4 seq=3 `payload_hash_mismatch` |
| Edit kind byte | `edit_kind_byte_fails_at_exact_entry` | exit 1, line=3 seq=2 `entry_hash_mismatch` |
| Edit signature byte | `edit_signature_byte_fails_at_exact_entry` | exit 1, line=3 seq=2 `signature_invalid` |
| Reorder entries | `reorder_entries_fails_at_first_out_of_order_line` | exit 1, line=3 seq=3 `seq_mismatch` |
| Delete middle entry | `delete_middle_entry_fails_at_gap` | exit 1, line=3 seq=3 `seq_mismatch` |
| Duplicate last entry | `duplicate_last_entry_fails_at_exact_line` | exit 1, line=7 seq=5 `seq_mismatch` |
| Truncate tail | `truncate_tail_fails_with_checkpoint` | exit 1 `tail_truncation`, `missing seq 5..5` |
| Truncate tail, no checkpoint | `truncate_tail_without_checkpoint_is_unanchored` | exit 3 `UNANCHORED`; `--allow-unanchored` → exit 0 |
| Re-sign chain with wrong key | `resign_with_wrong_key_fails_at_entry_zero_and_pinning_is_why` | exit 1, line=1 seq=0 `key_mismatch`; attacker's own key → exit 0 (why pinning matters) |
| Key-holder rewrite | `tamper_and_resign_with_real_key_is_caught_by_checkpoint` | chain valid unanchored; checkpoint → `history_rewritten` |
| Forged append, wrong key | `forged_append_signed_with_wrong_key_fails_at_exact_line` | exit 1, line=7 seq=6 `key_mismatch` |
| Wrong pinned key | `wrong_pinned_pubkey_fails_at_entry_zero` | exit 1, line=1 seq=0 `key_mismatch` |
| Tampered checkpoint body/signature | `tampered_checkpoint_body_and_signature_fail` | `checkpoint_hash_mismatch` / `checkpoint_signature_invalid` |
| Checkpoint commits to more entries | `checkpoint_from_longer_ledger_detects_truncation_naming_missing_seq` | `tail_truncation`, `missing seq 6..6` |
| Entries appended after checkpoint | `ledger_longer_than_checkpoint_is_rejected` | `ledger_longer_than_checkpoint` |
| Corrupt JSON line | `corrupt_json_line_fails_at_exact_line` | exit 1, line=3 `invalid_json` |
| Machine-readable failure | `json_report_on_failure_is_machine_readable` | `ok:false`, `exit_code:1`, `failure{code,line,seq}` |
| Float payload on append | `float_payload_is_rejected_on_append` | exit 2, mentions floating-point |
| Append to tampered ledger | `append_refuses_tampered_ledger` | exit 2, `refusing to append` |
| Wrong `--case` | `case_option_mismatch_fails` | exit 1, line=1 seq=0 `case_mismatch` |
| RFC 3161 fixture anchored + manifest | `anchor_fixture_verifies_offline_externally_anchored` | exit 0, `externally_anchored=true`, `kind=rfc3161`, `manifest_checked=true`; checkpoint-only verify adds `external_anchor_absent` warning |
| Mutated timestamp token | `anchor_mutated_token_fails_anchor_signature_invalid` | exit 1, `anchor_signature_invalid` |
| Unpinned TSA root / unpinned token | `anchor_unpinned_root_and_unpinned_tsa_fail_chain_untrusted` | exit 1, `anchor_chain_untrusted` |
| Old token vs re-signed checkpoint | `anchor_old_token_vs_resigned_checkpoint_fails_message_imprint_mismatch` | exit 1, `anchor_message_imprint_mismatch` |
| `--require-anchor` with no token | `anchor_missing_with_require_anchor_fails_closed` | exit 3, `anchor_missing` |
| Anchor manifest mismatch | `anchor_manifest_mismatch_fails` | exit 1, `anchor_manifest_mismatch` |
| Manifest DN spacing variants (OpenSSL 3 `C = GB` / OpenSSL 4 `C=GB` / lowercase types) | `anchor_manifest_accepts_both_dn_spacing_variants` | exit 0, `manifest_checked=true` |
| Manifest `tsa_subject` mismatch | `anchor_manifest_tsa_subject_mismatch_fails` | exit 1, `anchor_manifest_mismatch` |
| Manifest `policy_oid` mismatch | `anchor_manifest_policy_oid_mismatch_fails` | exit 1, `anchor_manifest_mismatch` |
| Manifest `tsa_url` mismatch (unknown endpoint / wrong pinned root) | `anchor_manifest_tsa_url_mismatch_fails` | exit 1, `anchor_manifest_mismatch` |
| Manifest `query_sha256` mismatch | `anchor_manifest_query_sha256_mismatch_fails` | exit 1, `anchor_manifest_mismatch` |
| `--require-anchor` with no `--checkpoint` | `anchor_require_without_checkpoint_exits_3_anchor_missing` | exit 3, `anchor_missing` |

Raw output: `results/local/tamper-suite.txt`. Clean-shell run: `results/local/demo-run.txt`
(19/19 checks). Independent Python verifier cross-check: `scripts/verify_reference.py` and
`tests/ledger_roundtrip.rs::reference_verifier_accepts_clean_ledger_and_rejects_tamper`.

## 11. CLI reference (ledger + verify)

```text
twin keygen --out <prefix>
twin pubkey --key <prefix>.key
twin verify --ledger <file> --pubkey <hex|@file> [--checkpoint <file>] [--case <id>] [--allow-unanchored]
            [--anchor <checkpoint.tsr>] [--tsa-root <pinned-root.pem>] [--anchor-manifest <json>] [--require-anchor] [--json]
twin ledger init       --ledger <file> --case <id> --key <file> [--actor <name>] [--payload <json>] [--time <ts>]
twin ledger append     --ledger <file> --key <file> --kind <kind> --payload <json> [--actor <name>] [--time <ts>]
twin ledger checkpoint --ledger <file> --key <file> --out <file> [--time <ts>] [--anchor <url|auto>] [--anchor-manifest <json>] [--tsa-root <pem>] [--json]
twin ledger anchor --checkpoint <checkpoint.json> --out <checkpoint.tsr> [--manifest <json>] [--tsa <url>] [--tsa-root <pem>] [--json]
twin ledger show       --ledger <file> [--json]
twin ledger proof      --ledger <file> --seq <n> [--out <file>]
twin ledger verify     <same as twin verify>
twin ledger bench      [--entries 1000]
```

`--time` exists for reproducible tests; the CLI defaults to the system UTC clock.

## 12. Implementation notes and limits

- Single-writer assumption: `twin ledger append` re-reads and re-verifies the whole ledger, then
  appends one line and `fsync`s. Concurrent writers to the same case are not supported (use one
  operator process per case).
- `append` is O(n) because it verifies before extending (safe default); `twin ledger bench` measures
  the in-process `make_entry` + write cost separately and labels it local-only.
- `twin verify` reads the whole ledger into memory; case ledgers are small (tens to hundreds of
  entries). Merkle inclusion proofs let a verifier check one entry without the whole file.
- Entry/checkpoint `time` fields are operator-supplied wall-clock UTC strings; they are not trusted
  time. Use `twin ledger anchor` (RFC 3161) for externally attested trusted time over a checkpoint.
  Anchor verification uses the local `openssl` CLI and the pinned roots in `certs/tsa/`; manifests
  are cross-checked with canonical DN comparison and the token nonce (OpenSSL 4.1.1 recorded in
  `results/boxd/hardening/anchors/manifest-verify.log`).
- The reference verifier is intentionally slow (pure-Python Ed25519) and meant for cross-checking
  small ledgers, not for bulk verification.

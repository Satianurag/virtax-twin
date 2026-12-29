# Evidence ledger, checkpoints and offline verifier

Specification for the Virtax Twin case ledger (`ledger.jsonl`), signed Merkle checkpoints
(`checkpoint.json`) and the offline verifier (`twin verify`). Implemented in `src/ledger.rs`,
`src/verify.rs`, `src/merkle.rs`, `src/canonical.rs`; independently re-implemented in
`scripts/verify_reference.py` and tested by `tests/tamper.rs` (21 cases), `tests/ledger_roundtrip.rs`
and `tests/merkle_vectors.rs`.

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
`--case <id>`, `--allow-unanchored`, `--json`.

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

### Exit codes

| Exit | Meaning |
|---:|---|
| 0 | verified anchored (checkpoint supplied and valid), or unanchored with explicit `--allow-unanchored` |
| 1 | verification failed (tamper, truncation, rewrite, bad signature, bad checkpoint) |
| 2 | usage / I/O error (unreadable file, invalid pubkey, bad args) |
| 3 | chain intact but **unanchored** (no checkpoint supplied) — tail truncation is not detectable |
| 4 | stage stub plan printed (`replay`, `contain`, `remediate` plan-only) |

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

`--json` prints the full `Report` (`ok`, `anchored`, `entries`, `case`, `head_hash`, `merkle_root`,
`checkpoint_tree_size`, `failure{code,line,seq,message}`, `exit_code`,
`pinned_key_fingerprint`) to stdout.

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

## 8. Checkpoint anchoring

- Store `checkpoint.json` **outside** the ledger directory. Take a checkpoint at every phase
  (after capture, after acquisition, after analysis, at seal) so a key-holder rewrite is bounded to
  the last interval.
- Anchor the checkpoint hash out-of-band: commit it in a separate repo, email it, post it to a
  notary, or (P2) obtain an RFC 3161 timestamp over `checkpoint_hash`.
- A root-only checkpoint cannot localize a key-holder rewrite to a single entry (it reports
  `history_rewritten` at the checkpoint head). Periodic checkpoints bound the rewrite window;
  inclusion proofs (`twin ledger proof`) let a verifier show one entry is included in a checkpoint
  root without shipping the whole ledger.
- Future work (P2, not implemented): RFC 3161 timestamps, witness co-signing by a second key,
  checkpoint transparency log.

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
| Roll back to an older valid ledger + older valid checkpoint | No, unless newer checkpoints are kept/anchored | keep checkpoints per phase and anchor the latest |
| Denial of service / deletion of the whole file | Detected as failure (missing file / `empty_ledger`) | fail closed |

## 10. Tamper suite → test map (`tests/tamper.rs`, 21 tests)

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

Raw output: `results/local/tamper-suite.txt`. Clean-shell run: `results/local/demo-run.txt`
(19/19 checks). Independent Python verifier cross-check: `scripts/verify_reference.py` and
`tests/ledger_roundtrip.rs::reference_verifier_accepts_clean_ledger_and_rejects_tamper`.

## 11. CLI reference (ledger + verify)

```text
twin keygen --out <prefix>
twin pubkey --key <prefix>.key
twin verify --ledger <file> --pubkey <hex|@file> [--checkpoint <file>] [--case <id>] [--allow-unanchored] [--json]
twin ledger init       --ledger <file> --case <id> --key <file> [--actor <name>] [--payload <json>] [--time <ts>]
twin ledger append     --ledger <file> --key <file> --kind <kind> --payload <json> [--actor <name>] [--time <ts>]
twin ledger checkpoint --ledger <file> --key <file> --out <file> [--time <ts>] [--json]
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
- Timestamps are operator-supplied wall-clock UTC strings; they are not trusted time. Use an external
  anchor (RFC 3161, P2) if trusted time is required.
- The reference verifier is intentionally slow (pure-Python Ed25519) and meant for cross-checking
  small ledgers, not for bulk verification.

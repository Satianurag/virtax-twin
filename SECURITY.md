# Security policy and threat model — Virtax Twin

## Status and scope

This repository is a working implementation (2026-12-30): the evidence ledger, offline verifier,
RFC 3161 anchor client/verifier, `twin-memcap` full-zero acquisition (AVML 0.22.0 coverage mode as
fallback), dual YARA 4.6.0 + YARA-X 1.25.0 analysis and all boxd/virtax stages `capture`, `fork`,
`acquire`, `analyze`, `marker-check`, `replay`, `contain`, `remediate` are real, plus the
one-command `twin incident` loop. One controlled loop ran on boxd machine `twin-a` (N=1, 2026-12-29;
`results/boxd/`, `evidence/p0/`); N=20 replay, containment and remediation runs plus one-command
incident runs ran on `twin-b` (EFI Debian 13 victim, 2026-12-29/30; `results/boxd/replay.csv`,
`containment.csv`, `remediation.csv`, `results/boxd/incident/`). Hardening runs (2026-12-30) added
N=20 dedicated-network isolation + 3×3 controls, N=20 full-zero System RAM coverage, N=20
`twin contain --isolate` unplug/restore, N=20 cold-boot clean-memory proofs, and live RFC 3161
anchors on the P0 checkpoint (`results/boxd/hardening/`).

## Reporting a vulnerability

- Open a private GitHub security advisory on the public repository once it is published, or contact
  the maintainer directly. Do not open a public issue for an exploitable defect in the verifier or the
  ledger format.
- Include: affected version/commit, a minimal reproducer (ledger line + command), and expected vs
  actual output. Never attach real incident data, memory dumps, or private keys.
- This is a hackathon project with no bug bounty and no SLA.

## What the ledger does and does not protect

The ledger is **tamper-evident, not tamper-proof** (see `docs/ledger.md`).

Protected (tested in `tests/tamper.rs`):

- editing any payload, kind, time, seq, prev, key or signature byte fails at the exact line/seq;
- reordering, deleting, duplicating or inserting entries fails at the exact line/seq;
- tail truncation fails when a signed Merkle checkpoint is supplied;
- re-signing the whole chain with a different key fails at entry 0 when the original public key is
  pinned out-of-band;
- a key holder rewriting history is caught by a checkpoint taken before the rewrite;
- a tampered checkpoint body or signature is rejected;
- an RFC 3161 timestamp token is verified offline against pinned TSA roots (DER SHA-256 fingerprints
  compiled into `src/anchor.rs`; a `--tsa-root` PEM is accepted only if every certificate matches a
  pinned fingerprint), `messageImprint == SHA-256(checkpoint_hash)`, and `openssl ts -verify` with
  `-attime genTime`; an unpinned root or token fails `anchor_chain_untrusted` (malformed/non-PEM
  input fails `anchor_invalid`);
- an anchor manifest is cross-checked against the token: `checkpoint_hash`, `gen_time`,
  `token_sha256`, `token_bytes`, `tsa_subject` (canonical DN: whitespace around `=`/`,` normalized,
  attribute types case-folded), `tsa_root_sha256`, `policy_oid`, `hash_alg`, `tsa_url` (must be a
  known pinned TSA endpoint whose pinned root validated the token) and `query_sha256` (the DER
  TimeStampReq rebuilt from `checkpoint_hash` plus the nonce echoed in the token TSTInfo);
- `--require-anchor` fails closed with exit 3 `anchor_missing` when no anchor is supplied (with or
  without a checkpoint).

Not protected (documented limits):

- **Signing-key compromise:** an attacker who holds the case key can rewrite the chain and sign a new
  checkpoint. Anchor checkpoints outside the ledger directory (separate repo, email, printed card,
  RFC 3161 timestamp token + manifest verified offline with pinned TSA roots) to bound this; use one
  key per case and keep it off shared storage. The anchor manifest is not signed: it is a convenience
  binding recomputed against the token and pinned roots, so trust comes from the token + pinned root,
  not the manifest file.
- **Checkpoint-store compromise plus key compromise:** if both are attacker-controlled, nothing in
  the ledger can detect the rewrite.
- **Verifier trust:** `twin verify` never trusts a public key found inside the ledger folder. Pass
  the pinned key with `--pubkey <hex>` or `--pubkey @/path/to/pinned.pub` from a trusted source.
- **Availability:** truncation without a checkpoint is reported as `UNANCHORED` (exit 3), not as
  verified. Do not script around exit 3.
- **Local microbenchmark numbers** in `results/local/` are not security or Tier-1 evidence.

## Key custody

- `twin keygen --out <prefix>` writes `<prefix>.key` (64-char hex Ed25519 seed, mode 0600) and
  `<prefix>.pub` (public key). `*.key` and `keys/` are gitignored — never commit a seed, never paste
  it into a report, issue, or video.
- Pin `<prefix>.pub` out-of-band before sealing: commit it to a separate trusted location, record its
  fingerprint (`twin pubkey --key <prefix>.key`), or hand it to the verifier through a separate
  channel. A public key sitting next to the ledger is not pinned.
- Write `checkpoint.json` outside the ledger directory and keep copies from each phase (after
  capture, after acquisition, at seal) so a rewrite window is bounded.

## Memory dumps, secrets and malware safety

- Memory dumps contain credentials, personal data and possibly real malware. **Never commit dumps or
  raw evidence to git** (`*.lime`, `*.raw`, `*.dmp`, `*.mem`, `dumps/` are gitignored).
- Encrypt dumps at rest (e.g. `age`/`gpg` with a per-case key) before they leave the boxd host; keep
  them off the virtax pool; delete per-case forks, dumps and temporary copies after hashing and
  retention expiry; record the retention/delete action in the case ledger.
- Run analysis in an isolated analyst OCI machine with `--egress eth0=none`, on a fresh network with
  no public ports. The 2026-12-29 P0 run and the hardening analysis ran `twin analyze` on the boxd
  host (`analyst_location: boxd-host` in the ledger); the isolated analyst OCI machine is planned
  packaging (`TODO(evidence)`).
- The default acquisition is `twin-memcap` 1.0.0 full-zero: a LiME image of every byte of every
  System RAM range including zero pages (2,147,085,408 B = 2,147,085,312 System RAM + 96 header
  bytes on the OCI guest, 3 records, omitted ranges 0; no MMIO holes), with a coverage manifest and
  `coverage_sha256` in the ledger. `--tool avml` and cold-boot proof dumps use AVML 0.22.0 coverage
  mode: it elides all-zero 16 MiB blocks and fails closed if an elided System RAM chunk is non-zero
  when checked (the 3,072 B low-memory kcore gap `0x9f000–0x9fbff` is all-zero via `/dev/mem`). The
  dump is a fork-acquired replica of System RAM, not the original's memory at capture time; the
  point is retained as primary evidence.
- **Never use real malware or a real C2.** The controlled scenario uses a benign beacon
  (`scenario/beacon/beacon.c`) and a local mock listener (`scenario/mock_c2/mock_c2.py`) only.
- Only run the workflow against machines you own or are explicitly authorized to investigate. The
  repository grants no authorization and makes no legal-admissibility claim.
- No admissibility / chain-of-custody certification claim: the ledger is a tamper-evident integrity
  record that supports custody documentation; custody remains a human process.

## Container / command hygiene

- All stages (`capture`, `fork`, `acquire`, `analyze`, `marker-check`, `replay`, `contain`,
  `remediate`, `incident`) execute explicit `vx` commands against the configured cluster; for EFI
  machines the Guest transport uses host→guest SSH with the operator's key (`~/.ssh/twin_efi` by
  default) and `sudo bash -s` inside the disposable guest. Secrets (API key, tokens, case signing
  key) are never written into ledger entries, stage JSON, evidence CSVs or logs; the case key stays
  0600 on the boxd host (in the case dir, never copied into `results/`) and is never committed.
- `twin fork` refuses any egress rule other than `eth0=none` unless `--allow-non-none` is passed
  (negative-control twins only). Do not remove that guard.
- `twin ledger append` re-verifies the whole chain before appending and refuses to extend a ledger
  that fails verification.
- `twin verify` fails closed: exit 0 only when anchored (checkpoint supplied and valid), or when
  `--allow-unanchored` is explicitly passed for a chain-only check.

## Dependencies

- Rust crates are pinned by `Cargo.lock`; licences are listed in `NOTICE`. `cargo audit` is
  recommended before submission (TODO(evidence): record the audit output in `results/local/`).
- Third-party tools (AVML 0.22.0, Volatility 3 2.28.2, YARA 4.6.0, YARA-X 1.25.0, LiME,
  `twin-memcap` 1.0.0, OWASP Juice Shop / DVWA) run as separate images/tools under their own
  licences; the P0 and hardening runs recorded tool/ISF/rules hashes in `results/boxd/` and
  `evidence/p0/`. RFC 3161 anchor verification uses the local `openssl` CLI (OpenSSL 4.1.1 recorded
  in `results/boxd/hardening/anchors/manifest-verify.log`) and the pinned roots in `certs/tsa/`. The
  pinned Juice Shop image was shell-less, so the DVWA fallback was used and recorded; Juice Shop is
  not claimed for that run.

# Security policy and threat model — Virtax Twin

## Status and scope

This repository is a working implementation (2026-12-30): the evidence ledger, offline verifier and
all boxd/virtax stages `capture`, `fork`, `acquire`, `analyze`, `marker-check`, `replay`, `contain`
and `remediate` are real, plus the one-command `twin incident` loop. One controlled loop ran on
boxd machine `twin-a` (N=1, 2026-12-29; `results/boxd/`, `evidence/p0/`); N=20 replay, containment
and remediation runs plus one-command incident runs ran on `twin-b` (EFI Debian 13 victim,
2026-12-29/30; `results/boxd/replay.csv`, `containment.csv`, `remediation.csv`, `results/boxd/incident/`).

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
- a tampered checkpoint body or signature is rejected.

Not protected (documented limits):

- **Signing-key compromise:** an attacker who holds the case key can rewrite the chain and sign a new
  checkpoint. Anchor checkpoints outside the ledger directory (separate repo, email, printed card,
  future RFC 3161 timestamp) to bound this; use one key per case and keep it off shared storage.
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
  no public ports. The 2026-12-29 P0 run ran `twin analyze` on the boxd host (`analyst_location:
  boxd-host` in the ledger); the isolated analyst OCI machine is planned packaging (`TODO(evidence)`).
  The acquired dump is a LiME image of non-zero physical ranges (AVML elides all-zero 16 MiB blocks),
  not a full RAM image; the point is retained as primary evidence.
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
- Third-party tools (AVML 0.21.0, Volatility 3 2.28.2, YARA 4.5.0, LiME, OWASP Juice Shop / DVWA)
  run as separate images/tools under their own licences; the P0 run recorded tool/ISF/rules hashes
  in `results/boxd/` and `evidence/p0/`. The pinned Juice Shop image was shell-less, so the DVWA
  fallback was used and recorded; Juice Shop is not claimed for that run.

# Demo script — ≤ 3:00 (hard cap 180 s)

Screen recording of a **real run** on the boxd machine (`twin-a`, stock virtax 0.1.26, single node),
not slides. Every `TODO(evidence)` below must be replaced with the measured value from
`results/boxd/` before recording; every number on screen carries N, host and steal. The 2026-12-29
P0 run gives N=1 values for capture/fork/acquire/analyze and controls; repeated trials, failure
injection, replay, containment and remediation are still `TODO(evidence)` before recording. Wording must pass
`python3 scripts/check_claims.py` and match `docs/claims.md`.

## Timeline (sums to 180 s — do not exceed)

| Time | Length | Beat | On screen | Narration (draft) |
|---|---:|---|---|---|
| 0:00–0:10 | 10 s | Hook + what it is | Title card: **Virtax Twin**; the HOME-117 §6 claim sentence + qualifier | "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, acquires and analyses memory inside it, replays the attack on branches, proves the fix in a patched twin, and verifies the evidence offline. Agentless on the original; acquisition runs inside the fork." |
| 0:10–0:25 | 15 s | Problem / status quo | 3 bullets: hyperscaler disk snapshots (EBS-style) are disk-only; EDR needs an in-guest agent; boxd cloud snapshots/checkpoints are dev-workflow features, not an IR acquisition/evidence/replay workflow. Footer: "no shipping product we found does this full loop (checked 2026-12-29; adjacent tools cover parts)" | "Snapshots and EDR each cover part of incident response. We could not find a shipping product that does the full loop on a live machine without an agent on the original." |
| 0:25–0:45 | 20 s | Controlled scenario | Terminal: victim OCI machine with pinned vulnerable app (DVWA `dae203fe…37daa7`, Juice Shop fallback; digest in `scenario/ground_truth.json`), benign beacon `TWIN_BENIGN_BEACON_MARKER_7f3a9c`, persistence `/etc/cron.d/twin-beacon`, mock C2 on `replay-open`. Banner: "Controlled scenario — benign beacon, never real malware." | "This is a controlled lab scenario: a deliberately vulnerable open-source app, a compiled benign beacon, a benign cron fixture, and a local mock C2. No real malware." |
| 0:45–1:10 | 25 s | Capture + fork (timer) | `twin capture` → point id, pause `TODO(evidence)` ms (P0 N=1: 5 ms); `twin fork ... --egress eth0=none` → twin id, fork-to-running `TODO(evidence)` ms (P0 N=1: 127 ms); `vx machine get $TWIN` shows `out: nothing`; inside twin: `curl` timeout, DNS NXDOMAIN; split-screen negative control R2 reaches internet. | "One point of the live machine, pinned. Forked from the point onto a fresh network with egress none — [N] milliseconds — and the twin can't reach the internet, while the control twin can." |
| 1:10–1:35 | 25 s | In-fork acquisition + failure injection | `twin acquire`: AVML running inside the fork; **failure injection**: `kill -9` the fork VMM mid-acquisition → dump discarded → re-fork from the retained point → acquisition succeeds; sha256 in-fork == out-of-fork; marker check `provenance_marker_ok=true`; point retained as primary evidence. | "AVML runs inside the disposable fork. We kill the fork mid-dump — the original is untouched; we fork again from the same point and the dump hash matches. The point stays as primary evidence; the dump is a fork-acquired replica." |
| 1:35–1:55 | 20 s | Analysis | `twin analyze`: Vol3 `banners`, `linux.pslist`, `linux.bash`, `linux.sockstat`; YARA hit `Twin_Benign_Beacon_Strings`; ISF sha256 `2cb4b7d0…30d52`; ground truth `TODO(evidence)/TODO(evidence)` runs (P0 N=1: 1/1, analyst host `twin-a`); `malfind` empty (userland beacon, recorded honestly). | "Volatility 3 and YARA — on the boxd host in the P0 run — find the beacon process, the shell history, the C2 socket attempt and the YARA marker, matching ground truth in [X]/[Y] runs." |
| 1:55–2:15 | 20 s | Branching replay | Three twins from one point: R1 on `twin-isolated` `--egress eth0=none` → attempts blocked; R2 on `replay-open` `--egress eth0=all` → ACK logged; R1b on `replay-open` `--egress eth0=none` → still reaches mock C2 (same-network probe); conntrack method shown; differential `TODO(evidence)/TODO(evidence)`. | "Three twins from the same point: the isolated one can't reach the mock C2; the control on the C2 network gets ACKs. The same-network probe shows why a separate network is required — egress rules are outbound-internet only." |
| 2:15–2:30 | 15 s | Containment | `twin contain`: `vx machine egress victim eth0 --none`; `curl` blocked, DNS NXDOMAIN; original still serves HTTP 200; note on screen: "same-network peers still reachable — unplug/network move for lateral isolation". | "Containment cuts the original's outbound internet immediately, without restarting it. It's outbound-only, so peer isolation is a separate network or an unplug." |
| 2:30–2:42 | 12 s | Remediation proof | `twin remediate`: patch in a twin; probe fails on patched proof fork, passes on unpatched twin; original untouched (API/events + probe). | "The fix is proven in a patched twin — probe fails on the patched fork, passes on the unpatched one; the original is never touched." |
| 2:42–2:55 | 13 s | Ledger verify + tamper test | `twin ledger checkpoint` → `twin verify --pubkey @pinned.pub --checkpoint checkpoint.json` → `VERIFIED`; then edit one payload byte → `FAIL line=4 seq=3 code=payload_hash_mismatch`; truncate tail → `tail_truncation missing seq …`; re-sign with wrong key → `key_mismatch line=1 seq=0`. | "Every stage is a hash-chained Ed25519 entry. Offline verify with a pinned key passes; edit a byte, cut the tail, or re-sign with another key and it fails at the exact entry." |
| 2:55–3:00 | 5 s | Numbers + limits + repo | Final card: table (N, median, p95, worst, host/steal) filled from `results/boxd/`; limits: OCI Linux, single node, tamper-evident not tamper-proof, key pinned out-of-band; repo URL; "What is new: the integrated loop". | "Raw logs, the tamper suite and the exact commands are in the repo. Limits: single-node OCI Linux, tamper-evident not tamper-proof, pinned key and checkpoint." |

**Total: 180 s.** If a segment runs long, cut the R1b narration and show it as an on-screen caption;
never exceed 3:00.

## On-screen wording checklist (before recording)

- [ ] Claim sentence is the HOME-117 §6 sentence (or shorter variant), with the date and the "we found"
      scope intact; qualifier "agentless on the original; acquisition runs inside the fork" visible
      whenever "agentless" appears.
- [ ] No forbidden phrase from `docs/claims.md` §Never-say: no "no equivalent anywhere", "first ever",
      "only possible with virtax", "court-admissible", "tamper-proof", "agentless memory acquisition",
      "isolates the machine", "cloud snapshots are disk-only", "virtax 0.1.26 is Apache-2.0",
      "virtax App manifest", "works on Windows Server".
- [ ] Tri-licence wording on the licence card if shown: "Twin Apache-2.0; virtax 0.1.26 edge
      Apache-2.0, core PolyForm Noncommercial 1.0.0 + Small Company Exception, kernel GPL-2.0-only."
- [ ] Every number on screen has N, host and steal, and matches `results/boxd/` + README table.
- [ ] No API keys, tokens, seeds (`*.key`), dumps, or real incident data visible in any terminal
      scrollback; use a clean shell and a fresh case key; blur/avoid `VIRTAX_API_KEY`.
- [ ] Banner "Controlled scenario — benign beacon, never real malware" during the scenario segment.
- [ ] Timer visible during capture/fork/acquisition; failure injection labelled.
- [ ] Raw logs referenced in the video are committed under `results/boxd/`; video link (YouTube,
      Loom or file) ≤ 3:00 and accessible before submission.

## Recording setup

- Resolution 1920×1080, terminal font ≥ 16 pt, dark theme; record on the boxd machine over SSH with a
  large window, or locally against the boxd host via SSH tunnel.
- Keep a stopwatch overlay; do one dry run with `TODO(evidence)` placeholders, then record after the
  numbers are filled from `results/boxd/`.
- Two takes are enough: the edit is about clarity, not polish (judges discount presentation).

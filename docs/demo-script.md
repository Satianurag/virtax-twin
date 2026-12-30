# Demo script — ≤ 3:00 (hard cap 180 s)

Screen recording of a **real run** on the boxd machine (`twin-a` OCI and `twin-b` EFI, stock virtax
0.1.26, single node), not slides. Numbers below are filled from `results/boxd/` (host + N on screen).
Measured today: N=100 capture/fork and N=20 acquisition/analysis on twin-a (2026-12-29/30, steal
0.02%), failure injection on twin-a, and N=20 replay/containment/remediation on twin-b EFI
(2026-12-29/30). The one-command driver is `twin incident --scenario dvwa-beacon --case <dir>` on
twin-b; the video is recorded (`docs/media/virtax-twin-demo.mp4`, 174.0 s, 1280x720, H.264, rendered by `make video`), public CI is green ([run 52681455871](https://github.com/Satianurag/virtax-twin/actions/runs/52681455871)), and OCI image packaging remains `TODO(evidence)`.
Wording must pass `python3 scripts/check_claims.py` and match `docs/claims.md`.

## Timeline (sums to 180 s — do not exceed)

| Time | Length | Beat | On screen | Narration (draft) |
|---|---:|---|---|---|
| 0:00–0:10 | 10 s | Hook + what it is | Title card: **Virtax Twin**; the HOME-117 §6 claim sentence + qualifier | "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, acquires and analyses memory inside it, replays the attack on branches, proves the fix in a patched twin, and verifies the evidence offline. Agentless on the original; acquisition runs inside the fork." |
| 0:10–0:25 | 15 s | Problem / status quo | 3 bullets: hyperscaler disk snapshots (EBS-style) are disk-only; EDR needs an in-guest agent; boxd cloud snapshots/checkpoints are dev-workflow features, not an IR acquisition/evidence/replay workflow. Footer: "no shipping product we found does this full loop (checked 2026-12-29; adjacent tools cover parts)" | "Snapshots and EDR each cover part of incident response. We could not find a shipping product that does the full loop on a live machine without an agent on the original." |
| 0:25–0:45 | 20 s | Controlled scenario | Terminal: victim OCI machine with pinned vulnerable app (DVWA `dae203fe…37daa7`, Juice Shop fallback; digest in `scenario/ground_truth.json`), benign beacon `TWIN_BENIGN_BEACON_MARKER_7f3a9c`, persistence `/etc/cron.d/twin-beacon`, mock C2 on `replay-open`. Banner: "Controlled scenario — benign beacon, never real malware." | "This is a controlled lab scenario: a deliberately vulnerable open-source app, a compiled benign beacon, a benign cron fixture, and a local mock C2. No real malware." |
| 0:45–1:10 | 25 s | Capture + fork (timer) | `twin capture` → point id, pause **5 ms median / 8 p95 / 9 worst** (twin-a N=100, steal 0.02%); `twin fork ... --egress eth0=none` → twin id, fork-to-running **98 ms median / 121 p95 / 141 worst** (twin-a N=100); `vx machine get $TWIN` shows `out: nothing`; inside twin: `curl` timeout, DNS NXDOMAIN; split-screen negative control R2 reaches internet. | "One point of the live machine, pinned. Forked from the point onto a fresh network with egress none — 98 milliseconds median over 100 trials on twin-a — and the twin can't reach the internet, while the control twin can." |
| 1:10–1:35 | 25 s | In-fork acquisition + failure injection | `twin acquire`: AVML running inside the fork (twin-a N=20: wall **30,666 ms median**, 20/20 hash-match + marker); **failure injection**: `kill -9` the fork VMM 1.2 s into AVML → acquire rc=1, no dump copied → re-fork 7.2 s + retry acquire 50.2 s → succeeds, hash + marker OK; original HTTP 200 untouched; sha256 in-fork == out-of-fork; `provenance_marker_ok=true`; point retained as primary evidence. | "AVML runs inside the disposable fork. We kill the fork mid-dump — the original is untouched; we fork again from the same point and the dump hash matches. The point stays as primary evidence; the dump is a fork-acquired replica." |
| 1:35–1:55 | 20 s | Analysis | `twin analyze`: Vol3 `banners`, `linux.pslist`, `linux.bash`, `linux.sockstat`; YARA hit `Twin_Benign_Beacon_Strings`; twin-a ISF sha256 `2cb4b7d0…30d52` (twin-b EFI ISF `a4c9265a…`); ground truth **15/20** full match on twin-a N=20 (banner/pslist/bash/malfind/YARA 20/20; `linux.sockstat` 15/20 — timing-sensitive), EFI ground truth true; analyst host `twin-a`/`twin-b`; `malfind` empty (userland beacon, recorded honestly). | "Volatility 3 and YARA — on the boxd host — find the beacon process, the shell history, the C2 socket attempt and the YARA marker: 15 of 20 runs matched the full ground truth on twin-a, with the socket row timing-sensitive; every other check matched 20 of 20." |
| 1:55–2:15 | 20 s | Branching replay | Three twins from one point: R1 fresh isolated net `--egress eth0=none` → 3 attempts, 0 answered; R2 control net `--egress eth0=all` → 6–7 attempts, 6–7 ACKs; R1b control net `--egress eth0=none` → still reaches mock C2 (same-network probe); `conntrack -F` shown; differential **20/20** on twin-b EFI. | "Three twins from the same point: the isolated one can't reach the mock C2; the control on the C2 network gets ACKs. The same-network probe shows why a separate network is required — egress rules are outbound-internet only. 20 of 20 runs on twin-b." |
| 2:15–2:30 | 15 s | Containment | `twin contain`: `vx machine egress victim eth0 --none` (flip 6–10 ms); `curl` `blocked_timeout`, DNS `nxdomain` (after cache flush); original still serves HTTP 200 and keeps running; same-network peer reachable 20/20 and mock C2 keeps ACKing the beacon while contained; note on screen: "outbound-internet only — not lateral isolation; unplug/network move for peer isolation"; **20/20** on twin-b EFI. | "Containment cuts the original's outbound internet immediately, without restarting it. It's outbound-only, so peer isolation is a separate network or an unplug." |
| 2:30–2:42 | 12 s | Remediation proof | `twin remediate`: patch in a twin (remove beacon, cron, beacon log); probe `beacon_absent_app_200` on patched proof fork vs `beacon_present_app_200` on unpatched twin; original untouched (pid, hashes, HTTP 200, `vx machine get` unchanged); YARA hits on patched memory recorded as measured (in-memory 0–1 rule hit, residual freed-page copies possible after warm reboot; pslist beacon 0); **20/20** differential, original untouched, rollback on twin-b EFI. | "The fix is proven in a patched twin — probe fails on the patched fork, passes on the unpatched one; the original is never touched." |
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

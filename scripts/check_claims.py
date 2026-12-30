#!/usr/bin/env python3
"""Claim-discipline guard for the public docs.

Fails when a forbidden phrase appears in public docs (unless explicitly negated on the same line)
or when a required sentence/wording is missing. `docs/claims.md` and `docs/demo-script.md` are
excluded because they intentionally list the forbidden phrases as a never-say list / checklist.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import video_content  # noqa: E402  (on-screen text for the demo video)

PUBLIC_DOCS = [
    "README.md",
    "SECURITY.md",
    "NOTICE",
    "docs/architecture.md",
    "docs/ledger.md",
    "docs/isolation.md",
    "docs/evidence-program.md",
    "docs/scenario.md",
    "docs/fresh-host-quickstart.md",
    "docs/quickstart-validation.md",
    "docs/submission.md",
]

FORBIDDEN = [
    "no equivalent anywhere",
    "first ever",
    "only possible with virtax",
    "zero competitors",
    "only product",
    "court-admissible",
    "legally admissible",
    "iso 27037 compliant",
    "certified chain of custody",
    "tamper-proof",
    "agentless memory acquisition",
    "agentless live incident response",
    "hypervisor hardware dump",
    "hypervisor-level memory dump",
    "no code runs in the guest",
    "bit-exact",
    "zero impact",
    "zero pause",
    "rootkit-proof",
    "immune to anti-forensics",
    "isolates the machine",
    "stops lateral movement",
    "automatically remediates production",
    "virtax 0.1.26 is apache-2.0",
    "virtax app manifest",
    "boxd ships it",
    "cloud snapshots are disk-only",
    "works on windows server",
    "replaces edr",
    "replaces volatility",
    "replaces velociraptor",
    "real attacker replay",
    "no software does this anywhere",
]

NEGATIONS = [
    "not ",
    "never ",
    "no ",
    "cannot ",
    "without ",
    "isn't ",
    "doesn't ",
    "do not ",
    "don't ",
    "neither ",
    "nor ",
    "rather than ",
    "instead of ",
    "must never",
    "must not",
]

REQUIRED = [
    (
        "README.md",
        "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, acquires and analyses memory inside it, replays the attack on branches, contains the original, proves the fix in a patched twin, and verifies the evidence offline; as of 2026-12-30, our sweep of vendor documentation, release notes and 155 public virtax repositories found no shipping product and no other public entry that performs all eight stages, though adjacent platforms and public virtax projects cover parts of the loop.",
        "HOME-134 §4 exact claim sentence",
    ),
    (
        "README.md",
        "results/prior-art/virtax-repos-scan-2026-12-30.json",
        "prior-art field-scan artifact link",
    ),
    (
        "README.md",
        "agentless on the original; acquisition runs inside the fork",
        "qualifier wording for agentless",
    ),
    (
        "README.md",
        "PolyForm Noncommercial 1.0.0",
        "tri-licence wording (core)",
    ),
    (
        "README.md",
        "GPL-2.0-only",
        "tri-licence wording (kernel)",
    ),
    ("README.md", "TODO(evidence)", "honest placeholders present"),
    (
        "docs/submission.md",
        "Virtax Twin turns a live virtax point into an egress-isolated forensic fork, acquires and analyses memory inside it, replays the attack on branches, contains the original, proves the fix in a patched twin, and verifies the evidence offline; as of 2026-12-30, our sweep of vendor documentation, release notes and 155 public virtax repositories found no shipping product and no other public entry that performs all eight stages, though adjacent platforms and public virtax projects cover parts of the loop.",
        "HOME-134 §4 exact claim sentence (submission sheet)",
    ),
    (
        "docs/submission.md",
        "agentless on the original; acquisition runs inside the fork",
        "qualifier wording for agentless (submission sheet)",
    ),
    ("docs/submission.md", "PolyForm Noncommercial 1.0.0", "tri-licence wording (core, submission sheet)"),
    ("docs/submission.md", "GPL-2.0-only", "tri-licence wording (kernel, submission sheet)"),
    ("docs/submission.md", "Built during the hackathon", "built-during-hackathon statement"),
    ("NOTICE", "Azin Tech Operating Company B.V.", "upstream required notice"),
    ("NOTICE", "PolyForm Noncommercial 1.0.0", "tri-licence wording (core)"),
    ("NOTICE", "GPL-2.0-only", "tri-licence wording (kernel)"),
    (
        "docs/claims.md",
        "point-proof (memory-resumed or explicit cold-fallback authorization)",
        "C21 pipeline includes point-proof",
    ),
    (
        "docs/claims.md",
        "historical 8-entry ledger",
        "historical 8-entry incident ledgers qualified (pre-point.proof)",
    ),
    ("docs/claims.md", "results/boxd/v127/README.md", "v0.1.27 fresh-lab claim cites results/boxd/v127"),
    ("docs/evidence-program.md", "results/boxd/v127/", "v0.1.27 fresh-lab results pointer"),
    ("docs/evidence-program.md", "point-proof", "incident pipeline includes point-proof"),
    ("README.md", "results/boxd/v127/", "v0.1.27 fresh-lab results pointer (README)"),
    ("docs/submission.md", "results/boxd/v127/", "v0.1.27 fresh-lab results pointer (submission)"),
]


def main() -> int:
    problems: list[str] = []
    checked = 0

    for rel in PUBLIC_DOCS:
        path = ROOT / rel
        if not path.exists():
            problems.append(f"missing public doc: {rel}")
            continue
        checked += 1
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            lowered = line.lower()
            for phrase in FORBIDDEN:
                start = 0
                while True:
                    idx = lowered.find(phrase, start)
                    if idx < 0:
                        break
                    window = lowered[max(0, idx - 40) : idx]
                    if not any(neg in window for neg in NEGATIONS):
                        problems.append(f"{rel}:{lineno}: forbidden phrase {phrase!r}: {line.strip()[:120]}")
                    start = idx + len(phrase)

    for rel, needle, label in REQUIRED:
        path = ROOT / rel
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        normalized = re.sub(r"\s+", " ", text)
        if re.sub(r"\s+", " ", needle) not in normalized:
            problems.append(f"{rel}: missing required {label}: {needle[:80]!r}")

    # Submission sheet: short/long "what you built" length limits (form caps).
    sub_path = ROOT / "docs/submission.md"
    if sub_path.exists():
        sub_text = sub_path.read_text(encoding="utf-8")
        for marker, limit in (("short", 400), ("long", 1500)):
            m = re.search(rf"<!-- {marker}:start -->\n(.*?)\n<!-- {marker}:end -->", sub_text, re.S)
            if not m:
                problems.append(f"docs/submission.md: missing {marker}:start/end markers")
            else:
                n = len(m.group(1).strip())
                if n > limit:
                    problems.append(f"docs/submission.md: {marker} text is {n} chars (limit {limit})")

    # Demo video on-screen text (scripts/video_content.py -> rendered by scripts/make-video.py).
    video_lines = [s for s in video_content.all_screen_text() if isinstance(s, str)]
    for line in video_lines:
        lowered = line.lower()
        for phrase in FORBIDDEN:
            start = 0
            while True:
                idx = lowered.find(phrase, start)
                if idx < 0:
                    break
                window = lowered[max(0, idx - 40) : idx]
                if not any(neg in window for neg in NEGATIONS):
                    problems.append(f"video: forbidden phrase {phrase!r}: {line.strip()[:120]}")
                start = idx + len(phrase)
    joined = re.sub(r"\s+", " ", " ".join(video_lines))
    if re.sub(r"\s+", " ", video_content.CLAIM_SENTENCE) not in joined:
        problems.append("video: missing the HOME-134 §4 exact claim sentence")
    if video_content.QUALIFIER.lower() not in joined.lower():
        problems.append("video: missing the qualifier 'agentless on the original; acquisition runs inside the fork'")
    for line in video_lines:
        if "TODO(evidence)" in line:
            problems.append(f"video: unmeasured placeholder on screen: {line.strip()[:120]}")
    if video_content.total_duration() > 180.0:
        problems.append(f"video: timeline {video_content.total_duration():.1f}s exceeds the 180 s hard cap")

    if problems:
        print(f"CLAIM CHECK FAILED ({len(problems)} problems; {checked} docs + {len(video_lines)} video strings scanned)")
        for p in problems:
            print("  - " + p)
        return 1
    print(
        f"CLAIM CHECK OK: {checked} public docs + {len(video_lines)} video strings scanned; "
        "no un-negated forbidden phrases; required wording present; video timeline "
        f"{video_content.total_duration():.1f}s <= 180s"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

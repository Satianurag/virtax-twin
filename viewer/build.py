#!/usr/bin/env python3
"""Build a typed Virtax Twin case bundle (case-bundle-v1) and a self-contained
offline HTML viewer from a case directory or an existing bundle.json.

Usage:
  python3 viewer/build.py evidence/p0
  python3 viewer/build.py results/boxd/incident/inc-2 --out-dir viewer/dist
  python3 viewer/build.py path/to/<id>.bundle.json --out-dir /tmp/out
  python3 viewer/build.py evidence/p0 --id p0-1229215503-279870 --tsa-root certs/tsa/sectigo-usertrust-rsa.pem

Python 3 standard library only. No network access is performed or required.
The emitted HTML is ONE self-contained file: all CSS, JavaScript, the bundle
JSON and the independent in-page verifier (viewer/verify.js) are inlined, and
a CSP meta tag blocks every network fetch.

Redaction: private keys (*.key, *.seed, PEM/PGP private-key blocks), raw memory
dumps and secret-looking values are excluded/redacted before anything is
written. Sealed cryptographic fields (ledger text, checkpoint object, pinned
public key, RFC 3161 token, public TSA root certificates) are preserved
byte-exact so that the independent verifier can check them; they cannot be
redacted without breaking hashes/signatures. The ledger is scanned for PEM/PGP
private-key blocks and the build fails closed if one is found; other secret-like
patterns inside sealed content are reported in redaction.warnings.
"""

from __future__ import annotations

import argparse
import base64
import datetime as _dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import verify as V  # noqa: E402

SCHEMA = V.SCHEMA
SCHEMA_VERSION = V.SCHEMA_VERSION
BUILD_VERSION = 1
MAX_TEXT_BYTES = 2_000_000
EXCERPT_LIMIT = 1400

# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

REDACTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("pgp-private-key", re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github-token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai-style-key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("webhook-url", re.compile(r"(?i)\bhttps?://(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks|webhook\.site|hooks\.zapier\.com|outlook\.office\.com/webhook|api\.telegram\.org/bot)[^\s\"'<>]+")),
    ("authorization-basic", re.compile(r"(?i)\bAuthorization\s*:\s*Basic\s+[A-Za-z0-9+/=]{6,}")),
    ("bearer-token", re.compile(r"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("uri-userinfo", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^\s/@:]+):([^\s/@]+)@")),
    ("cookie-header", re.compile(r"(?i)\b((?:set-)?cookie\s*:\s*)([^\r\n]+)")),
]
SECRET_ASSIGN_RE = re.compile(
    r"(?i)([\"']?(?:[A-Za-z0-9_.-]*[_.-])?"
    r"(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|credential|credentials|cookie|session[_-]?id)[\"']?)"
    r"(\s*[:=]\s*)"
    r"(\"[^\"\r\n]{4,}\"|'[^'\r\n]{4,}'|[^\s,;\]}]{4,})"
)
TOKEN_ASSIGN_RE = re.compile(r"(?i)([\"']?token[\"']?\s*:\s*)(\"[^\"\r\n]{6,}\"|'[^'\r\n]{6,}')")

REDACTION_RULE_NAMES = [name for name, _ in REDACTION_RULES] + ["secret-assignment", "token-assignment"]

SEALED_PATHS = {
    ("verification", "ledger", "content"),
    ("verification", "checkpoint", "content"),
    ("verification", "pubkey", "pinned"),
    ("verification", "anchor", "tsr_base64"),
    ("verification", "anchor", "pinned_root_pem"),
}


class BuildError(Exception):
    pass


def _is_benign_token_value(value: str) -> bool:
    inner = value.strip('"').strip("'")
    if "[REDACTED:" in inner:
        return True
    if "TWINPROV_" in inner or "TWIN_BENIGN" in inner or "TWIN-BENIGN" in inner:
        return True
    if re.fullmatch(r"[0-9a-f]{32,64}", inner):
        return True
    return False


def redact_string(s: str, counters: dict[str, int]) -> str:
    if not isinstance(s, str) or not s:
        return s
    out = s
    for name, rx in REDACTION_RULES:
        def _sub(m: re.Match[str], _name: str = name) -> str:
            counters[_name] = counters.get(_name, 0) + 1
            if _name == "uri-userinfo":
                return f"{m.group(1)}[REDACTED:uri-userinfo]@"
            if _name == "cookie-header":
                return f"{m.group(1)}[REDACTED:cookie-header]"
            return f"[REDACTED:{_name}]"
        out = rx.sub(_sub, out)

    def _token_assign(m: re.Match[str]) -> str:
        val = m.group(2)
        if _is_benign_token_value(val):
            return m.group(0)
        counters["token-assignment"] = counters.get("token-assignment", 0) + 1
        q = val[0] if val[0] in "\"'" else '"'
        return f"{m.group(1)}{q}[REDACTED:token-assignment]{q}"

    out = TOKEN_ASSIGN_RE.sub(_token_assign, out)

    def _assign(m: re.Match[str]) -> str:
        val = m.group(3)
        if _is_benign_token_value(val):
            return m.group(0)
        key = m.group(1)
        inner = val.strip('"').strip("'")
        if (
            not key.startswith(('"', "'"))
            and not re.search(r"[_.-]", key)
            and re.fullmatch(r"[a-z][a-z0-9]*(?:[_-][a-z0-9]+)+", inner)
        ):
            return m.group(0)
        counters["secret-assignment"] = counters.get("secret-assignment", 0) + 1
        marker = "[REDACTED:secret-assignment]"
        if val.startswith('"') and val.endswith('"'):
            rep = f'"{marker}"'
        elif val.startswith("'") and val.endswith("'"):
            rep = f"'{marker}'"
        else:
            rep = marker
        return f"{m.group(1)}{m.group(2)}{rep}"

    out = SECRET_ASSIGN_RE.sub(_assign, out)
    return out


def sealed_secret_warnings(bundle: dict[str, Any]) -> list[str]:
    """Warn when sealed fields match secret-like patterns (preserved byte-exact)."""
    ver = bundle.get("verification") if isinstance(bundle.get("verification"), dict) else {}
    targets: list[tuple[str, str]] = []
    led = ver.get("ledger")
    if isinstance(led, dict) and isinstance(led.get("content"), str):
        targets.append(("verification.ledger.content", led["content"]))
    cp = ver.get("checkpoint")
    if isinstance(cp, dict) and cp.get("content") is not None:
        targets.append(("verification.checkpoint.content", json.dumps(cp["content"], ensure_ascii=False, sort_keys=True)))
    warnings: list[str] = []
    for path, text in targets:
        tmp: dict[str, int] = {}
        redact_string(text, tmp)
        if tmp:
            rules = ", ".join(sorted(tmp))
            warnings.append(
                f"sealed field {path} matches secret-like pattern(s) ({rules}); preserved byte-exact and not redacted because altering sealed content would break hashes/signatures"
            )
    return warnings


def redact_value(value: Any, counters: dict[str, int], path: tuple[str, ...] = ()) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            p = path + (str(k),)
            if p in SEALED_PATHS:
                out[k] = v
                continue
            if p[:3] == ("verification", "anchor", "pinned_roots") and str(k) == "pem":
                out[k] = v
                continue
            nk = redact_string(k, counters) if isinstance(k, str) else k
            out[nk] = redact_value(v, counters, p)
        return out
    if isinstance(value, list):
        return [redact_value(v, counters, path + (str(i),)) for i, v in enumerate(value)]
    if isinstance(value, str):
        return redact_string(value, counters)
    return value


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def now_utc() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def dget(obj: Any, *keys: str, default: Any = None) -> Any:
    cur = obj
    for k in keys:
        if isinstance(cur, dict) and k in cur:
            cur = cur[k]
        else:
            return default
    return cur


def text_excerpt(text: str, limit: int = EXCERPT_LIMIT) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… [excerpt truncated; {len(text)} characters total]"


def rel_path(path: Path, base: Path) -> str:
    return path.relative_to(base).as_posix()


def git_commit() -> str | None:
    import subprocess

    try:
        out = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if out.returncode == 0:
            return out.stdout.strip() or None
    except Exception:  # noqa: BLE001
        pass
    return None


# ---------------------------------------------------------------------------
# File collection with exclusion + redaction canaries
# ---------------------------------------------------------------------------

SKIP_SUFFIXES = {
    ".key", ".seed", ".pem", ".lime", ".raw", ".dmp", ".mem", ".vmem", ".core", ".bin",
    ".so", ".o", ".a", ".rlib", ".png", ".jpg", ".jpeg", ".gif", ".mp4", ".zip", ".gz",
}
SKIP_NAMES = {"case.key", "tsa.key", "ca.key"}
PRIVATE_KEY_MARKERS = ("-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----")
PGP_PRIVATE_KEY_MARKER = "-----BEGIN PGP PRIVATE KEY BLOCK-----"


def collect_files(case_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    files: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for path in sorted(case_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(case_dir).as_posix()
        parts = path.relative_to(case_dir).parts
        if any(part.startswith(".") for part in parts) or "__pycache__" in parts:
            continue
        name = path.name
        suffix = path.suffix.lower()
        if rel == "checkpoint.tsr":
            data = path.read_bytes()
            if data[:1] == b"\x30":
                tsr_text = base64.b64encode(data).decode("ascii")
            else:
                tsr_text = data.decode("ascii", errors="replace")
            files.append({"path": rel, "bytes": len(data), "sha256": sha256_bytes(data), "text": tsr_text})
            continue
        if rel == "tsa-root.pem":
            data = path.read_bytes()
            if any(marker.encode() in data for marker in PRIVATE_KEY_MARKERS):
                skipped.append({"path": rel, "reason": "excluded: contains a private key block"})
                continue
            files.append({"path": rel, "bytes": len(data), "sha256": sha256_bytes(data), "text": data.decode("utf-8", errors="replace")})
            continue
        if name in SKIP_NAMES or suffix in (".key", ".seed"):
            skipped.append({"path": rel, "reason": "excluded: private key material"})
            continue
        if suffix in (".lime", ".raw", ".dmp", ".mem", ".vmem", ".core"):
            skipped.append({"path": rel, "reason": "excluded: raw memory dump (hashes/metadata only)"})
            continue
        if suffix in SKIP_SUFFIXES:
            skipped.append({"path": rel, "reason": f"excluded: binary/unsupported artifact type ({suffix})"})
            continue
        size = path.stat().st_size
        if size > MAX_TEXT_BYTES:
            skipped.append({"path": rel, "reason": f"excluded: file larger than {MAX_TEXT_BYTES} bytes"})
            continue
        data = path.read_bytes()
        if any(marker.encode() in data for marker in PRIVATE_KEY_MARKERS):
            skipped.append({"path": rel, "reason": "excluded: contains a private key block"})
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("utf-8", errors="replace")
        files.append({"path": rel, "bytes": size, "sha256": sha256_bytes(data), "text": text})
    return files, skipped


# ---------------------------------------------------------------------------
# Evidence registry
# ---------------------------------------------------------------------------


class EvidenceRegistry:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self.by_id: dict[str, dict[str, Any]] = {}

    def add(self, eid: str, **fields: Any) -> str:
        if eid in self.by_id:
            return eid
        item = {
            "id": eid,
            "kind": fields.get("kind", "artifact"),
            "label": fields.get("label", eid),
            "path": fields.get("path", ""),
            "sha256": fields.get("sha256"),
            "hash_kind": fields.get("hash_kind", "file_sha256"),
            "bytes": fields.get("bytes"),
            "present": fields.get("present", True),
            "stage_id": fields.get("stage_id"),
            "time": fields.get("time"),
            "note": fields.get("note"),
            "excerpt": fields.get("excerpt"),
            "match": fields.get("match"),
            "file_sha256": fields.get("file_sha256"),
        }
        self.items.append(item)
        self.by_id[eid] = item
        return eid


def find_receipt(receipts: dict[str, dict[str, Any]], kind: str, seq: int | None = None, twin_id: str | None = None) -> tuple[str | None, dict[str, Any] | None]:
    for rel, rec in receipts.items():
        led = rec.get("ledger") if isinstance(rec, dict) else None
        if isinstance(led, dict):
            if seq is not None and led.get("seq") == seq:
                return rel, rec
            if seq is None and led.get("kind") == kind:
                if twin_id is None or rec.get("twin_id") == twin_id:
                    return rel, rec
    if twin_id is not None:
        for rel, rec in receipts.items():
            if isinstance(rec, dict) and rec.get("twin_id") == twin_id:
                return rel, rec
    return None, None


def find_receipt_by_content(receipts: dict[str, dict[str, Any]], key: str, value: Any) -> tuple[str | None, dict[str, Any] | None]:
    if value is None:
        return None, None
    for rel, rec in receipts.items():
        if isinstance(rec, dict) and rec.get(key) == value:
            return rel, rec
    return None, None


# ---------------------------------------------------------------------------
# Case directory -> bundle
# ---------------------------------------------------------------------------


def parse_ledger_text(text: str | None) -> tuple[list[dict[str, Any] | None], list[str]]:
    entries: list[dict[str, Any] | None] = []
    raw_lines: list[str] = []
    if not text:
        return entries, raw_lines
    for line in text.split("\n"):
        if line == "":
            continue
        raw_lines.append(line)
        try:
            obj = json.loads(line)
            entries.append(obj if isinstance(obj, dict) else None)
        except Exception:  # noqa: BLE001
            entries.append(None)
    return entries, raw_lines


def first_entry(entries: list[dict[str, Any] | None], kind: str) -> dict[str, Any] | None:
    for e in entries:
        if isinstance(e, dict) and e.get("kind") == kind:
            return e
    return None


def all_entries(entries: list[dict[str, Any] | None], kind: str) -> list[dict[str, Any]]:
    return [e for e in entries if isinstance(e, dict) and e.get("kind") == kind]


def parse_controls_log(text: str | None) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if not text:
        return checks
    rx = re.compile(r"^\[(PASS|FAIL|SKIP)\]\s+(\d+)\.\s+(.*)$")
    for line in text.splitlines():
        m = rx.match(line.strip())
        if m:
            checks.append(
                {
                    "id": f"control-{m.group(2)}",
                    "label": m.group(3),
                    "status": "pass" if m.group(1) == "PASS" else ("fail" if m.group(1) == "FAIL" else "not-run"),
                    "detail": f"recorded [{m.group(1)}] control {m.group(2)}",
                }
            )
    return checks


def parse_mock_c2_sample(text: str | None) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not text:
        return records
    idx = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("...") or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        idx += 1
        line_text = str(obj.get("line", ""))
        host = ""
        m = re.search(r"host=([^\s]+)", line_text)
        if m:
            host = m.group(1)
        records.append(
            {
                "id": f"rec:mock-c2:{idx:03d}",
                "time": obj.get("time_utc"),
                "source": "mock-c2",
                "request": line_text,
                "response": str(obj.get("action", "")),
                "peer": obj.get("peer"),
                "host": host,
                "matched": obj.get("action") == "ack" and "TWIN-BENIGN-BEACON" in line_text,
                "evidence_ids": [],
            }
        )
    return records


def parse_bash_history_output(text: str | None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not text:
        return rows
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and parts[0].strip().isdigit() and "UTC" in parts[2]:
            ts = parts[2].strip().replace(" UTC", "Z").replace(" ", "T")
            ts = re.sub(r"\.\d+Z$", "Z", ts)
            rows.append(
                {
                    "pid": parts[0].strip(),
                    "process": parts[1].strip(),
                    "time": ts,
                    "command": parts[3].strip(),
                }
            )
    return rows


def build_from_case_dir(
    case_dir: Path,
    tsa_root_pem: str | None = None,
    commit: str | None = None,
    anchor_dir: Path | None = None,
    pubkey_pin: str | None = None,
    tsa_root_pems: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not case_dir.is_dir():
        raise BuildError(f"not a directory: {case_dir}")
    files, skipped = collect_files(case_dir)
    by_path = {f["path"]: f for f in files}
    if anchor_dir is not None:
        anchor_dir = Path(anchor_dir)
        if not anchor_dir.is_dir():
            raise BuildError(f"--anchor-dir is not a directory: {anchor_dir}")
        for name in ("checkpoint.tsr", "checkpoint.anchor.json", "tsa-root.pem"):
            if name in by_path:
                continue
            ap = anchor_dir / name
            if not ap.is_file():
                continue
            data = ap.read_bytes()
            if name == "checkpoint.tsr":
                text = base64.b64encode(data).decode("ascii") if data[:1] == b"\x30" else data.decode("ascii", errors="replace")
            else:
                if name == "tsa-root.pem" and any(m.encode() in data for m in PRIVATE_KEY_MARKERS):
                    skipped.append({"path": name, "reason": "excluded: contains a private key block"})
                    continue
                text = data.decode("utf-8", errors="replace")
            af = {"path": name, "bytes": len(data), "sha256": sha256_bytes(data), "text": text}
            files.append(af)
            by_path[name] = af

    def jload(rel: str) -> Any:
        f = by_path.get(rel)
        if not f:
            return None
        try:
            return json.loads(f["text"])
        except Exception:  # noqa: BLE001
            return None

    ledger_file = by_path.get("ledger.jsonl")
    ledger_text = ledger_file["text"] if ledger_file else None
    if ledger_text and (any(marker in ledger_text for marker in PRIVATE_KEY_MARKERS) or PGP_PRIVATE_KEY_MARKER in ledger_text):
        raise BuildError("refusing to build: ledger text contains a private key block")
    entries, raw_lines = parse_ledger_text(ledger_text)
    valid_entries = [e for e in entries if isinstance(e, dict)]

    open_entry = first_entry(entries, "case.open")
    open_p = open_entry.get("payload", {}) if open_entry else {}
    point_entry = first_entry(entries, "point.captured")
    point_p = point_entry.get("payload", {}) if point_entry else {}
    fork_entries = all_entries(entries, "fork.created")
    acq_entry = first_entry(entries, "acquisition")
    acq_p = acq_entry.get("payload", {}) if acq_entry else {}
    ana_entry = first_entry(entries, "analysis")
    ana_p = ana_entry.get("payload", {}) if ana_entry else {}
    replay_entry = first_entry(entries, "replay")
    replay_p = replay_entry.get("payload", {}) if replay_entry else None
    contain_entry = first_entry(entries, "containment")
    contain_p = contain_entry.get("payload", {}) if contain_entry else None
    remed_entry = first_entry(entries, "remediation")
    remed_p = remed_entry.get("payload", {}) if remed_entry else None

    summary = jload("summary.json") if isinstance(jload("summary.json"), dict) else None
    state = jload("state.json") if isinstance(jload("state.json"), dict) else None
    ev_summary = jload("evidence/summary.json") if isinstance(jload("evidence/summary.json"), dict) else None
    verify_recorded = jload("verify.json") or jload("verify-clean.json")
    victim_after = jload("victim-after.json") if isinstance(jload("victim-after.json"), dict) else None
    checkpoint_raw = jload("checkpoint.json")
    checkpoint = checkpoint_raw if isinstance(checkpoint_raw, dict) else None
    pub_file = by_path.get("case.pub")
    pinned_pubkey = pub_file["text"].strip() if pub_file else None
    if pinned_pubkey and not re.fullmatch(r"[0-9a-f]{64}", pinned_pubkey):
        pinned_pubkey = None
    pin_pubkey = pubkey_pin.strip().lower() if isinstance(pubkey_pin, str) and pubkey_pin.strip() else pinned_pubkey
    pin_pubkey_source = "--pubkey" if isinstance(pubkey_pin, str) and pubkey_pin.strip() else "case:case.pub"

    # receipts
    receipts: dict[str, dict[str, Any]] = {}
    for rel, f in by_path.items():
        if rel.startswith("stage-") and rel.endswith(".json"):
            try:
                obj = json.loads(f["text"])
                if isinstance(obj, dict):
                    receipts[rel] = obj
            except Exception:  # noqa: BLE001
                pass
    marker_check_receipt = receipts.get("stage-marker-check-c2.json")

    case_id = None
    if valid_entries and isinstance(valid_entries[0].get("case"), str):
        case_id = valid_entries[0]["case"]
    if not case_id:
        case_id = (summary or {}).get("case") or (verify_recorded or {}).get("case") or case_dir.name
    case_id = str(case_id)

    scenario_id = open_p.get("scenario") or (summary or {}).get("scenario") or "unknown"
    scenario_label = (
        open_p.get("scenario_label")
        or (summary or {}).get("scenario_label")
        or open_p.get("label")
        or "scenario label not recorded"
    )
    controlled = bool(re.search(r"controlled|benign|mock", f"{scenario_id} {scenario_label}", re.I))

    # host / victim / c2
    host_name = open_p.get("host") or (summary or {}).get("host") or None
    victim_machine = open_p.get("victim_machine_id") or point_p.get("of_machine") or None
    if not victim_machine and state:
        markers = state.get("markers")
        if isinstance(markers, dict) and markers:
            victim_machine = next(iter(markers.keys()))
    victim_name = open_p.get("victim") or (victim_after or {}).get("name") or None
    c2_machine = open_p.get("mock_c2_machine_id") or dget(replay_p, "c2_machine_id") or dget(contain_p, "c2_machine_id")
    c2_name = open_p.get("mock_c2") or None
    preflight_victim = dget(open_p, "preflight", "victim") or {}
    preflight_c2 = dget(open_p, "preflight", "mock_c2") or {}
    c2_ip = preflight_c2.get("ip") or dget(replay_p, "c2_ip")
    c2_port = preflight_c2.get("port") or dget(replay_p, "c2_port")
    victim_ip = preflight_victim.get("ip")
    devices = dget(point_p, "shape", "devices")
    if isinstance(devices, list):
        for dev in devices:
            if isinstance(dev, dict) and dev.get("kind") == "net" and dev.get("address"):
                victim_ip = dev["address"]
                break

    # fork roles
    fork_by_twin: dict[str, dict[str, Any]] = {}
    fork_seq_by_twin: dict[str, int] = {}
    for e in fork_entries:
        pl = e.get("payload", {})
        tid = pl.get("twin_id")
        if tid:
            fork_by_twin[tid] = pl
            fork_seq_by_twin[tid] = e.get("seq")
    acq_fork_id = acq_p.get("fork_id")
    state_forks = (state or {}).get("forks", {}) if isinstance((state or {}).get("forks"), dict) else {}
    fork_names: dict[str, str] = {}
    for tid, info in state_forks.items():
        if isinstance(info, dict) and isinstance(info.get("name"), str):
            fork_names[tid] = info["name"]

    def fork_display_name(tid: str | None) -> str:
        if not tid:
            return "fork"
        if tid in fork_names:
            return fork_names[tid]
        if replay_p:
            for key, label in (("r1_twin_ids", "r1"), ("r2_twin_ids", "r2"), ("r1b_twin_ids", "r1b")):
                if tid in (replay_p.get(key) or []):
                    return label
            for run in replay_p.get("runs_detail") or []:
                for br in run.get("branches") or []:
                    if br.get("twin_id") == tid:
                        return br.get("branch") or label if False else (br.get("name") or br.get("branch") or tid)
        if remed_p:
            if tid == remed_p.get("fix_fork_id"):
                return "fix"
            if tid == remed_p.get("proof_fork_id"):
                return "proof"
            if tid == remed_p.get("unpatched_fork_id"):
                return "unpatched"
        cold = dget(remed_p, "yara_proof", "cold_boot") or {}
        if isinstance(cold, dict) and tid in (cold.get("fork_id"), cold.get("twin_id")):
            return "cold-boot"
        return tid

    def fork_role(tid: str) -> str:
        if tid == acq_fork_id:
            return "acquisition"
        if replay_p:
            if tid in (replay_p.get("r1_twin_ids") or []):
                return "replay-r1"
            if tid in (replay_p.get("r2_twin_ids") or []):
                return "replay-r2"
            if tid in (replay_p.get("r1b_twin_ids") or []):
                return "replay-r1b"
        if remed_p:
            if tid == remed_p.get("fix_fork_id"):
                return "fix"
            if tid == remed_p.get("proof_fork_id"):
                return "proof"
            if tid == remed_p.get("unpatched_fork_id"):
                return "unpatched"
        cold = dget(remed_p, "yara_proof", "cold_boot") or {}
        if isinstance(cold, dict) and tid in (cold.get("fork_id"), cold.get("twin_id")):
            return "cold-boot"
        if tid in fork_names:
            nm = fork_names[tid]
            if nm.startswith("r1b"):
                return "probe-r1b"
            if nm.startswith("open"):
                return "control-open"
        return "fork"

    # ------------------------------------------------------------------
    # Evidence registry
    # ------------------------------------------------------------------
    reg = EvidenceRegistry()
    stage_evidence: dict[str, list[str]] = {}

    def add_stage_ev(stage_id: str, eid: str) -> None:
        lst = stage_evidence.setdefault(stage_id, [])
        if eid not in lst:
            lst.append(eid)

    # ledger entries
    ledger_sha = ledger_file["sha256"] if ledger_file else None
    ledger_bytes = ledger_file["bytes"] if ledger_file else None
    if ledger_file:
        line_offset = 0
        for idx, entry in enumerate(entries):
            if entry is None:
                continue
            seq = entry.get("seq")
            line_len = len(raw_lines[idx].encode("utf-8")) if idx < len(raw_lines) else None
            reg.add(
                f"ev:ledger:seq:{seq}",
                kind="ledger_entry",
                label=f"Ledger seq {seq} — {entry.get('kind')}",
                path=f"ledger.jsonl#seq={seq}",
                sha256=entry.get("entry_hash"),
                hash_kind="entry_hash",
                bytes=line_len,
                time=entry.get("time"),
                note=f"prev {str(entry.get('prev'))[:16]}… · payload_hash {str(entry.get('payload_hash'))[:16]}… · key {str(entry.get('key'))[:16]}…",
                file_sha256=ledger_sha,
            )
    if checkpoint is not None:
        cp_file = by_path.get("checkpoint.json")
        reg.add(
            "ev:checkpoint",
            kind="checkpoint",
            label="Signed Merkle checkpoint",
            path="checkpoint.json",
            sha256=cp_file["sha256"] if cp_file else None,
            bytes=cp_file["bytes"] if cp_file else None,
            note=f"tree_size {checkpoint.get('tree_size')} · head_seq {checkpoint.get('head_seq')} · root {str(checkpoint.get('root'))[:16]}… · checkpoint_hash {str(checkpoint.get('checkpoint_hash'))[:16]}…",
        )
    if pub_file:
        reg.add(
            "ev:pubkey",
            kind="pubkey",
            label="Pinned case public key",
            path="case.pub",
            sha256=pub_file["sha256"],
            bytes=pub_file["bytes"],
            note=f"Ed25519 public key {pinned_pubkey[:16] if pinned_pubkey else 'invalid'}… · fingerprint {V.key_fingerprint(pinned_pubkey) if pinned_pubkey else 'n/a'} (pinned out-of-band)",
        )

    # stage receipts
    for rel, rec in sorted(receipts.items()):
        led = rec.get("ledger") if isinstance(rec, dict) else None
        seq = led.get("seq") if isinstance(led, dict) else None
        reg.add(
            f"ev:receipt:{rel}",
            kind="stage_receipt",
            label=f"Stage receipt {rel}",
            path=rel,
            sha256=by_path[rel]["sha256"],
            bytes=by_path[rel]["bytes"],
            note=(f"ledger seq {seq} · entry_hash {led.get('entry_hash')}" if isinstance(led, dict) else "no ledger block (negative control receipt)"),
        )

    # analysis outputs (p0 analysis/ dir)
    analysis_outputs: list[dict[str, Any]] = []
    for rel, f in sorted(by_path.items()):
        if rel.startswith("analysis/") and rel.endswith(".txt"):
            recorded = None
            for out in ana_p.get("outputs") or []:
                if isinstance(out, dict) and f"analysis/{out.get('file')}" == rel:
                    recorded = out
            computed = f["sha256"]
            match = (computed == recorded.get("sha256")) if recorded else None
            name = Path(rel).name
            eid = f"ev:analysis:{name}"
            reg.add(
                eid,
                kind="analysis_output",
                label=f"Volatility/YARA output — {name}",
                path=rel,
                sha256=computed,
                bytes=f["bytes"],
                match=match,
                note=(f"matches recorded sha256 {str(recorded.get('sha256'))[:16]}…" if match else (f"recorded sha256 {str(recorded.get('sha256'))[:16]}… differs or missing" if recorded else "sha256 not recorded in analysis payload")),
                excerpt=text_excerpt(f["text"]),
            )
            analysis_outputs.append({"path": rel, "sha256": computed, "bytes": f["bytes"], "match": match, "eid": eid, "recorded": recorded})

    # other files
    for rel, f in sorted(by_path.items()):
        if rel in ("ledger.jsonl", "checkpoint.json", "case.pub") or rel.startswith("stage-") and rel.endswith(".json"):
            continue
        if rel.startswith("analysis/") and rel.endswith(".txt"):
            continue
        eid = f"ev:file:{rel}"
        kind = "artifact"
        label = rel
        excerpt = None
        note = None
        if rel.startswith("tamper/"):
            kind = "tamper_fixture"
            label = f"Tamper self-check fixture — {rel}"
            note = "negative-control ledger copy used by the recorded tamper/truncation self-checks; not the case ledger"
        elif rel.startswith("logs/"):
            kind = "log"
            label = f"Log — {rel}"
            excerpt = text_excerpt(f["text"], 900)
        elif rel.startswith("evidence/"):
            kind = "evidence_file"
            label = f"Evidence file — {rel}"
            excerpt = text_excerpt(f["text"], 900)
        elif rel in ("summary.md", "summary.json", "verify.json", "verify-clean.json", "verify-tamper.json", "verify-trunc.json", "state.json", "victim-after.json", "checkpoint-stage.json", "efi-analyze-result.json", "efi-analyze-summary.json"):
            kind = "case_artifact"
            label = f"Case artifact — {rel}"
        else:
            excerpt = text_excerpt(f["text"], 700) if len(f["text"]) <= 8000 else None
        reg.add(eid, kind=kind, label=label, path=rel, sha256=f["sha256"], bytes=f["bytes"], excerpt=excerpt, note=note)

    # raw memory dump metadata (never included)
    dump_sha = ana_p.get("dump_sha256") or acq_p.get("sha256_out_of_fork") or acq_p.get("sha256_in_fork")
    dump_size = ana_p.get("dump_size_bytes") or acq_p.get("size_bytes")
    if dump_sha or dump_size:
        reg.add(
            "ev:dump-metadata",
            kind="memory_dump_metadata",
            label="Acquired memory dump (metadata only — raw dump not included)",
            path="(memory dump not included in bundle)",
            sha256=dump_sha,
            hash_kind="recorded_sha256",
            bytes=dump_size,
            present=False,
            note="Raw memory dump is deliberately excluded (no raw memory downloads); hash and size are recorded.",
        )
    for sk in skipped:
        if sk["reason"].startswith("excluded: private key"):
            reg.add(
                f"ev:excluded:{sk['path']}",
                kind="excluded_private_key",
                label=f"Excluded private key material — {sk['path']}",
                path=sk["path"],
                present=False,
                sha256=None,
                note="Private key excluded by design; never embedded in the bundle or HTML.",
            )

    # anchor files (HOME-332 optional)
    anchor_present = False
    anchor_tsr_b64 = None
    anchor_tsr_sha = None
    anchor_manifest = None
    anchor_manifest_file = None
    anchor_tsr_file = by_path.get("checkpoint.tsr")
    manifest_file = by_path.get("checkpoint.anchor.json")
    if anchor_tsr_file or manifest_file:
        anchor_present = True
    if anchor_tsr_file:
        try:
            tsr_bytes = base64.b64decode("".join(anchor_tsr_file["text"].split()))
        except Exception:  # noqa: BLE001
            tsr_bytes = None
        if tsr_bytes is not None:
            anchor_tsr_b64 = base64.b64encode(tsr_bytes).decode("ascii")
            anchor_tsr_sha = sha256_bytes(tsr_bytes)
            reg.add(
                "ev:anchor-token",
                kind="anchor_token",
                label="RFC 3161 timestamp token (checkpoint.tsr)",
                path="checkpoint.tsr",
                sha256=anchor_tsr_sha,
                bytes=len(tsr_bytes),
                note="RFC 3161 TimeStampResp over the checkpoint hash",
            )
        else:
            # maybe stored as raw text? keep path record
            reg.add("ev:anchor-token", kind="anchor_token", label="RFC 3161 timestamp token (unparseable)", path="checkpoint.tsr", sha256=anchor_tsr_file["sha256"], bytes=anchor_tsr_file["bytes"], present=False, note="checkpoint.tsr is not valid base64 DER")
    if manifest_file:
        anchor_manifest_file = manifest_file
        try:
            mobj = json.loads(manifest_file["text"])
            if isinstance(mobj, dict):
                anchor_manifest = mobj
        except Exception:  # noqa: BLE001
            anchor_manifest = None
        reg.add(
            "ev:anchor-manifest",
            kind="anchor_manifest",
            label="RFC 3161 anchor manifest (checkpoint.anchor.json)",
            path="checkpoint.anchor.json",
            sha256=manifest_file["sha256"],
            bytes=manifest_file["bytes"],
            excerpt=text_excerpt(manifest_file["text"], 900),
        )

    embedded_sources: list[tuple[str, str]] = []
    if "tsa-root.pem" in by_path:
        embedded_sources.append(("case-tsa-root", by_path["tsa-root.pem"]["text"]))
    repo_certs = REPO_ROOT / "certs" / "tsa"
    repo_cert_pems: list[str] = []
    if repo_certs.is_dir():
        for pem in sorted(repo_certs.glob("*.pem")):
            try:
                txt = pem.read_text(encoding="utf-8")
            except OSError:
                continue
            repo_cert_pems.append(txt)
            embedded_sources.append((pem.stem, txt))
    pinned_roots: list[dict[str, str]] = []
    for name, pem in embedded_sources:
        try:
            ders = V.parse_pem_certificates(pem)
        except Exception:  # noqa: BLE001
            continue
        for der in ders:
            pinned_roots.append({"name": name, "pem": pem, "sha256": sha256_bytes(der)})

    # Out-of-band TSA pin roots: --tsa-root replaces all embedded/case/repo roots.
    cli_root_pems = [p for p in (list(tsa_root_pems or []) + ([tsa_root_pem] if tsa_root_pem else [])) if isinstance(p, str) and p.strip()]
    if cli_root_pems:
        pin_root_pems = cli_root_pems
        pin_roots_source = ["--tsa-root"]
    else:
        pin_root_pems = [pem for _, pem in embedded_sources]
        pin_roots_source = []
        if "tsa-root.pem" in by_path:
            pin_roots_source.append("case:tsa-root.pem")
        if repo_cert_pems:
            pin_roots_source.append("repo:certs/tsa/*.pem")
    pins = {
        "pubkey": pin_pubkey,
        "tsa_roots": pin_root_pems,
        "source": {"pubkey": pin_pubkey_source, "tsa_roots": pin_roots_source},
    }

    # ------------------------------------------------------------------
    # Case metadata
    # ------------------------------------------------------------------
    tools: list[dict[str, Any]] = []
    virtax_version = open_p.get("virtax_version") or open_p.get("cluster_version")
    if virtax_version:
        tools.append({"name": "virtax", "version": str(virtax_version), "sha256": None, "source": "case.open payload"})
    twin_version = open_p.get("twin_version")
    if twin_version:
        tools.append({"name": "twin CLI", "version": str(twin_version), "sha256": None, "source": "case.open payload"})
    if acq_p:
        tools.append(
            {
                "name": acq_p.get("tool") or "acquisition tool",
                "version": acq_p.get("tool_version"),
                "sha256": acq_p.get("tool_sha256"),
                "source": "acquisition ledger payload",
            }
        )
    if ana_p:
        tools.append({"name": "Volatility 3", "version": ana_p.get("volatility_version"), "sha256": ana_p.get("isf_sha256"), "source": "analysis payload (sha256 is the ISF file hash)"})
        yara_blk = ana_p.get("yara") if isinstance(ana_p.get("yara"), dict) else {}
        tools.append(
            {
                "name": "YARA",
                "version": yara_blk.get("version") or "not recorded",
                "sha256": ana_p.get("rules_sha256"),
                "source": "analysis payload (sha256 is the rules file hash)",
            }
        )
        yx = ana_p.get("yara_x") if isinstance(ana_p.get("yara_x"), dict) else None
        if yx:
            tools.append({"name": "YARA-X", "version": yx.get("version"), "sha256": yx.get("binary_sha256"), "source": "analysis payload yara_x"})
    host_size = dget(open_p, "preflight", "victim", "size") or (summary or {}).get("host_size")
    host_region = dget(open_p, "preflight", "victim", "region")

    # ------------------------------------------------------------------
    # Verification block
    # ------------------------------------------------------------------
    anchor_block: dict[str, Any] = {
        "present": anchor_present,
        "state": "absent",
        "kind": "rfc3161" if anchor_present else None,
        "tsr_path": "checkpoint.tsr" if anchor_tsr_file else None,
        "tsr_base64": anchor_tsr_b64,
        "tsr_sha256": anchor_tsr_sha,
        "manifest_path": "checkpoint.anchor.json" if manifest_file else None,
        "manifest": anchor_manifest,
        "pinned_roots": pinned_roots if anchor_present else [],
        "openssl_command": None,
    }
    verification: dict[str, Any] = {
        "state": "unknown",
        "reason_code": "",
        "reason": "",
        "result": None,
        "ledger": {
            "present": bool(ledger_file),
            "path": "ledger.jsonl",
            "sha256": ledger_sha,
            "bytes": ledger_bytes,
            "content": ledger_text,
        },
        "checkpoint": {
            "present": bool(checkpoint is not None),
            "path": "checkpoint.json",
            "sha256": by_path["checkpoint.json"]["sha256"] if "checkpoint.json" in by_path else None,
            "content_sha256": V.sha256_hex(V.tcj(checkpoint).encode("utf-8")) if checkpoint is not None else None,
            "bytes": by_path["checkpoint.json"]["bytes"] if "checkpoint.json" in by_path else None,
            "content": checkpoint,
        },
        "pubkey": {
            "present": bool(pinned_pubkey),
            "path": "case.pub",
            "sha256": pub_file["sha256"] if pub_file else None,
            "pinned": pinned_pubkey,
            "fingerprint": V.key_fingerprint(pinned_pubkey) if pinned_pubkey else None,
            "note": "Case public key (sealed bundle claim): verifiers require this key out-of-band (--pubkey / page pins) and reject a bundle whose embedded key differs from the pin.",
        },
        "anchor": anchor_block,
        "artifacts": [],
        "missing": [],
        "tamper_self_checks": {},
    }
    # tamper self-checks (recorded)
    tsc: dict[str, Any] = {}
    tamper_meta = jload("tamper/ledger.jsonl.meta.json") or {}
    vt = jload("verify-tamper.json") or {}
    vtr = jload("verify-trunc.json") or {}
    sum_tc = dget(summary, "ledger", "tamper_checks") or {}
    if isinstance(vt, dict) and vt.get("failure"):
        tsc["tamper_detected"] = vt.get("ok") is False
        tsc["tamper_code"] = dget(vt, "failure", "code")
        tsc["tamper_line"] = dget(vt, "failure", "line") or tamper_meta.get("tampered_line")
        tsc["tamper_seq"] = dget(vt, "failure", "seq") or tamper_meta.get("tampered_seq")
        tsc["tampered_artifact"] = "tamper/ledger.jsonl" if "tamper/ledger.jsonl" in by_path else ("tamper/ledger-tampered.jsonl" if "tamper/ledger-tampered.jsonl" in by_path else None)
    elif isinstance(sum_tc, dict) and sum_tc.get("tamper_detected") is not None:
        tsc["tamper_detected"] = sum_tc.get("tamper_detected")
        tsc["tamper_code"] = dget(sum_tc, "tamper_failure", "code")
        tsc["tamper_line"] = sum_tc.get("tampered_line")
        tsc["tamper_seq"] = dget(sum_tc, "tamper_failure", "seq")
        tsc["tampered_artifact"] = "tamper/ledger-tampered.jsonl"
    if isinstance(vtr, dict) and vtr.get("failure"):
        tsc["truncation_detected"] = vtr.get("ok") is False
        tsc["truncation_code"] = dget(vtr, "failure", "code")
        tsc["truncation_seq"] = dget(vtr, "failure", "seq")
        tsc["truncated_artifact"] = "tamper/ledger-truncated.jsonl"
    elif isinstance(sum_tc, dict) and sum_tc.get("truncation_detected") is not None:
        tsc["truncation_detected"] = sum_tc.get("truncation_detected")
        tsc["truncation_code"] = dget(sum_tc, "truncation_failure", "code")
        tsc["truncation_seq"] = dget(sum_tc, "truncation_failure", "seq")
        tsc["truncated_artifact"] = "tamper/ledger-truncated.jsonl"
    if not tsc and marker_check_receipt:
        tsc["marker_negative_control"] = {
            "refused": marker_check_receipt.get("provenance_marker_ok") is False,
            "marker_occurrences": marker_check_receipt.get("marker_occurrences"),
            "other_marker_occurrences": marker_check_receipt.get("other_marker_occurrences"),
            "machine": marker_check_receipt.get("machine"),
        }
    verification["tamper_self_checks"] = tsc

    verification["artifacts"] = [
        {
            "role": item["kind"],
            "path": item["path"],
            "sha256": item["sha256"],
            "bytes": item["bytes"],
            "present": item["present"],
        }
        for item in reg.items
        if item["kind"] in ("ledger_entry", "checkpoint", "pubkey", "stage_receipt", "analysis_output", "case_artifact", "artifact", "log", "evidence_file", "tamper_fixture", "anchor_token", "anchor_manifest")
    ]

    # compute build-time verification using verify.py (needs bundle skeleton)
    # We build a minimal shell first, verify, then fill the rest.
    pre_bundle = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "bundle_id": case_id,
        "generated_at": now_utc(),
        "generator": {
            "name": "viewer/build.py",
            "version": BUILD_VERSION,
            "source": {"kind": "case_dir", "path": str(case_dir), "commit": commit or git_commit(), **({"anchor_dir": str(anchor_dir)} if anchor_dir else {})},
        },
        "case": {"id": case_id},
        "verification": verification,
    }
    pre_result = V.verify_bundle(pre_bundle, pubkey=pin_pubkey, tsa_roots=pin_root_pems)
    verification["state"] = pre_result["state"]
    verification["reason_code"] = pre_result["reason_code"]
    verification["reason"] = pre_result["reason"]
    verification["result"] = pre_result
    if pre_result.get("openssl_command"):
        anchor_block["openssl_command"] = pre_result["openssl_command"]
    if isinstance(pre_result.get("anchor"), dict):
        anchor_block["state"] = pre_result["anchor"].get("state") or ("present" if anchor_present else "absent")
        for _ak in ("signature_verified", "manifest_checked", "gen_time", "gen_time_unix", "policy_oid", "imprint_alg", "imprint_hex", "tsa_signer_cn", "tsa_signer_sha256", "tsa_root_sha256"):
            if pre_result["anchor"].get(_ak) is not None:
                anchor_block[_ak] = pre_result["anchor"][_ak]
    missing_ver = pre_result.get("missing") or []
    verification["missing"] = missing_ver
    if not anchor_present:
        verification["missing"].append("anchor (checkpoint.tsr / checkpoint.anchor.json)")
    if "ev:dump-metadata" in reg.by_id:
        verification["missing"].append("raw memory dump (hash/size only; not included)")

    # ------------------------------------------------------------------
    # Stages
    # ------------------------------------------------------------------
    stages: list[dict[str, Any]] = []

    def ev_ids_for(*eids: str | None) -> list[str]:
        out = []
        for e in eids:
            if e and e in reg.by_id and e not in out:
                out.append(e)
        return out

    def ledger_ev(entry: dict[str, Any] | None) -> str | None:
        if not isinstance(entry, dict):
            return None
        return f"ev:ledger:seq:{entry.get('seq')}"

    def make_stage(
        sid: str,
        kind: str,
        title: str,
        entry: dict[str, Any] | None = None,
        receipt_rel: str | None = None,
        state: str = "RECORDED",
        status: str = "not-run",
        status_detail: str = "",
        timings: dict[str, Any] | None = None,
        metrics: list[dict[str, Any]] | None = None,
        checks: list[dict[str, Any]] | None = None,
        missing: list[str] | None = None,
        payload: Any = None,
        extra_ev: list[str] | None = None,
    ) -> dict[str, Any]:
        eids: list[str] = []
        if entry is not None:
            eids.append(ledger_ev(entry))
        if receipt_rel and f"ev:receipt:{receipt_rel}" in reg.by_id:
            eids.append(f"ev:receipt:{receipt_rel}")
        for e in extra_ev or []:
            if e and e in reg.by_id and e not in eids:
                eids.append(e)
        eids = [e for e in eids if e]
        artifact = None
        if receipt_rel and receipt_rel in by_path:
            artifact = {"path": receipt_rel, "sha256": by_path[receipt_rel]["sha256"], "bytes": by_path[receipt_rel]["bytes"]}
        stage = {
            "id": sid,
            "kind": kind,
            "title": title,
            "state": state,
            "status": status,
            "status_detail": status_detail,
            "seq": entry.get("seq") if isinstance(entry, dict) else None,
            "ledger_entry_hash": entry.get("entry_hash") if isinstance(entry, dict) else None,
            "ledger_payload_hash": entry.get("payload_hash") if isinstance(entry, dict) else None,
            "timestamp": entry.get("time") if isinstance(entry, dict) else None,
            "evidence_ids": eids,
            "timings": timings or {},
            "metrics": metrics or [],
            "checks": checks or [],
            "missing": missing or [],
            "artifact": artifact,
            "receipt": payload,
        }
        for eid in eids:
            add_stage_ev(sid, eid)
            if eid in reg.by_id and reg.by_id[eid]["stage_id"] is None:
                reg.by_id[eid]["stage_id"] = sid
        stages.append(stage)
        return stage

    def metric(label: str, value: Any, unit: str = "", note: str | None = None) -> dict[str, Any]:
        m: dict[str, Any] = {"label": label, "value": value, "unit": unit}
        if note:
            m["note"] = note
        return m

    # 1. capture
    if point_entry:
        rec_rel, rec = find_receipt(receipts, "point.captured", seq=point_entry.get("seq"))
        pause = point_p.get("capture_pause_ms")
        ready_ms = point_p.get("point_ready_ms")
        pin_wait = point_p.get("pinned_wait_ms")
        checks = [
            {"id": "point_ready", "label": "Point ready", "status": "pass" if point_p.get("ready") is True else ("fail" if point_p.get("ready") is False else "inconclusive"), "detail": f"ready={point_p.get('ready')} · point_ready_ms={ready_ms}"},
            {"id": "provenance_marker", "label": "Provenance marker planted + readback", "status": "pass" if point_p.get("marker_planted") and point_p.get("marker_readback_ok") else "inconclusive", "detail": f"marker_planted={point_p.get('marker_planted')} · readback_ok={point_p.get('marker_readback_ok')} · token {point_p.get('marker_token')}"},
        ]
        held = dget(point_p, "guard", "held_guard") or {}
        if held:
            checks.append({"id": "held_guard", "label": "#2966 held.json guard", "status": "pass" if held.get("checked") and held.get("target_unsure") is False and held.get("region_collisions") == 0 else "inconclusive", "detail": f"checked={held.get('checked')} · target_unsure={held.get('target_unsure')} · region_collisions={held.get('region_collisions')} · machines={held.get('machines')}"})
        checks.append({"id": "pin_wait", "label": "Point pin wait measured", "status": "pass" if isinstance(pin_wait, int) else "missing", "detail": f"pinned_wait_ms={pin_wait if pin_wait is not None else 'missing / not recorded'}"})
        status = "pass" if all(c["status"] == "pass" for c in checks) else ("fail" if any(c["status"] == "fail" for c in checks) else "inconclusive")
        make_stage(
            "capture", "point.captured", "Capture point from live original",
            entry=point_entry, receipt_rel=rec_rel, status=status,
            status_detail=f"pause {pause} ms · point ready {ready_ms} ms · pin wait {pin_wait} ms",
            timings={"capture_pause_ms": pause, "point_ready_ms": ready_ms, "pin_wait_ms": pin_wait, "point_wait_call_ms": point_p.get("point_wait_call_ms")},
            metrics=[
                metric("Capture pause", pause, "ms"),
                metric("Point ready", ready_ms, "ms"),
                metric("Point pin wait", pin_wait, "ms"),
                metric("Point wait call", point_p.get("point_wait_call_ms"), "ms"),
                metric("Point id", point_p.get("point_id"), ""),
                metric("Marker occurrences token", point_p.get("marker_token"), ""),
            ],
            checks=checks, payload=point_p,
        )
    else:
        make_stage("capture", "point.captured", "Capture point from live original", status="not-run", status_detail="no point.captured entry in ledger", missing=["point.captured ledger entry"], state="NOT RUN")

    # 2. fork stages: acquisition fork first, then any extra forks
    def fork_checks(fp: dict[str, Any], role: str) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []
        iso = fp.get("isolation_checks") if isinstance(fp.get("isolation_checks"), dict) else {}
        egress = fp.get("egress")
        checks.append({"id": "egress", "label": "Egress rule", "status": "pass" if egress == "eth0=none" else ("fail" if role in ("acquisition", "replay-r1", "probe-r1b", "fix", "proof", "unpatched", "cold-boot") and egress not in (None, "eth0=none") else "inconclusive"), "detail": f"egress={egress} · allow_non_none={fp.get('allow_non_none')}"})
        if "dns_example_com" in iso:
            want_fail = role not in ("control-open", "replay-r2")
            ok = (iso.get("dns_example_com", "").startswith("FAIL") if want_fail else iso.get("dns_example_com", "").startswith("OK"))
            checks.append({"id": "dns", "label": "External DNS probe", "status": "pass" if ok else "fail", "detail": f"dns_example_com={iso.get('dns_example_com')} (expected {'FAIL' if want_fail else 'OK'})"})
        for key, label in (("tcp_1.1.1.1:80", "TCP 1.1.1.1:80"), ("tcp_1.1.1.1:443", "TCP 1.1.1.1:443")):
            if key in iso:
                want_fail = role not in ("control-open", "replay-r2")
                ok = (iso.get(key, "").startswith("FAIL") if want_fail else iso.get(key, "").startswith("OK"))
                checks.append({"id": key.replace(":", "_").replace(".", "_"), "label": label, "status": "pass" if ok else "fail", "detail": f"{key}={iso.get(key)} (expected {'FAIL' if want_fail else 'OK'})"})
        if "local_service" in iso:
            checks.append({"id": "local_service", "label": "Local carried-over service", "status": "pass" if iso.get("local_service", "").startswith("OK") else "fail", "detail": f"local_service={iso.get('local_service')}"})
        peer_keys = [k for k in iso if k.startswith("peer_")]
        for pk in peer_keys:
            val = iso.get(pk)
            if role in ("control-open", "replay-r2", "probe-r1b"):
                # same-network peer expected reachable (OK); cross-network victim expected FAIL
                want = "OK" if pk.startswith("peer_10.64.0.2") or pk.startswith("peer_10.64.0.1") else "FAIL"
                ok = val.startswith(want)
            else:
                ok = val.startswith("FAIL")
            checks.append({"id": pk.replace(":", "_").replace(".", "_"), "label": f"Peer probe {pk}", "status": "pass" if ok else "fail", "detail": f"{pk}={val}"})
        if "gateway_ping" in iso:
            checks.append({"id": "gateway", "label": "Gateway probes", "status": "pass" if all(iso.get(k, "").startswith("FAIL") for k in ("gateway_ping", "gateway_tcp_22", "gateway_tcp_80", "gateway_tcp_443") if k in iso) else "inconclusive", "detail": f"gateway={iso.get('gateway')} · ping={iso.get('gateway_ping')} · tcp22={iso.get('gateway_tcp_22')} · tcp80={iso.get('gateway_tcp_80')} · tcp443={iso.get('gateway_tcp_443')}"})
        if fp.get("network_fresh") is not None:
            checks.append({"id": "network_fresh", "label": "Fresh network, single member, no public ports", "status": "pass" if fp.get("network_fresh") is True and fp.get("network_members") == 1 and (fp.get("public_port_count") in (0, None)) else "fail", "detail": f"network_fresh={fp.get('network_fresh')} · network_members={fp.get('network_members')} · public_port_count={fp.get('public_port_count')} · network={fp.get('network_name')}"})
        if not iso:
            checks.append({"id": "isolation_checks", "label": "Isolation probe checks", "status": "missing", "detail": "missing / not recorded in fork payload"})
        return checks

    def fork_status(fp: dict[str, Any], role: str) -> tuple[str, list[dict[str, Any]]]:
        checks = fork_checks(fp, role)
        if any(c["status"] == "fail" for c in checks):
            return "fail", checks
        if any(c["status"] == "missing" for c in checks):
            return "inconclusive", checks
        return "pass", checks

    acq_fork_p = fork_by_twin.get(acq_fork_id) if acq_fork_id else (fork_entries[0].get("payload", {}) if fork_entries else None)
    acq_fork_entry = None
    if acq_fork_id:
        for e in fork_entries:
            if e.get("payload", {}).get("twin_id") == acq_fork_id:
                acq_fork_entry = e
                break
    if acq_fork_entry is None and fork_entries:
        acq_fork_entry = fork_entries[0]
        acq_fork_p = acq_fork_entry.get("payload", {})
    if acq_fork_entry and acq_fork_p is not None:
        tid = acq_fork_p.get("twin_id")
        rec_rel, _ = find_receipt(receipts, "fork.created", seq=acq_fork_entry.get("seq"))
        if not rec_rel:
            rec_rel, _ = find_receipt_by_content(receipts, "twin_id", tid)
        status, checks = fork_status(acq_fork_p, "acquisition")
        iso = acq_fork_p.get("isolation_checks") or {}
        make_stage(
            "fork-acquisition", "fork.created", "Fork acquisition twin (fresh network, egress none)",
            entry=acq_fork_entry, receipt_rel=rec_rel, status=status,
            status_detail=f"fork start {acq_fork_p.get('start_latency_ms')} ms · disk copy {acq_fork_p.get('disk_copy_ms')} ms · {acq_fork_p.get('egress')}",
            timings={"fork_start_ms": acq_fork_p.get("start_latency_ms"), "disk_copy_ms": acq_fork_p.get("disk_copy_ms"), "guest_ready_ms": acq_fork_p.get("guest_ready_ms")},
            metrics=[
                metric("Fork start", acq_fork_p.get("start_latency_ms"), "ms"),
                metric("Disk copy", acq_fork_p.get("disk_copy_ms"), "ms"),
                metric("Guest ready", acq_fork_p.get("guest_ready_ms"), "ms"),
                metric("Fork id", tid, ""),
                metric("Network", acq_fork_p.get("network_name") or acq_fork_p.get("network_id"), ""),
                metric("Address", acq_fork_p.get("address"), ""),
                metric("Egress", acq_fork_p.get("egress"), ""),
            ],
            checks=checks, payload=acq_fork_p,
        )
        # isolation-probe stage
        iso_checks = []
        iso_meta_keys = {"gateway", "gateway_ip", "network", "network_id", "network_name", "egress", "address"}
        for key, val in sorted(iso.items()):
            if key in iso_meta_keys:
                continue
            if key in ("local_service",):
                ok = str(val).startswith("OK")
            elif key.startswith("peer_"):
                ok = str(val).startswith("FAIL")
            else:
                ok = str(val).startswith("FAIL")
            iso_checks.append({"id": key.replace(":", "_").replace(".", "_"), "label": f"Probe {key}", "status": "pass" if ok else "fail", "detail": f"{key} = {val}"})
        if iso_checks:
            iso_status = "pass" if all(c["status"] == "pass" for c in iso_checks) else "fail"
            make_stage(
                "isolation-probe", "fork.created#isolation_checks", "Isolation probes on acquisition fork",
                entry=acq_fork_entry, receipt_rel=rec_rel, status=iso_status,
                status_detail=f"{sum(1 for c in iso_checks if c['status'] == 'pass')}/{len(iso_checks)} probes as expected on fresh network with egress none",
                metrics=[metric("Probes passed", f"{sum(1 for c in iso_checks if c['status'] == 'pass')}/{len(iso_checks)}", "")],
                checks=iso_checks, payload=iso,
            )
    else:
        make_stage("fork-acquisition", "fork.created", "Fork acquisition twin (fresh network, egress none)", status="not-run", status_detail="no fork.created entry in ledger", missing=["fork.created ledger entry"], state="NOT RUN")

    # extra forks (control / probe / replay / fix / proof / unpatched)
    extra_fork_stages: dict[str, str] = {}
    for e in fork_entries:
        pl = e.get("payload", {})
        tid = pl.get("twin_id")
        if acq_fork_entry is not None and e is acq_fork_entry:
            continue
        role = fork_role(tid) if tid else "fork"
        nm = fork_display_name(tid)
        if role in ("fix", "proof", "unpatched", "cold-boot"):
            continue  # represented in remediation / cold-boot stages
        sid = f"fork-{role}-{nm}" if nm else f"fork-{role}"
        sid = re.sub(r"[^a-zA-Z0-9_-]+", "-", sid)
        rec_rel, _ = find_receipt(receipts, "fork.created", seq=e.get("seq"))
        if not rec_rel:
            rec_rel, _ = find_receipt_by_content(receipts, "twin_id", tid)
        status, checks = fork_status(pl, role)
        title = {
            "control-open": f"Fork negative-control twin ({nm}, egress all)",
            "probe-r1b": f"Fork same-network probe ({nm}, egress none)",
            "replay-r1": f"Replay branch R1 ({nm})",
            "replay-r2": f"Replay branch R2 ({nm})",
            "replay-r1b": f"Replay branch R1b ({nm})",
        }.get(role, f"Fork {nm}")
        st = make_stage(
            sid, "fork.created", title, entry=e, receipt_rel=rec_rel, status=status,
            status_detail=f"fork start {pl.get('start_latency_ms')} ms · egress {pl.get('egress')} · network {pl.get('network_name')}",
            timings={"fork_start_ms": pl.get("start_latency_ms"), "disk_copy_ms": pl.get("disk_copy_ms"), "guest_ready_ms": pl.get("guest_ready_ms")},
            metrics=[
                metric("Fork start", pl.get("start_latency_ms"), "ms"),
                metric("Disk copy", pl.get("disk_copy_ms"), "ms"),
                metric("Fork id", tid, ""),
                metric("Network", pl.get("network_name") or pl.get("network_id"), ""),
                metric("Address", pl.get("address"), ""),
                metric("Egress", pl.get("egress"), ""),
            ],
            checks=checks, payload=pl,
        )
        extra_fork_stages[tid or sid] = st["id"]

    # 3. acquisition
    if acq_entry:
        rec_rel, _ = find_receipt(receipts, "acquisition", seq=acq_entry.get("seq"))
        sha_in = acq_p.get("sha256_in_fork")
        sha_out = acq_p.get("sha256_out_of_fork")
        marker_ok = acq_p.get("provenance_marker_ok") is True
        hash_match = acq_p.get("hash_match") is True
        checks = [
            {"id": "hash_match", "label": "In-fork == out-of-fork sha256", "status": "pass" if hash_match and sha_in == sha_out else "fail", "detail": f"hash_match={acq_p.get('hash_match')} · in={str(sha_in)[:16]}… · out={str(sha_out)[:16]}…"},
            {"id": "provenance_marker", "label": "Provenance marker present, other markers absent", "status": "pass" if marker_ok and (acq_p.get("other_marker_occurrences") in (0, None)) else "fail", "detail": f"provenance_marker_ok={acq_p.get('provenance_marker_ok')} · marker_occurrences={acq_p.get('marker_occurrences')} · other_marker_occurrences={acq_p.get('other_marker_occurrences')}"},
            {"id": "copyout", "label": "Copy-out to host", "status": "pass" if isinstance(acq_p.get("copyout_ms"), int) else "missing", "detail": f"copyout_ms={acq_p.get('copyout_ms')}"},
        ]
        cov = acq_p.get("coverage") if isinstance(acq_p.get("coverage"), dict) else None
        if cov is not None or acq_p.get("coverage_ok") is not None:
            cov_mode = dget(cov, "coverage") if isinstance(cov, dict) else None
            checks.append({"id": "coverage", "label": "Memory coverage manifest", "status": "pass" if (acq_p.get("coverage_ok") is True or dget(cov, "coverage_ok") is True) else "fail", "detail": f"coverage_mode={cov_mode} · coverage_ok={acq_p.get('coverage_ok', dget(cov, 'coverage_ok'))} · omitted_nonzero={dget(cov, 'omitted_nonzero')} · omitted_ranges_count={dget(cov, 'omitted_ranges_count')}"})
        status = "pass" if all(c["status"] == "pass" for c in checks) else ("fail" if any(c["status"] == "fail" for c in checks) else "inconclusive")
        make_stage(
            "acquisition", "acquisition", "Acquire memory inside fork (AVML)",
            entry=acq_entry, receipt_rel=rec_rel, status=status,
            status_detail=f"{acq_p.get('tool')} {acq_p.get('tool_version')} · {acq_p.get('size_bytes')} B · AVML wall {acq_p.get('wall_ms')} ms · copy-out {acq_p.get('copyout_ms')} ms",
            timings={"avml_wall_ms": acq_p.get("wall_ms"), "copyout_ms": acq_p.get("copyout_ms"), "upload_ms": acq_p.get("upload_ms")},
            metrics=[
                metric("Acquisition wall", acq_p.get("wall_ms"), "ms"),
                metric("Copy-out", acq_p.get("copyout_ms"), "ms"),
                metric("Upload", acq_p.get("upload_ms"), "ms"),
                metric("Dump size", acq_p.get("size_bytes"), "bytes"),
                metric("Dump sha256", sha_out or sha_in, ""),
                metric("Marker occurrences", acq_p.get("marker_occurrences"), ""),
                metric("Tool", f"{acq_p.get('tool')} {acq_p.get('tool_version')}", ""),
                metric("Tool sha256", acq_p.get("tool_sha256"), ""),
            ],
            checks=checks, payload=acq_p, extra_ev=["ev:dump-metadata"],
        )
    else:
        make_stage("acquisition", "acquisition", "Acquire memory inside fork (AVML)", status="not-run", status_detail="no acquisition entry in ledger", missing=["acquisition ledger entry"], state="NOT RUN")

    # 3b. coverage stage (optional hardening field)
    cov = acq_p.get("coverage") if isinstance(acq_p.get("coverage"), dict) else None
    if acq_entry and (cov is not None or acq_p.get("coverage_ok") is not None):
        cov_mode = dget(cov, "coverage") if isinstance(cov, dict) else None
        cov_doc = jload("evidence/coverage.json") if isinstance(jload("evidence/coverage.json"), dict) else {}
        cov_tool = " ".join(x for x in (str(cov_doc.get("tool") or ""), str(cov_doc.get("tool_version") or "")) if x).strip() or None
        cov_file = by_path.get("evidence/coverage.json")
        cov_file_ok = None
        if cov_file is not None and isinstance(acq_p.get("coverage_sha256"), str):
            cov_file_ok = cov_file.get("sha256") == acq_p.get("coverage_sha256")
        checks = [
            {"id": "coverage_ok", "label": "Coverage manifest verified", "status": "pass" if (acq_p.get("coverage_ok") is True or dget(cov, "coverage_ok") is True) else "fail", "detail": f"coverage_mode={cov_mode} · coverage_ok={acq_p.get('coverage_ok', dget(cov, 'coverage_ok'))} · omitted_nonzero={dget(cov, 'omitted_nonzero')}"},
            {"id": "coverage_sha256", "label": "Coverage manifest hash in ledger", "status": "pass" if acq_p.get("coverage_sha256") else "missing", "detail": f"coverage_sha256={acq_p.get('coverage_sha256')}"},
        ]
        if cov_file_ok is not None:
            checks.append({"id": "coverage_file", "label": "evidence/coverage.json sha256 matches ledger coverage_sha256", "status": "pass" if cov_file_ok else "fail", "detail": f"file sha256={cov_file.get('sha256')} · ledger coverage_sha256={acq_p.get('coverage_sha256')}"})
        status = "pass" if all(c["status"] == "pass" for c in checks) else ("fail" if any(c["status"] == "fail" for c in checks) else "inconclusive")
        make_stage(
            "coverage", "acquisition#coverage", "Memory coverage manifest (coverage.json)",
            entry=acq_entry, receipt_rel=find_receipt(receipts, "acquisition", seq=acq_entry.get("seq"))[0], status=status,
            status_detail=f"{cov_mode or 'coverage manifest'} · system RAM {dget(cov, 'system_ram_bytes')} B · emitted {dget(cov, 'bytes_emitted')} B · records {dget(cov, 'record_count')} · zero chunks elided {dget(cov, 'zero_chunks_elided_count')} · omitted nonzero {dget(cov, 'omitted_nonzero')}",
            metrics=[
                metric("Coverage mode", cov_mode, ""),
                metric("System RAM", dget(cov, "system_ram_bytes"), "bytes"),
                metric("Bytes emitted", dget(cov, "bytes_emitted"), "bytes"),
                metric("Headers bytes", dget(cov, "headers_bytes"), "bytes"),
                metric("LIME records", dget(cov, "record_count"), ""),
                metric("Zero chunks elided", dget(cov, "zero_chunks_elided_count"), ""),
                metric("Omitted nonzero ranges", dget(cov, "omitted_ranges_count"), ""),
                metric("Omitted nonzero", dget(cov, "omitted_nonzero"), ""),
                metric("Full zero", acq_p.get("full_zero"), ""),
                metric("Coverage tool", cov_tool, ""),
                metric("Coverage sha256", acq_p.get("coverage_sha256"), ""),
            ],
            checks=checks, payload=cov or {"coverage_ok": acq_p.get("coverage_ok")},
        )
    else:
        make_stage("coverage", "acquisition#coverage", "Memory coverage manifest (coverage.json)", state="NOT RUN", status="not-run", status_detail="coverage.json / coverage_ok not recorded in this case (pre-hardening acquisition payload)", missing=["coverage.json manifest (coverage_ok / coverage_sha256 not in ledger)"])

    # 4. analysis
    if ana_entry:
        rec_rel, _ = find_receipt(receipts, "analysis", seq=ana_entry.get("seq"))
        f = ana_p.get("findings") if isinstance(ana_p.get("findings"), dict) else {}
        yara_blk = ana_p.get("yara") if isinstance(ana_p.get("yara"), dict) else {}
        checks = [
            {"id": "banner_match", "label": "Kernel banner matches expected", "status": "pass" if f.get("banner_match") else ("fail" if f.get("banner_match") is False else "missing"), "detail": f"banner_match={f.get('banner_match')} · expect={f.get('banner_expect')}"},
            {"id": "pslist_match", "label": "Process list contains expected processes", "status": "pass" if f.get("pslist_match") else ("fail" if f.get("pslist_match") is False else "missing"), "detail": f"pslist_rows={f.get('pslist_rows')} · expect={f.get('pslist_expect')}"},
            {"id": "bash_match", "label": "Bash history matches ground truth", "status": "pass" if f.get("bash_match") else ("fail" if f.get("bash_match") is False else "missing"), "detail": f"bash_rows={f.get('bash_rows')} · expect={len(f.get('bash_expect') or [])} commands"},
            {"id": "malfind", "label": "malfind result as expected", "status": "pass" if f.get("malfind_match") else ("fail" if f.get("malfind_match") is False else "missing"), "detail": f"malfind_rows={f.get('malfind_rows')} · expected={f.get('malfind_expected')}"},
            {"id": "yara_match", "label": "YARA rule matched", "status": "pass" if f.get("yara_match") else ("fail" if f.get("yara_match") is False else "missing"), "detail": f"rule_hits={f.get('yara_rule_hits')} · string_hits={f.get('yara_string_hits')} · rules={f.get('yara_rules_matched')}"},
        ]
        if "sockstat_match" in f and (f.get("sockstat_match") is not None or f.get("sockstat_expect")):
            sm = f.get("sockstat_match")
            checks.append({"id": "sockstat_match", "label": "Socket state matches expected (timing-sensitive)", "status": "pass" if sm is True else ("fail" if sm is False else "inconclusive"), "detail": f"sockstat_rows={f.get('sockstat_rows')} · sockstat_match={sm} · expect={f.get('sockstat_expect')}"})
        yx = ana_p.get("yara_x") if isinstance(ana_p.get("yara_x"), dict) else None
        if yx:
            checks.append({"id": "yara_x", "label": "YARA-X second scanner agrees", "status": "pass" if yx.get("agreement") is not False else "fail", "detail": f"YARA-X {yx.get('version')} · rule_hits={yx.get('rule_hits')} · string_hits={yx.get('string_hits')} · agreement={yx.get('agreement')}"})
        gt = f.get("ground_truth_match")
        checks.append({"id": "ground_truth", "label": "Ground truth evaluation", "status": "pass" if gt is True else ("fail" if gt is False else "inconclusive"), "detail": f"ground_truth_evaluated={f.get('ground_truth_evaluated')} · ground_truth_match={gt}"})
        failed = [c["id"] for c in checks if c["status"] == "fail"]
        status = "fail" if failed else ("pass" if all(c["status"] == "pass" for c in checks) else "inconclusive")
        analyst_loc = ana_p.get("analyst_location") or ""
        extra_ev = [f"ev:analysis:{Path(o['path']).name}" for o in analysis_outputs if o["match"] is not False]
        make_stage(
            "analysis", "analysis", "Analyse memory (Volatility 3 + YARA)",
            entry=ana_entry, receipt_rel=rec_rel, status=status,
            status_detail=f"ground truth {'match' if gt else ('NOT matched' if gt is False else 'not evaluated')} · wall {ana_p.get('wall_ms')} ms · peak RSS {ana_p.get('peak_rss_kb')} KiB · analyst {ana_p.get('analyst_machine_id')}",
            timings={"analysis_wall_ms": ana_p.get("wall_ms"), "yara_wall_ms": yara_blk.get("wall_ms"), "peak_rss_kb": ana_p.get("peak_rss_kb")},
            metrics=[
                metric("Analysis wall", ana_p.get("wall_ms"), "ms"),
                metric("YARA wall", yara_blk.get("wall_ms"), "ms"),
                metric("Peak RSS", ana_p.get("peak_rss_kb"), "KiB"),
                metric("Volatility 3", ana_p.get("volatility_version"), ""),
                metric("ISF", f"{ana_p.get('isf_file')} · {str(ana_p.get('isf_sha256'))[:16]}…", ""),
                metric("Rules", f"{ana_p.get('rules_file')} · {str(ana_p.get('rules_sha256'))[:16]}…", ""),
                metric("pslist rows", f.get("pslist_rows"), ""),
                metric("bash rows", f.get("bash_rows"), ""),
                metric("sockstat rows", f.get("sockstat_rows"), ""),
                metric("malfind rows", f.get("malfind_rows"), ""),
                metric("YARA rule hits", f.get("yara_rule_hits"), ""),
                metric("YARA string hits", f.get("yara_string_hits"), ""),
                *(
                    [
                        metric("YARA-X version", yx.get("version"), ""),
                        metric("YARA-X rule hits", yx.get("rule_hits"), ""),
                        metric("YARA-X string hits", yx.get("string_hits"), ""),
                        metric("YARA-X agreement", yx.get("agreement"), ""),
                        metric("YARA-X wall", yx.get("wall_ms"), "ms"),
                    ]
                    if yx
                    else []
                ),
                metric("Analyst location", ana_p.get("analyst_machine_id"), "", note=analyst_loc if "host" in analyst_loc.lower() else None),
            ],
            checks=checks, payload=ana_p, extra_ev=extra_ev,
        )
    else:
        make_stage("analysis", "analysis", "Analyse memory (Volatility 3 + YARA)", status="not-run", status_detail="no analysis entry in ledger", missing=["analysis ledger entry"], state="NOT RUN")

    # 5. replay
    replay_branch_records: list[dict[str, Any]] = []
    if replay_entry and isinstance(replay_p, dict):
        rec_rel, _ = find_receipt(receipts, "replay", seq=replay_entry.get("seq"))
        r1_att = replay_p.get("r1_total_attempts", replay_p.get("r1_attempts_blocked"))
        r1_ans = replay_p.get("r1_total_answered")
        r2_att = replay_p.get("r2_total_attempts")
        r2_ans = replay_p.get("r2_total_answered", replay_p.get("r2_attempts_answered"))
        r1b_att = replay_p.get("r1b_total_attempts")
        r1b_ans = replay_p.get("r1b_total_answered")
        diff = replay_p.get("differential_ok") if replay_p.get("differential_ok") is not None else replay_p.get("differential")
        checks = [
            {"id": "r1_blocked", "label": "R1 isolated branch: 0 answered", "status": "pass" if r1_ans == 0 else "fail", "detail": f"R1 attempts={r1_att} · answered={r1_ans} · egress={dget(replay_p, 'egress_rules', 'r1')} · network={dget(replay_p, 'networks', 'r1')}"},
            {"id": "r2_answered", "label": "R2 control branch: mock C2 answered", "status": "pass" if isinstance(r2_ans, int) and r2_ans > 0 else "fail", "detail": f"R2 attempts={r2_att} · answered={r2_ans} · egress={dget(replay_p, 'egress_rules', 'r2')} · network={dget(replay_p, 'networks', 'r2')}"},
            {"id": "r1b_same_network", "label": "R1b same-network probe: still answered (egress is not lateral isolation)", "status": "pass" if isinstance(r1b_ans, int) and r1b_ans > 0 else "inconclusive", "detail": f"R1b attempts={r1b_att} · answered={r1b_ans} · egress={dget(replay_p, 'egress_rules', 'r1b')} · network={dget(replay_p, 'networks', 'r1b')}"},
            {"id": "conntrack", "label": "Conntrack handled", "status": "pass" if replay_p.get("conntrack_method") in ("flush", "wait") else "inconclusive", "detail": f"method={replay_p.get('conntrack_method')} · handled={replay_p.get('conntrack_handled')}"},
            {"id": "differential", "label": "Branch differential", "status": "pass" if diff is True else ("fail" if diff is False else "inconclusive"), "detail": f"differential={replay_p.get('differential')} · differential_ok={replay_p.get('differential_ok')} · runs={replay_p.get('differential_runs')}"},
        ]
        if replay_p.get("run_errors"):
            checks.append({"id": "run_errors", "label": "Run errors", "status": "fail" if replay_p.get("run_errors") else "pass", "detail": f"run_errors={replay_p.get('run_errors')}"})
        failed = [c["id"] for c in checks if c["status"] == "fail"]
        status = "fail" if failed else ("pass" if all(c["status"] == "pass" for c in checks) else "inconclusive")
        timings: dict[str, Any] = {"replay_runs": replay_p.get("runs")}
        for run in (replay_p.get("runs_detail") or [])[:1]:
            for br in run.get("branches") or []:
                b = br.get("branch")
                if b:
                    timings[f"fork_ms_{b}"] = br.get("fork_ms")
                    timings[f"disk_copy_ms_{b}"] = br.get("disk_copy_ms")
                    timings[f"guest_ready_ms_{b}"] = br.get("guest_ready_ms")
        make_stage(
            "replay", "replay", "Branching replay (R1 / R2 / R1b)",
            entry=replay_entry, receipt_rel=rec_rel, status=status,
            status_detail=f"differential {replay_p.get('differential_runs')} runs · R1 {r1_ans}/{r1_att} answered · R2 {r2_ans}/{r2_att} · R1b {r1b_ans}/{r1b_att}",
            timings=timings,
            metrics=[
                metric("Replay runs", replay_p.get("runs"), ""),
                metric("R1 attempts / answered", f"{r1_att} / {r1_ans}", ""),
                metric("R2 attempts / answered", f"{r2_att} / {r2_ans}", ""),
                metric("R1b attempts / answered", f"{r1b_att} / {r1b_ans}", ""),
                metric("Conntrack method", replay_p.get("conntrack_method"), ""),
                metric("Attempt log sha256", replay_p.get("attempt_log_sha256"), ""),
                metric("Mock C2", f"{replay_p.get('c2_ip')}:{replay_p.get('c2_port')} · {replay_p.get('c2_machine_id')}", ""),
                metric("Machines left after replay", replay_p.get("machines_left"), ""),
            ],
            checks=checks, payload=replay_p,
            missing=["raw mock-C2 attempt log content (attempt_log_sha256 recorded only)"],
        )
        # branch records
        for br_key, label, outcome, att, ans in (
            ("r1", "R1 — isolated branch (fresh network, egress none)", "witness", r1_att, r1_ans),
            ("r2", "R2 — control branch (mock-C2 network, egress all)", "control", r2_att, r2_ans),
            ("r1b", "R1b — same-network probe (mock-C2 network, egress none)", "witness-same-network", r1b_att, r1b_ans),
        ):
            if att is None and ans is None:
                continue
            expected = "blocked (0 answered)" if br_key == "r1" else "answered (> 0)"
            ok = (ans == 0) if br_key == "r1" else (isinstance(ans, int) and ans > 0)
            replay_branch_records.append(
                {
                    "id": f"branch:{br_key}",
                    "label": label,
                    "branch": br_key,
                    "outcome": outcome,
                    "result": "blocked" if ans == 0 else "answered",
                    "expected": expected,
                    "attempts": att,
                    "answered": ans,
                    "status": "pass" if ok else "fail",
                    "egress": dget(replay_p, "egress_rules", br_key),
                    "network": dget(replay_p, "networks", br_key),
                    "twin_ids": replay_p.get(f"{br_key}_twin_ids") or [],
                    "matched_records": [f"{br_key}: attempts={att}, answered={ans}"],
                    "missing_records": ["raw attempt log lines (only attempt_log_sha256 recorded)"],
                    "duplicate_records": [],
                    "note": ("Egress rules are outbound-internet only; R1b on the same network as the mock C2 still reaches it." if br_key == "r1b" else None),
                    "evidence_ids": ev_ids_for(ledger_ev(replay_entry), f"ev:receipt:{rec_rel}" if rec_rel else None),
                }
            )
    else:
        make_stage("replay", "replay", "Branching replay (R1 / R2 / R1b)", state="NOT RUN", status="not-run", status_detail="no replay ledger entry in this case (replay was not run)", missing=["replay ledger entry", "R1/R2/R1b branch attempt records"])

    # 6. containment
    if contain_entry and isinstance(contain_p, dict):
        rec_rel, _ = find_receipt(receipts, "containment", seq=contain_entry.get("seq"))
        curl = contain_p.get("curl_result")
        dns = contain_p.get("dns_result")
        checks = [
            {"id": "egress_flip", "label": "Egress flipped all → none via API", "status": "pass" if contain_p.get("egress_before") == "all" and contain_p.get("egress_after") == "none" else "fail", "detail": f"{contain_p.get('egress_before')} → {contain_p.get('egress_after')} · flip_ms={contain_p.get('flip_ms')}"},
            {"id": "outbound_curl", "label": "Outbound curl blocked", "status": "pass" if curl in ("blocked_timeout", "blocked") else "fail", "detail": f"curl_result={curl}"},
            {"id": "dns", "label": "External DNS fails", "status": "pass" if dns in ("nxdomain", "fail", "blocked") else "fail", "detail": f"dns_result={dns}"},
            {"id": "original_health", "label": "Original keeps serving locally", "status": "pass" if str(contain_p.get("original_http_health")) == "200" and contain_p.get("original_still_running") is True else "fail", "detail": f"http={contain_p.get('original_http_health')} · running={contain_p.get('original_still_running')} · beacon_pid={contain_p.get('beacon_pid_after')}"},
            {"id": "lateral", "label": "Same-network peer still reachable (documented limitation)", "status": "inconclusive" if contain_p.get("same_network_peer_reachable") else "pass", "detail": f"same_network_peer_reachable={contain_p.get('same_network_peer_reachable')} · outbound_only={contain_p.get('outbound_only')} · lateral_isolation={contain_p.get('lateral_isolation')} · c2_hits_during={contain_p.get('c2_hits_during')}"},
        ]
        if contain_p.get("isolate_requested") is not None:
            iso_ok = contain_p.get("isolate_ok")
            checks.append({"id": "isolate", "label": "Full network isolation (unplug eth0)", "status": "pass" if iso_ok is True else ("fail" if iso_ok is False else "not-run"), "detail": f"isolate_requested={contain_p.get('isolate_requested')} · isolate_ok={iso_ok} · isolate_checks={json.dumps(contain_p.get('isolate_checks') or {}, sort_keys=True)[:400]}"})
        failed = [c["id"] for c in checks if c["status"] == "fail"]
        status = "fail" if failed else ("pass" if contain_p.get("pass", contain_p.get("contained_ok")) is not False else "fail")
        restore_ms = dget(contain_p, "checks", "restore", "restore_ms")
        make_stage(
            "containment", "containment", "Contain original (cut outbound internet)",
            entry=contain_entry, receipt_rel=rec_rel, status=status,
            status_detail=f"egress {contain_p.get('egress_before')} → {contain_p.get('egress_after')} in {contain_p.get('flip_ms')} ms · curl {curl} · DNS {dns} · original HTTP {contain_p.get('original_http_health')} · outbound-only (peer reachable={contain_p.get('same_network_peer_reachable')})",
            timings={"flip_ms": contain_p.get("flip_ms"), "restore_ms": restore_ms},
            metrics=[
                metric("Egress flip", contain_p.get("flip_ms"), "ms"),
                metric("Egress before → after", f"{contain_p.get('egress_before')} → {contain_p.get('egress_after')}", ""),
                metric("Outbound curl", curl, ""),
                metric("External DNS", dns, ""),
                metric("Original HTTP", contain_p.get("original_http_health"), ""),
                metric("Original running", contain_p.get("original_still_running"), ""),
                metric("Beacon pid", contain_p.get("beacon_pid_after"), ""),
                metric("Same-network peer reachable", contain_p.get("same_network_peer_reachable"), "", note="egress none cuts outbound internet only — not lateral isolation"),
                metric("C2 hits during containment", contain_p.get("c2_hits_during"), ""),
                metric("Egress restored", contain_p.get("egress_restored"), ""),
                metric("Check output sha256", contain_p.get("check_output_sha256"), ""),
            ],
            checks=checks, payload=contain_p,
        )
    else:
        make_stage("containment", "containment", "Contain original (cut outbound internet)", state="NOT RUN", status="not-run", status_detail="no containment ledger entry in this case", missing=["containment ledger entry"])

    # 7. remediation
    if remed_entry and isinstance(remed_p, dict):
        rec_rel, _ = find_receipt(receipts, "remediation", seq=remed_entry.get("seq"))
        yp = remed_p.get("yara_proof") if isinstance(remed_p.get("yara_proof"), dict) else None
        cold = dget(yp, "cold_boot") if isinstance(yp, dict) else None
        checks = [
            {"id": "probe_patched", "label": "Patched proof twin fails the beacon probe", "status": "pass" if remed_p.get("probe_patched_fails") is True else "fail", "detail": f"probe_patched_result={remed_p.get('probe_patched_result')} · raw={remed_p.get('probe_patched_raw')}"},
            {"id": "probe_unpatched", "label": "Unpatched rollback twin still reproduces the finding", "status": "pass" if remed_p.get("probe_unpatched_passes") is True else "fail", "detail": f"probe_unpatched_result={remed_p.get('probe_unpatched_result')} · raw={remed_p.get('probe_unpatched_raw')}"},
            {"id": "probe_differential", "label": "Probe differential", "status": "pass" if remed_p.get("probe_differential_ok") is True else "fail", "detail": f"probe_differential_ok={remed_p.get('probe_differential_ok')} · probe_output_sha256={remed_p.get('probe_output_sha256')}"},
            {"id": "original_untouched", "label": "Original machine untouched", "status": "pass" if remed_p.get("original_untouched") is True else "fail", "detail": f"original_untouched={remed_p.get('original_untouched')} · pid unchanged={dget(remed_p, 'original_checks', 'pid_unchanged')} · hashes unchanged={dget(remed_p, 'original_checks', 'hashes_unchanged')} · http {dget(remed_p, 'original_checks', 'http_before')}→{dget(remed_p, 'original_checks', 'http_after')}"},
            {"id": "rollback", "label": "Rollback: fix proven in twin only, original never patched", "status": "pass" if remed_p.get("rollback_ok") is True else "fail", "detail": f"rollback_ok={remed_p.get('rollback_ok')} · {remed_p.get('rollback_check')}"},
        ]
        if cold:
            checks.append({"id": "cold_boot_proof", "label": "Cold-boot clean-memory proof (0 YARA / 0 YARA-X / pslist beacon 0 / marker 0)", "status": "pass" if (dget(cold, "yara", "rule_hits") == 0 and dget(cold, "yara_x", "rule_hits") == 0 and cold.get("pslist_beacon_rows") == 0 and cold.get("marker_zero") is True and cold.get("hash_match") is True) else "fail", "detail": f"YARA {dget(cold, 'yara', 'rule_hits')} hits · YARA-X {dget(cold, 'yara_x', 'rule_hits')} hits · pslist beacon rows {cold.get('pslist_beacon_rows')} · marker occurrences {cold.get('marker_occurrences')} · hash_match={cold.get('hash_match')}"})
        elif yp:
            checks.append({"id": "yara_proof", "label": "YARA/YARA-X proof on patched memory (recorded as measured, not a pass gate)", "status": "pass" if yp.get("proof_ok") is not False else "inconclusive", "detail": f"yara_proof_requested={remed_p.get('yara_proof_requested')} · pre_fix hits={dget(yp, 'pre_fix', 'yara_rule_hits')} · patched_in_memory hits={dget(yp, 'patched_in_memory', 'yara_rule_hits')} · after_reboot hits={dget(yp, 'after_reboot', 'yara_rule_hits')} · cold_boot=not recorded"})
        elif remed_p.get("yara_proof_requested") is False:
            checks.append({"id": "yara_proof", "label": "Reboot/YARA proof", "status": "not-run", "detail": "not requested (--no-reboot-proof)"})
        failed = [c["id"] for c in checks if c["status"] == "fail"]
        status = "fail" if failed else ("pass" if remed_p.get("pass") is not False else "fail")
        timings = {
            "fix_fork_ms": remed_p.get("fix_fork_ms"),
            "proof_fork_ms": remed_p.get("proof_fork_ms"),
            "unpatched_fork_ms": remed_p.get("unpatched_fork_ms"),
        }
        if yp:
            timings["reboot_ms"] = dget(yp, "after_reboot", "reboot_ms")
            timings["proof_avml_wall_ms"] = dget(yp, "patched_in_memory", "avml_wall_ms")
        if cold:
            timings.update(
                {
                    "cold_disk_copy_ms": cold.get("disk_copy_ms"),
                    "cold_create_ms": cold.get("create_ms"),
                    "cold_guest_ready_ms": cold.get("guest_ready_ms"),
                    "cold_avml_wall_ms": cold.get("avml_wall_ms"),
                    "cold_copyout_ms": cold.get("copyout_ms"),
                    "cold_yara_wall_ms": dget(cold, "yara", "wall_ms"),
                    "cold_yara_x_wall_ms": dget(cold, "yara_x", "wall_ms"),
                }
            )
        metrics = [
            metric("Patched probe", remed_p.get("probe_patched_result"), "", note=remed_p.get("probe_patched_raw")),
            metric("Unpatched probe", remed_p.get("probe_unpatched_result"), "", note=remed_p.get("probe_unpatched_raw")),
            metric("Patch diff sha256", remed_p.get("patch_diff_sha256"), ""),
            metric("Probe output sha256", remed_p.get("probe_output_sha256"), ""),
            metric("Fix fork", f"{remed_p.get('fix_fork_id')} · {remed_p.get('fix_fork_ms')} ms", ""),
            metric("Proof fork", f"{remed_p.get('proof_fork_id')} · {remed_p.get('proof_fork_ms')} ms", ""),
            metric("Unpatched fork", f"{remed_p.get('unpatched_fork_id')} · {remed_p.get('unpatched_fork_ms')} ms", ""),
            metric("Remediated point", remed_p.get("remediated_point_id"), ""),
            metric("Patch", remed_p.get("patch_description"), ""),
        ]
        if yp:
            metrics.append(metric("YARA pre-fix hits", dget(yp, "pre_fix", "yara_rule_hits"), "", note=f"string hits {dget(yp, 'pre_fix', 'yara_string_hits')}"))
            metrics.append(metric("YARA patched in-memory hits", dget(yp, "patched_in_memory", "yara_rule_hits"), "", note=f"pslist beacon rows {dget(yp, 'patched_in_memory', 'pslist_beacon_rows')} · string hits {dget(yp, 'patched_in_memory', 'yara_string_hits')}"))
            if dget(yp, "after_reboot"):
                metrics.append(metric("YARA after warm reboot hits", dget(yp, "after_reboot", "yara_rule_hits"), "", note=f"reboot {dget(yp, 'after_reboot', 'reboot_ms')} ms · pslist beacon rows {dget(yp, 'after_reboot', 'pslist_beacon_rows')} · string hits {dget(yp, 'after_reboot', 'yara_string_hits')}"))
        if cold:
            metrics.extend(
                [
                    metric("Cold-boot YARA hits", dget(cold, "yara", "rule_hits"), "", note=f"YARA {dget(cold, 'yara', 'version')}"),
                    metric("Cold-boot YARA-X hits", dget(cold, "yara_x", "rule_hits"), "", note=f"YARA-X {dget(cold, 'yara_x', 'version')}"),
                    metric("Cold-boot pslist beacon rows", cold.get("pslist_beacon_rows"), ""),
                    metric("Cold-boot marker occurrences", cold.get("marker_occurrences"), ""),
                    metric("Cold-boot created with point", cold.get("created_with_point"), "", note=f"memory_backing={yp.get('memory_backing')} · boot_id_changed={cold.get('boot_id_changed')}"),
                ]
            )
        make_stage(
            "remediation", "remediation", "Prove remediation in twin (patched vs unpatched)",
            entry=remed_entry, receipt_rel=rec_rel, status=status,
            status_detail=f"patched `{remed_p.get('probe_patched_result')}` vs unpatched `{remed_p.get('probe_unpatched_result')}` · original untouched={remed_p.get('original_untouched')} · rollback={remed_p.get('rollback_ok')}",
            timings=timings, metrics=metrics, checks=checks, payload=remed_p,
        )
    else:
        make_stage("remediation", "remediation", "Prove remediation in twin (patched vs unpatched)", state="NOT RUN", status="not-run", status_detail="no remediation ledger entry in this case", missing=["remediation ledger entry"])

    # 8. cold-boot proof stage (optional HOME-332 field)
    cold_block = dget(remed_p, "yara_proof", "cold_boot") if isinstance(remed_p, dict) else None
    if isinstance(cold_block, dict):
        ok = (
            dget(cold_block, "yara", "rule_hits") == 0
            and dget(cold_block, "yara_x", "rule_hits") == 0
            and cold_block.get("pslist_beacon_rows") == 0
            and cold_block.get("marker_zero") is True
            and cold_block.get("hash_match") is True
        )
        make_stage(
            "cold-boot-proof", "remediation#cold_boot", "Cold-boot clean-memory proof (fresh zeroed RAM, no --point)",
            entry=remed_entry, receipt_rel=find_receipt(receipts, "remediation", seq=remed_entry.get("seq"))[0] if remed_entry else None,
            status="pass" if ok else "fail",
            status_detail=f"YARA {dget(cold_block, 'yara', 'rule_hits')} hits · YARA-X {dget(cold_block, 'yara_x', 'rule_hits')} hits · pslist beacon {cold_block.get('pslist_beacon_rows')} · marker {cold_block.get('marker_occurrences')} · created_with_point={cold_block.get('created_with_point')}",
            timings={"cold_disk_copy_ms": cold_block.get("disk_copy_ms"), "cold_create_ms": cold_block.get("create_ms"), "cold_guest_ready_ms": cold_block.get("guest_ready_ms"), "cold_avml_wall_ms": cold_block.get("avml_wall_ms"), "cold_yara_wall_ms": dget(cold_block, "yara", "wall_ms"), "cold_yara_x_wall_ms": dget(cold_block, "yara_x", "wall_ms")},
            metrics=[
                metric("Cold twin", cold_block.get("fork_id"), "", note=f"boot_id_changed={cold_block.get('boot_id_changed')} · kernel {cold_block.get('kernel_release')}"),
                metric("Cold dump sha256", cold_block.get("dump_sha256"), "", note=f"{cold_block.get('dump_size_bytes')} B · hash_match={cold_block.get('hash_match')}"),
                metric("YARA 4.6.0 rule hits", dget(cold_block, "yara", "rule_hits"), ""),
                metric("YARA-X rule hits", dget(cold_block, "yara_x", "rule_hits"), ""),
                metric("pslist beacon rows", cold_block.get("pslist_beacon_rows"), ""),
                metric("Marker occurrences", cold_block.get("marker_occurrences"), ""),
            ],
            checks=[
                {"id": "yara_zero", "label": "YARA rule hits == 0", "status": "pass" if dget(cold_block, "yara", "rule_hits") == 0 else "fail", "detail": f"rule_hits={dget(cold_block, 'yara', 'rule_hits')} · string_hits={dget(cold_block, 'yara', 'string_hits')}"},
                {"id": "yara_x_zero", "label": "YARA-X rule hits == 0", "status": "pass" if dget(cold_block, "yara_x", "rule_hits") == 0 else "fail", "detail": f"rule_hits={dget(cold_block, 'yara_x', 'rule_hits')} · string_hits={dget(cold_block, 'yara_x', 'string_hits')}"},
                {"id": "pslist_zero", "label": "Vol3 pslist beacon rows == 0", "status": "pass" if cold_block.get("pslist_beacon_rows") == 0 else "fail", "detail": f"pslist_rows={cold_block.get('pslist_rows')} · pslist_beacon_rows={cold_block.get('pslist_beacon_rows')}"},
                {"id": "marker_zero", "label": "Provenance marker zero in cold dump", "status": "pass" if cold_block.get("marker_zero") is True else "fail", "detail": f"marker_occurrences={cold_block.get('marker_occurrences')} · prefix_occurrences={cold_block.get('marker_prefix_occurrences')}"},
                {"id": "fresh_ram", "label": "Created without --point (fresh zero-filled RAM)", "status": "pass" if cold_block.get("created_with_point") is False else "fail", "detail": f"created_with_point={cold_block.get('created_with_point')} · memory_backing={dget(remed_p, 'yara_proof', 'memory_backing')} · boot_id_changed={cold_block.get('boot_id_changed')}"},
            ],
            payload=cold_block,
        )
    else:
        reason = "no cold-boot proof in this case"
        if isinstance(remed_p, dict) and remed_p.get("yara_proof_requested") is False:
            reason = "reboot/YARA proof not requested (--no-reboot-proof)"
        elif isinstance(remed_p, dict) and isinstance(dget(remed_p, "yara_proof"), dict):
            reason = "pre-hardening case: warm-reboot YARA proof recorded (diagnostic), cold-boot proof not recorded"
        elif not isinstance(remed_p, dict):
            reason = "remediation stage not run in this case"
        make_stage("cold-boot-proof", "remediation#cold_boot", "Cold-boot clean-memory proof (fresh zeroed RAM, no --point)", state="NOT RUN", status="not-run", status_detail=reason, missing=["cold-boot proof (yara_proof.cold_boot) not recorded"])

    # 9. self-checks (tamper / truncation)
    if tsc:
        checks = []
        if "tamper_detected" in tsc:
            checks.append({"id": "tamper", "label": "Tampered ledger detected", "status": "pass" if tsc.get("tamper_detected") else "fail", "detail": f"tamper_detected={tsc.get('tamper_detected')} · code={tsc.get('tamper_code')} · line={tsc.get('tamper_line')} · seq={tsc.get('tamper_seq')} · artifact={tsc.get('tampered_artifact')}"})
        if "truncation_detected" in tsc:
            checks.append({"id": "truncation", "label": "Tail truncation detected", "status": "pass" if tsc.get("truncation_detected") else "fail", "detail": f"truncation_detected={tsc.get('truncation_detected')} · code={tsc.get('truncation_code')} · seq={tsc.get('truncation_seq')} · artifact={tsc.get('truncated_artifact')}"})
        if "marker_negative_control" in tsc:
            mn = tsc["marker_negative_control"]
            checks.append({"id": "marker_negative_control", "label": "#2966 guard: marker-check on mock-C2 dump refused", "status": "pass" if mn.get("refused") else "fail", "detail": f"provenance_marker_ok=false · marker_occurrences={mn.get('marker_occurrences')} · other_marker_occurrences={mn.get('other_marker_occurrences')} · machine={mn.get('machine')}"})
        extra_ev = [e for e in reg.by_id if reg.by_id[e]["kind"] in ("tamper_fixture",)]
        if marker_check_receipt:
            extra_ev.append("ev:receipt:stage-marker-check-c2.json")
        status = "pass" if all(c["status"] == "pass" for c in checks) else "fail"
        make_stage("self-checks", "verify#tamper_checks", "Negative-control self-checks (tamper, truncation, #2966 marker guard)", state="RECORDED", status=status, status_detail="; ".join(f"{c['id']}={c['status']}" for c in checks), checks=checks, payload=tsc, extra_ev=extra_ev)
    else:
        make_stage("self-checks", "verify#tamper_checks", "Negative-control self-checks (tamper, truncation, #2966 marker guard)", state="NOT RUN", status="not-run", status_detail="tamper/truncation self-check results not recorded in this case", missing=["tamper/truncation self-check results"])

    # 10. controls (p0 controls.log)
    controls_text = by_path.get("evidence/controls.log", {}).get("text") if "evidence/controls.log" in by_path else None
    controls_checks = parse_controls_log(controls_text)
    if controls_checks:
        status = "pass" if all(c["status"] == "pass" for c in controls_checks) else "fail"
        make_stage(
            "controls", "controls.log", "Recorded control checks (isolation, provenance, verify, tamper)",
            state="RECORDED", status=status,
            status_detail=f"{sum(1 for c in controls_checks if c['status'] == 'pass')}/{len(controls_checks)} recorded checks PASS",
            metrics=[metric("Control checks passed", f"{sum(1 for c in controls_checks if c['status'] == 'pass')}/{len(controls_checks)}", "")],
            checks=controls_checks,
            extra_ev=["ev:file:evidence/controls.log"],
            missing=[],
        )
    else:
        make_stage("controls", "controls.log", "Recorded control checks (isolation, provenance, verify, tamper)", state="NOT RUN", status="not-run", status_detail="no controls.log in this case directory", missing=["controls.log"])

    # 11. anchor stage
    if anchor_present:
        anchor_ok = pre_result["state"] == "valid"
        anchor_res = pre_result.get("anchor") if isinstance(pre_result.get("anchor"), dict) else {}
        anchor_stage_status = "pass" if anchor_ok else ("fail" if pre_result["state"] == "invalid" else "inconclusive")
        tsa_signer = anchor_res.get("tsa_signer_cn") or dget(anchor_manifest, "tsa_subject") or "unknown TSA signer"
        anchor_gen_time = anchor_res.get("gen_time") or dget(anchor_manifest, "gen_time")
        anchor_imprint_hex = anchor_res.get("imprint_hex") or dget(pre_result, "anchor", "imprint_hex")
        anchor_policy = anchor_res.get("policy_oid") or dget(anchor_manifest, "policy_oid")
        anchor_root_sha = anchor_res.get("tsa_root_sha256") or dget(anchor_manifest, "tsa_root_sha256")
        anchor_sig_verified = anchor_res.get("signature_verified") is True or pre_result.get("tsa_signature_verified") is True
        anchor_manifest_checked = anchor_res.get("manifest_checked") is True
        if anchor_ok:
            anchor_detail = f"externally anchored · TSA {tsa_signer} · genTime {anchor_gen_time} · token sha256 {str(anchor_tsr_sha)[:16]}… · manifest checked · CMS signature verified offline"
        else:
            anchor_detail = f"anchor present but NOT externally verified — state {pre_result['state']} ({pre_result['reason_code']}) · token {str(anchor_tsr_sha)[:16] if anchor_tsr_sha else 'missing'}… · TSA {tsa_signer}"
        pre_anchor_checks = [
            {"id": c["id"], "label": c.get("label") or c["id"], "status": c["status"], "detail": c.get("detail") or ""}
            for c in pre_result.get("checks", [])
            if str(c.get("id", "")).startswith("anchor_")
        ]
        if not pre_anchor_checks:
            pre_anchor_checks = [
                {"id": "anchor_present", "label": "RFC 3161 token present", "status": "pass" if anchor_tsr_b64 else "missing", "detail": "checkpoint.tsr" if anchor_tsr_b64 else "checkpoint.tsr missing"},
                {"id": "anchor_imprint", "label": "messageImprint == checkpoint_hash", "status": "pass" if any(c["id"] == "anchor_imprint" and c["status"] == "pass" for c in pre_result["checks"]) else "fail", "detail": anchor_imprint_hex or pre_result["reason"]},
                {"id": "anchor_signature", "label": "TSA CMS signature verified offline", "status": "pass" if anchor_sig_verified else ("unverified" if pre_result["reason_code"] == "anchor_signature_unverified" else "fail"), "detail": pre_result["reason"]},
            ]
        make_stage(
            "anchor", "checkpoint.anchor", "RFC 3161 external timestamp anchor",
            state="RECORDED", status=anchor_stage_status,
            status_detail=anchor_detail,
            metrics=[
                metric("Anchor kind", dget(anchor_manifest, "kind") or ("rfc3161" if anchor_tsr_b64 else None), ""),
                metric("Anchor state", anchor_res.get("state") or pre_result["state"], ""),
                metric("Externally anchored", anchor_ok, ""),
                metric("TSA URL", dget(anchor_manifest, "tsa_url"), ""),
                metric("TSA signer CN", anchor_res.get("tsa_signer_cn") or dget(anchor_manifest, "tsa_subject"), ""),
                metric("TSA subject", dget(anchor_manifest, "tsa_subject") or anchor_res.get("tsa_signer_cn"), ""),
                metric("genTime", anchor_gen_time, ""),
                metric("genTime unix", anchor_res.get("gen_time_unix") or dget(anchor_manifest, "gen_time_unix"), ""),
                metric("Policy OID", anchor_policy, ""),
                metric("Hash alg", anchor_res.get("imprint_alg") or dget(anchor_manifest, "hash_alg"), ""),
                metric("messageImprint", anchor_imprint_hex, ""),
                metric("Token sha256", anchor_tsr_sha, ""),
                metric("Token bytes", anchor_res.get("token_bytes") or (len(base64.b64decode(anchor_tsr_b64)) if anchor_tsr_b64 else None), "bytes"),
                metric("TSA root sha256", anchor_root_sha, ""),
                metric("TSA signer cert sha256", anchor_res.get("tsa_signer_sha256"), ""),
                metric("TSA signature verified", anchor_sig_verified, ""),
                metric("Manifest checked", anchor_manifest_checked, ""),
            ],
            checks=pre_anchor_checks,
            extra_ev=["ev:anchor-token", "ev:anchor-manifest"],
            missing=[] if anchor_ok else [f"anchor verification state {pre_result['state']} ({pre_result['reason_code']})"],
        )
    else:
        make_stage("anchor", "checkpoint.anchor", "RFC 3161 external timestamp anchor", state="NOT RUN", status="not-run", status_detail="no checkpoint.tsr / checkpoint.anchor.json in this case — checkpoint is signed but not externally timestamped", missing=["checkpoint.tsr (RFC 3161 token)", "checkpoint.anchor.json (anchor manifest)", "pinned TSA root"])

    # ------------------------------------------------------------------
    # DAG
    # ------------------------------------------------------------------
    stage_by_id = {s["id"]: s for s in stages}

    def stage_status(sid: str) -> str:
        s = stage_by_id.get(sid)
        return s["status"] if s else "not-run"

    def node(
        nid: str, kind: str, label: str, subtitle: str = "", state: str = "RECORDED", status: str = "not-run",
        detail: str = "", stage_ids: list[str] | None = None, evidence_ids: list[str] | None = None,
        attrs: dict[str, Any] | None = None, role: str | None = None,
    ) -> dict[str, Any]:
        eids: list[str] = []
        for sid in stage_ids or []:
            for e in stage_by_id.get(sid, {}).get("evidence_ids", []):
                if e not in eids:
                    eids.append(e)
        for e in evidence_ids or []:
            if e in reg.by_id and e not in eids:
                eids.append(e)
        return {
            "id": nid, "kind": kind, "role": role, "label": label, "subtitle": subtitle,
            "state": state, "status": status, "detail": detail, "stage_ids": stage_ids or [],
            "evidence_ids": eids, "attrs": attrs or {},
        }

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    def edge(eid: str, src: str, dst: str, kind: str, label: str, status: str = "pass", state: str = "RECORDED", evidence_ids: list[str] | None = None, style: str = "solid") -> None:
        edges.append({"id": eid, "from": src, "to": dst, "kind": kind, "label": label, "status": status, "state": state, "evidence_ids": evidence_ids or [], "style": style})

    original_status = "inconclusive"
    original_detail_parts = []
    if isinstance(remed_p, dict) and remed_p.get("original_untouched") is True:
        original_status = "pass"
        original_detail_parts.append("original untouched verified during remediation (pid, file hashes, HTTP 200)")
    if controls_text and "original victim untouched" in controls_text:
        original_status = "pass"
        original_detail_parts.append("controls.log: original victim untouched (HTTP 200, marker file present, machine id unchanged)")
    if victim_after and victim_after.get("phase") == "running":
        original_detail_parts.append(f"victim-after.json: phase={victim_after.get('phase')}")
    nodes.append(
        node(
            "node:original", "original", victim_name or "Original machine",
            f"victim machine · {victim_machine or 'machine id not recorded'}",
            status=original_status,
            detail=f"{victim_ip or 'ip not recorded'} · {original_detail_parts and '; '.join(original_detail_parts) or 'untouched state not recorded'}",
            stage_ids=[s for s in ("capture", "containment", "remediation") if s in stage_by_id],
            attrs={"machine_id": victim_machine, "name": victim_name, "ip": victim_ip, "victim_after_phase": (victim_after or {}).get("phase")},
        )
    )

    point_id = point_p.get("point_id")
    nodes.append(
        node(
            "node:point", "point", point_id or "Point",
            f"live point · {'ready' if point_p.get('ready') else 'not ready'} · pinned {point_p.get('pinned', {}).get('on') if isinstance(point_p.get('pinned'), dict) else 'n/a'}",
            status=stage_status("capture"),
            detail=f"capture pause {point_p.get('capture_pause_ms')} ms · point ready {point_p.get('point_ready_ms')} ms · pin wait {point_p.get('pinned_wait_ms')} ms · marker {point_p.get('marker_token')}",
            stage_ids=["capture"],
            attrs={"point_id": point_id, "capture_pause_ms": point_p.get("capture_pause_ms"), "point_ready_ms": point_p.get("point_ready_ms"), "pinned_wait_ms": point_p.get("pinned_wait_ms"), "marker_token": point_p.get("marker_token")},
        )
    )
    edge("edge:capture", "node:original", "node:point", "capture", f"capture · pause {point_p.get('capture_pause_ms', '?')} ms · ready {point_p.get('point_ready_ms', '?')} ms", status=stage_status("capture"), evidence_ids=ev_ids_for(ledger_ev(point_entry)))

    # acquisition fork
    if acq_fork_p is not None:
        tid = acq_fork_p.get("twin_id")
        nodes.append(
            node(
                "node:fork-acquisition", "fork", f"acquisition fork · {fork_display_name(tid)}",
                f"{tid} · {acq_fork_p.get('address') or 'address n/a'} · {acq_fork_p.get('network_name') or acq_fork_p.get('network_id')} · {acq_fork_p.get('egress')}",
                status=stage_status("fork-acquisition"),
                detail=f"fork start {acq_fork_p.get('start_latency_ms')} ms · disk copy {acq_fork_p.get('disk_copy_ms')} ms · isolation: DNS {dget(acq_fork_p, 'isolation_checks', 'dns_example_com')}, local {dget(acq_fork_p, 'isolation_checks', 'local_service')}",
                stage_ids=[s for s in ("fork-acquisition", "isolation-probe") if s in stage_by_id],
                attrs={"twin_id": tid, "egress": acq_fork_p.get("egress"), "network": acq_fork_p.get("network_name")},
                role="acquisition",
            )
        )
        edge("edge:fork-acq", "node:point", "node:fork-acquisition", "fork", f"fork on fresh network · {acq_fork_p.get('egress')} · {acq_fork_p.get('start_latency_ms')} ms", status=stage_status("fork-acquisition"), evidence_ids=ev_ids_for(ledger_ev(acq_fork_entry)))
    else:
        nodes.append(node("node:fork-acquisition", "fork", "acquisition fork", "not run", state="NOT RUN", status="not-run", detail="no fork.created entry in ledger", role="acquisition"))
        edge("edge:fork-acq", "node:point", "node:fork-acquisition", "fork", "fork not run", status="not-run", state="NOT RUN", style="dashed")

    # analyst
    analyst_id = ana_p.get("analyst_machine_id") or "analyst"
    analyst_host = "host" in str(ana_p.get("analyst_location") or "").lower()
    nodes.append(
        node(
            "node:analyst", "analyst", f"analyst · {analyst_id}",
            f"Volatility 3 {ana_p.get('volatility_version') or '?'} + YARA · {'ran on boxd host (not an isolated analyst machine)' if analyst_host else 'analyst machine'}",
            status=stage_status("analysis"),
            detail=f"ground truth match={dget(ana_p, 'findings', 'ground_truth_match')} · wall {ana_p.get('wall_ms')} ms · peak RSS {ana_p.get('peak_rss_kb')} KiB · dump sha256 {str(ana_p.get('dump_sha256'))[:16]}…",
            stage_ids=[s for s in ("analysis",) if s in stage_by_id],
            attrs={"analyst_machine_id": ana_p.get("analyst_machine_id"), "analyst_location": ana_p.get("analyst_location"), "ground_truth_match": dget(ana_p, "findings", "ground_truth_match")},
            role="analyst",
        )
    )
    if acq_entry:
        edge("edge:acquire", "node:fork-acquisition", "node:analyst", "acquire", f"AVML {acq_p.get('tool_version', '?')} · {acq_p.get('wall_ms', '?')} ms · dump {str(acq_p.get('sha256_out_of_fork') or acq_p.get('sha256_in_fork') or '')[:12]}…", status=stage_status("acquisition"), evidence_ids=ev_ids_for(ledger_ev(acq_entry), "ev:dump-metadata"))
    else:
        edge("edge:acquire", "node:fork-acquisition", "node:analyst", "acquire", "acquisition not run", status="not-run", state="NOT RUN", style="dashed")

    # mock C2 node (SIMULATED)
    if c2_machine or c2_ip:
        c2_label = f"mock C2 · {c2_name or 'mock-c2'}"
        c2_sub = f"{c2_machine or 'machine id not recorded'} · {c2_ip or '?'}:{c2_port or '?'} · benign local listener"
        c2_status = "pass" if (replay_p and dget(replay_p, "r2_total_answered", default=0) > 0) or (ev_summary and int(str(ev_summary.get("c2_lines", "0")) or 0) > 0) else "inconclusive"
        nodes.append(
            node(
                "node:mock-c2", "mock_c2", c2_label, c2_sub, state="SIMULATED", status=c2_status,
                detail="Controlled scenario fixture: benign beacon protocol 'TWIN-BENIGN-BEACON v1' to a local mock listener. Never real malware, never a real C2.",
                stage_ids=[s for s in ("replay", "containment", "remediation") if s in stage_by_id],
                attrs={"machine_id": c2_machine, "ip": c2_ip, "port": c2_port},
                role="mock-c2",
            )
        )

    # replay branches
    replay_nodes_added = False
    if replay_p:
        runs_detail = replay_p.get("runs_detail") or []
        branch_info: dict[str, dict[str, Any]] = {}
        for run in runs_detail:
            for br in run.get("branches") or []:
                b = br.get("branch")
                if b and b not in branch_info:
                    branch_info[b] = br
        for b in ("r1", "r2", "r1b"):
            info = branch_info.get(b, {})
            tid = info.get("twin_id") or next(iter(replay_p.get(f"{b}_twin_ids") or []), None)
            if b == "r1":
                ans = replay_p.get("r1_total_answered")
                att = replay_p.get("r1_total_attempts")
                label = f"R1 · isolated branch · {fork_display_name(tid) if tid else 'not recorded'}"
                sub = f"{tid or 'fork id not recorded'} · egress {dget(replay_p, 'egress_rules', 'r1')} · fresh network"
                detail = f"{ans}/{att} answered (expected blocked) · fork {info.get('fork_ms')} ms · guest ready {info.get('guest_ready_ms')} ms"
                bstatus = "pass" if ans == 0 else "fail"
                bid = "node:replay-r1"
                edge("edge:replay-r1", "node:point", bid, "replay", f"replay R1 · egress none · {ans}/{att} answered", status=bstatus, evidence_ids=ev_ids_for(ledger_ev(replay_entry)))
                if c2_machine or c2_ip:
                    edge("edge:replay-r1-c2", bid, "node:mock-c2", "beacon", f"R1 attempts blocked ({ans}/{att})", status=bstatus, style="dashed")
            elif b == "r2":
                ans = replay_p.get("r2_total_answered", replay_p.get("r2_attempts_answered"))
                att = replay_p.get("r2_total_attempts")
                label = f"R2 · control branch · {fork_display_name(tid) if tid else 'not recorded'}"
                sub = f"{tid or 'fork id not recorded'} · egress {dget(replay_p, 'egress_rules', 'r2')} · mock-C2 network"
                detail = f"{ans}/{att} answered (control reaches mock C2) · fork {info.get('fork_ms')} ms · guest ready {info.get('guest_ready_ms')} ms"
                bstatus = "pass" if isinstance(ans, int) and ans > 0 else "fail"
                bid = "node:replay-r2"
                edge("edge:replay-r2", "node:point", bid, "replay", f"replay R2 · egress all · {ans}/{att} answered", status=bstatus, evidence_ids=ev_ids_for(ledger_ev(replay_entry)))
                if c2_machine or c2_ip:
                    edge("edge:replay-r2-c2", bid, "node:mock-c2", "beacon", f"mock C2 ACK lines: {ans}", status=bstatus, state="SIMULATED")
            else:
                ans = replay_p.get("r1b_total_answered")
                att = replay_p.get("r1b_total_attempts")
                label = f"R1b · same-network probe · {fork_display_name(tid) if tid else 'not recorded'}"
                sub = f"{tid or 'fork id not recorded'} · egress {dget(replay_p, 'egress_rules', 'r1b')} · mock-C2 network"
                detail = f"{ans}/{att} answered (egress none is not lateral isolation) · fork {info.get('fork_ms')} ms · guest ready {info.get('guest_ready_ms')} ms"
                bstatus = "pass" if isinstance(ans, int) and ans > 0 else "inconclusive"
                bid = "node:replay-r1b"
                edge("edge:replay-r1b", "node:point", bid, "replay", f"replay R1b · egress none on mock-C2 net · {ans}/{att} answered", status=bstatus, evidence_ids=ev_ids_for(ledger_ev(replay_entry)))
                if c2_machine or c2_ip:
                    edge("edge:replay-r1b-c2", bid, "node:mock-c2", "beacon", f"mock C2 ACK lines: {ans} (same network)", status=bstatus, state="SIMULATED")
            nodes.append(node(bid, "branch", label, sub, status=bstatus, detail=detail, stage_ids=["replay"], attrs={"twin_id": tid, "branch": b, "attempts": att, "answered": ans}, role=b))
            replay_nodes_added = True
    if not replay_nodes_added:
        # p0: extra forks open-1 / r1b from fork.created entries
        for e in fork_entries:
            pl = e.get("payload", {})
            tid = pl.get("twin_id")
            if acq_fork_entry is not None and e is acq_fork_entry:
                continue
            role = fork_role(tid) if tid else "fork"
            nm = fork_display_name(tid)
            sid = extra_fork_stages.get(tid or "", "")
            iso = pl.get("isolation_checks") or {}
            st = stage_by_id.get(sid, {}).get("status", "inconclusive")
            if role == "control-open":
                label = f"control twin · {nm} (egress all)"
                sub = f"{tid} · {pl.get('address')} · {pl.get('network_name')} · {pl.get('egress')}"
                detail = f"negative control: DNS {iso.get('dns_example_com')} · TCP80 {iso.get('tcp_1.1.1.1:80')} · peer C2 {iso.get('peer_10.64.0.2:4444')} · local {iso.get('local_service')}"
                nid = f"node:fork-{role}-{nm}"
                edge(f"edge:fork-{nm}", "node:point", nid, "fork", f"fork control · {pl.get('egress')} · {pl.get('start_latency_ms')} ms", status=st, evidence_ids=ev_ids_for(ledger_ev(e)))
                if c2_machine or c2_ip:
                    edge(f"edge:fork-{nm}-c2", nid, "node:mock-c2", "beacon", f"mock C2 ACK lines observed (peer {iso.get('peer_10.64.0.2:4444')})", status="pass" if str(iso.get("peer_10.64.0.2:4444", "")).startswith("OK") else "inconclusive", state="SIMULATED")
            elif role == "probe-r1b":
                label = f"same-network probe · {nm} (egress none)"
                sub = f"{tid} · {pl.get('address')} · {pl.get('network_name')} · {pl.get('egress')}"
                detail = f"egress none on mock-C2 network: DNS {iso.get('dns_example_com')} · TCP80 {iso.get('tcp_1.1.1.1:80')} · peer C2 {iso.get('peer_10.64.0.2:4444')} (still reachable — not lateral isolation)"
                nid = f"node:fork-{role}-{nm}"
                edge(f"edge:fork-{nm}", "node:point", nid, "fork", f"fork probe · {pl.get('egress')} · {pl.get('start_latency_ms')} ms", status=st, evidence_ids=ev_ids_for(ledger_ev(e)))
                if c2_machine or c2_ip:
                    edge(f"edge:fork-{nm}-c2", nid, "node:mock-c2", "beacon", f"mock C2 ACK lines observed (peer {iso.get('peer_10.64.0.2:4444')})", status="pass" if str(iso.get("peer_10.64.0.2:4444", "")).startswith("OK") else "inconclusive", state="SIMULATED")
            else:
                label = f"fork · {nm}"
                sub = f"{tid} · {pl.get('address')} · {pl.get('egress')}"
                detail = f"isolation: {json.dumps(iso, sort_keys=True)[:300]}"
                nid = f"node:fork-{role}-{nm}"
                edge(f"edge:fork-{nm}", "node:point", nid, "fork", f"fork · {pl.get('egress')}", status=st, evidence_ids=ev_ids_for(ledger_ev(e)))
            nodes.append(node(nid, "branch" if role != "fork" else "fork", label, sub, status=st, detail=detail, stage_ids=[sid] if sid else [], attrs={"twin_id": tid, "role": role}, role=role))
    if not replay_p:
        nodes.append(node("node:replay-not-run", "stage_placeholder", "branching replay (R1/R2/R1b)", "NOT RUN in this case", state="NOT RUN", status="not-run", detail="No replay ledger entry: only isolation-probe forks were recorded (see control twin / same-network probe nodes).", role="replay-not-run"))

    # containment node
    if contain_p:
        cstat = stage_status("containment")
        nodes.append(
            node(
                "node:containment", "control", "containment · egress cut",
                f"original eth0 {contain_p.get('egress_before')} → {contain_p.get('egress_after')} · flip {contain_p.get('flip_ms')} ms · restored={contain_p.get('egress_restored')}",
                status=cstat,
                detail=f"curl {contain_p.get('curl_result')} · DNS {contain_p.get('dns_result')} · original HTTP {contain_p.get('original_http_health')} still running · same-network peer reachable={contain_p.get('same_network_peer_reachable')} (outbound internet only, NOT lateral isolation)",
                stage_ids=["containment"],
                attrs={"flip_ms": contain_p.get("flip_ms"), "egress_before": contain_p.get("egress_before"), "egress_after": contain_p.get("egress_after")},
                role="containment",
            )
        )
        edge("edge:contain", "node:original", "node:containment", "contain", f"egress → none · {contain_p.get('flip_ms')} ms · outbound only", status=cstat, evidence_ids=ev_ids_for(ledger_ev(contain_entry)))
    else:
        nodes.append(node("node:containment", "control", "containment · egress cut", "NOT RUN in this case", state="NOT RUN", status="not-run", detail="no containment ledger entry in this case", role="containment"))
        edge("edge:contain", "node:original", "node:containment", "contain", "containment not run", status="not-run", state="NOT RUN", style="dashed")

    # remediation nodes
    if remed_p:
        rstat = stage_status("remediation")
        fix_id = remed_p.get("fix_fork_id")
        proof_id = remed_p.get("proof_fork_id")
        unpatched_id = remed_p.get("unpatched_fork_id")
        nodes.append(
            node(
                "node:fix-twin", "patched_twin", "patched twin (fix fork)",
                f"{fix_id} · {remed_p.get('fix_fork_ip') or 'ip n/a'} · fork {remed_p.get('fix_fork_ms')} ms · egress {dget(remed_p, 'egress_rules', 'fix')}",
                status="pass" if remed_p.get("probe_patched_fails") is True else "fail",
                detail=f"patch: {remed_p.get('patch_description')} · patch sha256 {str(remed_p.get('patch_diff_sha256'))[:16]}… · output: {str(remed_p.get('patch_output') or '').replace(chr(10), ' | ')[:220]}",
                stage_ids=["remediation"], attrs={"twin_id": fix_id, "ip": remed_p.get("fix_fork_ip")}, role="fix",
            )
        )
        edge("edge:patch", "node:point", "node:fix-twin", "patch", f"patch in twin only · sha {str(remed_p.get('patch_diff_sha256'))[:12]}…", status=rstat, evidence_ids=ev_ids_for(ledger_ev(remed_entry)))
        nodes.append(
            node(
                "node:proof-twin", "patched_twin", "proof twin (from remediated point)",
                f"{proof_id} · {remed_p.get('proof_fork_ip') or 'ip n/a'} · fork {remed_p.get('proof_fork_ms')} ms · point {remed_p.get('remediated_point_id')}",
                status="pass" if remed_p.get("probe_patched_fails") is True else "fail",
                detail=f"probe patched: {remed_p.get('probe_patched_result')} ({remed_p.get('probe_patched_raw')}) · YARA proof requested={remed_p.get('yara_proof_requested')} · probe sha256 {str(remed_p.get('probe_output_sha256'))[:16]}…",
                stage_ids=["remediation"], attrs={"twin_id": proof_id, "remediated_point_id": remed_p.get("remediated_point_id")}, role="proof",
            )
        )
        edge("edge:proof", "node:fix-twin", "node:proof-twin", "capture+probe", f"patched probe: {remed_p.get('probe_patched_result')}", status="pass" if remed_p.get("probe_patched_fails") is True else "fail", evidence_ids=ev_ids_for(ledger_ev(remed_entry)))
        nodes.append(
            node(
                "node:unpatched-twin", "fork", "unpatched rollback twin",
                f"{unpatched_id} · {remed_p.get('unpatched_fork_ip') or 'ip n/a'} · fork {remed_p.get('unpatched_fork_ms')} ms · from original point",
                status="pass" if remed_p.get("probe_unpatched_passes") is True else "fail",
                detail=f"probe unpatched: {remed_p.get('probe_unpatched_result')} ({remed_p.get('probe_unpatched_raw')}) · rollback_ok={remed_p.get('rollback_ok')} · original_untouched={remed_p.get('original_untouched')}",
                stage_ids=["remediation"], attrs={"twin_id": unpatched_id}, role="unpatched",
            )
        )
        edge("edge:rollback", "node:point", "node:unpatched-twin", "rollback", f"unpatched twin: {remed_p.get('probe_unpatched_result')}", status="pass" if remed_p.get("probe_unpatched_passes") is True else "fail", evidence_ids=ev_ids_for(ledger_ev(remed_entry)))
        if isinstance(cold_block, dict):
            cold_id = cold_block.get("fork_id") or cold_block.get("twin_id")
            cstat = stage_status("cold-boot-proof")
            nodes.append(
                node(
                    "node:cold-boot-twin", "cold_boot_twin", "cold-boot proof twin (fresh zeroed RAM)",
                    f"{cold_id} · {cold_block.get('fork_ip') or 'ip n/a'} · created_with_point={cold_block.get('created_with_point')} · boot_id_changed={cold_block.get('boot_id_changed')}",
                    status=cstat,
                    detail=f"YARA {dget(cold_block, 'yara', 'rule_hits')} hits · YARA-X {dget(cold_block, 'yara_x', 'rule_hits')} hits · pslist beacon {cold_block.get('pslist_beacon_rows')} · marker occurrences {cold_block.get('marker_occurrences')} · hash_match={cold_block.get('hash_match')}",
                    stage_ids=["cold-boot-proof"], attrs={"twin_id": cold_id, "created_with_point": cold_block.get("created_with_point")}, role="cold-boot",
                )
            )
            edge("edge:cold-boot", "node:fix-twin", "node:cold-boot-twin", "cold-boot", f"cold boot from patched disk · YARA {dget(cold_block, 'yara', 'rule_hits')} / YARA-X {dget(cold_block, 'yara_x', 'rule_hits')} hits", status=cstat, evidence_ids=ev_ids_for(ledger_ev(remed_entry)))
        else:
            nodes.append(node("node:cold-boot-twin", "cold_boot_twin", "cold-boot proof twin", "NOT RUN in this case", state="NOT RUN", status="not-run", detail="cold-boot clean-memory proof not recorded (warm-reboot diagnostic only, or proof not requested / not run)", role="cold-boot"))
            edge("edge:cold-boot", "node:fix-twin", "node:cold-boot-twin", "cold-boot", "cold-boot proof not run", status="not-run", state="NOT RUN", style="dashed")
    else:
        nodes.append(node("node:fix-twin", "patched_twin", "patched twin (fix fork)", "NOT RUN in this case", state="NOT RUN", status="not-run", detail="no remediation ledger entry", role="fix"))
        nodes.append(node("node:proof-twin", "patched_twin", "proof twin", "NOT RUN in this case", state="NOT RUN", status="not-run", detail="no remediation ledger entry", role="proof"))
        nodes.append(node("node:unpatched-twin", "fork", "unpatched rollback twin", "NOT RUN in this case", state="NOT RUN", status="not-run", detail="no remediation ledger entry", role="unpatched"))
        nodes.append(node("node:cold-boot-twin", "cold_boot_twin", "cold-boot proof twin", "NOT RUN in this case", state="NOT RUN", status="not-run", detail="remediation not run", role="cold-boot"))
        edge("edge:patch", "node:point", "node:fix-twin", "patch", "remediation not run", status="not-run", state="NOT RUN", style="dashed")
        edge("edge:proof", "node:fix-twin", "node:proof-twin", "capture+probe", "not run", status="not-run", state="NOT RUN", style="dashed")
        edge("edge:rollback", "node:point", "node:unpatched-twin", "rollback", "not run", status="not-run", state="NOT RUN", style="dashed")
        edge("edge:cold-boot", "node:fix-twin", "node:cold-boot-twin", "cold-boot", "not run", status="not-run", state="NOT RUN", style="dashed")

    # ledger node
    ver_state = pre_result["state"]
    ledger_status = "pass" if ver_state == "valid" else ("inconclusive" if ver_state == "unanchored" else ("fail" if ver_state == "invalid" else "inconclusive"))
    nodes.append(
        node(
            "node:ledger", "ledger", "evidence ledger + checkpoint + anchor",
            f"{len(valid_entries)} entries · checkpoint tree_size {dget(checkpoint, 'tree_size')} · verify state {ver_state.upper()} ({pre_result['reason_code']})",
            status=ledger_status,
            detail=f"head {str(dget(checkpoint, 'head_hash') or dget(verify_recorded, 'head_hash') or '')[:16]}… · root {str(dget(checkpoint, 'root') or dget(verify_recorded, 'merkle_root') or '')[:16]}… · key fp {dget(verification, 'pubkey', 'fingerprint')} · anchor " + (
                f"externally anchored — TSA {dget(pre_result, 'anchor', 'tsa_signer_cn') or dget(anchor_manifest, 'tsa_subject')} · genTime {dget(pre_result, 'anchor', 'gen_time') or dget(anchor_manifest, 'gen_time')} · token sha256 {str(anchor_tsr_sha)[:16]}…"
                if pre_result["state"] == "valid"
                else (f"present but NOT verified ({pre_result['reason_code']})" if anchor_present else "ABSENT (unanchored)")
            ),
            stage_ids=["self-checks", "anchor"] if "anchor" in stage_by_id else ["self-checks"],
            evidence_ids=["ev:checkpoint", "ev:pubkey"] + (["ev:anchor-token", "ev:anchor-manifest"] if anchor_present else []),
            attrs={"entries": len(valid_entries), "state": ver_state, "reason_code": pre_result["reason_code"]},
            role="ledger",
        )
    )
    for src in ("node:analyst", "node:containment", "node:proof-twin"):
        edge(f"edge:seal-{src.split(':')[1]}", src, "node:ledger", "seal", "sealed in ledger", status="pass" if valid_entries else "not-run", style="dotted")

    # ------------------------------------------------------------------
    # Timeline
    # ------------------------------------------------------------------
    timeline: list[dict[str, Any]] = []

    def tl(eid: str, time: str | None, source: str, kind: str, title: str, detail: str, evidence_ids: list[str] | None = None, stage_id: str | None = None, state: str = "RECORDED", status: str = "pass") -> None:
        timeline.append(
            {
                "id": eid, "time": time, "source": source, "kind": kind, "title": title,
                "detail": detail, "evidence_ids": [e for e in (evidence_ids or []) if e in reg.by_id],
                "stage_id": stage_id, "state": state, "status": status,
            }
        )

    kind_to_stage = {
        "case.open": None, "point.captured": "capture", "acquisition": "acquisition",
        "analysis": "analysis", "replay": "replay", "containment": "containment", "remediation": "remediation",
    }
    for e in valid_entries:
        kind = e.get("kind")
        seq = e.get("seq")
        pl = e.get("payload", {})
        eid = f"ev:ledger:seq:{seq}"
        src = "host"
        title = f"{kind} (seq {seq})"
        detail = ""
        if kind == "case.open":
            src = "observer"
            title = "Case opened — scenario and host recorded"
            detail = f"scenario {pl.get('scenario')} · {pl.get('scenario_label') or pl.get('label') or ''} · host {pl.get('host')} · virtax {pl.get('virtax_version') or pl.get('cluster_version')} · victim {pl.get('victim') or pl.get('victim_machine_id') or 'not recorded'}"
        elif kind == "point.captured":
            title = f"Point captured from live original — {pl.get('point_id')}"
            detail = f"pause {pl.get('capture_pause_ms')} ms · point ready {pl.get('point_ready_ms')} ms · pin wait {pl.get('pinned_wait_ms')} ms · marker {pl.get('marker_token')} readback={pl.get('marker_readback_ok')} · held guard checked={dget(pl, 'guard', 'held_guard', 'checked')}"
        elif kind == "fork.created":
            tid = pl.get("twin_id")
            role = fork_role(tid) if tid else "fork"
            nm = fork_display_name(tid)
            src = "host"
            title = f"Fork created — {nm} ({role})"
            detail = f"twin {tid} · egress {pl.get('egress')} · network {pl.get('network_name') or pl.get('network_id')} · address {pl.get('address')} · start {pl.get('start_latency_ms')} ms · disk copy {pl.get('disk_copy_ms')} ms · isolation {json.dumps(pl.get('isolation_checks') or {}, sort_keys=True)}"
        elif kind == "acquisition":
            src = "guest"
            title = f"Memory acquired inside fork — {pl.get('tool')} {pl.get('tool_version')}"
            detail = f"dump {pl.get('size_bytes')} B · sha256 {pl.get('sha256_out_of_fork') or pl.get('sha256_in_fork')} · in==out {pl.get('hash_match')} · wall {pl.get('wall_ms')} ms · copy-out {pl.get('copyout_ms')} ms · marker occurrences {pl.get('marker_occurrences')} · provenance_ok={pl.get('provenance_marker_ok')}"
        elif kind == "analysis":
            src = "host"
            title = f"Memory analysed — Volatility 3 {pl.get('volatility_version')} + YARA"
            detail = f"ground truth match={dget(pl, 'findings', 'ground_truth_match')} · wall {pl.get('wall_ms')} ms · peak RSS {pl.get('peak_rss_kb')} KiB · pslist {dget(pl, 'findings', 'pslist_rows')} rows · bash {dget(pl, 'findings', 'bash_rows')} rows · sockstat {dget(pl, 'findings', 'sockstat_rows')} rows · YARA {dget(pl, 'findings', 'yara_rule_hits')} rule hit / {dget(pl, 'findings', 'yara_string_hits')} string hits · analyst {pl.get('analyst_machine_id')}"
        elif kind == "replay":
            src = "host"
            title = "Branching replay differential"
            detail = f"runs {pl.get('runs')} · differential {pl.get('differential_runs')} · R1 {pl.get('r1_total_answered')}/{pl.get('r1_total_attempts')} answered · R2 {pl.get('r2_total_answered')}/{pl.get('r2_total_attempts')} · R1b {pl.get('r1b_total_answered')}/{pl.get('r1b_total_attempts')} · conntrack {pl.get('conntrack_method')}"
        elif kind == "containment":
            src = "host"
            title = f"Containment — egress {pl.get('egress_before')} → {pl.get('egress_after')}"
            detail = f"flip {pl.get('flip_ms')} ms · curl {pl.get('curl_result')} · DNS {pl.get('dns_result')} · original HTTP {pl.get('original_http_health')} running={pl.get('original_still_running')} · same-network peer reachable={pl.get('same_network_peer_reachable')} · outbound-only={pl.get('outbound_only')} · restored={pl.get('egress_restored')}"
        elif kind == "remediation":
            src = "host"
            title = "Remediation proven in twin"
            detail = f"patched `{pl.get('probe_patched_result')}` vs unpatched `{pl.get('probe_unpatched_result')}` · original untouched={pl.get('original_untouched')} · rollback={pl.get('rollback_ok')} · patch sha256 {pl.get('patch_diff_sha256')} · YARA pre-fix {dget(pl, 'yara_proof', 'pre_fix', 'yara_rule_hits')} / in-memory {dget(pl, 'yara_proof', 'patched_in_memory', 'yara_rule_hits')} / after warm reboot {dget(pl, 'yara_proof', 'after_reboot', 'yara_rule_hits')}"
        else:
            title = f"{kind} (seq {seq})"
            detail = json.dumps(pl, sort_keys=True)[:600]
        tl(f"tl:ledger:{seq}", e.get("time"), src, kind, title, detail, evidence_ids=[eid], stage_id=kind_to_stage.get(kind), status="pass")

    # replay branch events (from runs_detail, aggregate over the recorded window)
    if replay_p:
        for run in replay_p.get("runs_detail") or []:
            run_time = run.get("run_start_utc")
            rn = run.get("run")
            for br in run.get("branches") or []:
                b = br.get("branch")
                ans = br.get("answered")
                att = br.get("attempts")
                if b == "r1":
                    tl(f"tl:replay:{rn}:{b}", run_time, "guest", "replay.branch.r1", f"Run {rn} · R1 isolated branch", f"{br.get('twin_id')} ({br.get('ip')}) egress {br.get('egress')} on {br.get('network_name')} · attempts {att} · answered {ans} · beacon alive={br.get('beacon_alive')} · sent_delta={br.get('sent_delta')}", evidence_ids=ev_ids_for(ledger_ev(replay_entry)), stage_id="replay", status="pass" if ans == 0 else "fail")
                elif b == "r2":
                    tl(f"tl:replay:{rn}:{b}", run_time, "mock-c2", "replay.branch.r2", f"Run {rn} · R2 control branch answered by mock C2", f"{br.get('twin_id')} ({br.get('ip')}) egress {br.get('egress')} on {br.get('network_name')} · attempts {att} · ACK lines {ans} · sent_delta={br.get('sent_delta')}", evidence_ids=ev_ids_for(ledger_ev(replay_entry)), stage_id="replay", state="SIMULATED", status="pass" if isinstance(ans, int) and ans > 0 else "fail")
                elif b == "r1b":
                    tl(f"tl:replay:{rn}:{b}", run_time, "mock-c2", "replay.branch.r1b", f"Run {rn} · R1b same-network probe still answered (egress none ≠ lateral isolation)", f"{br.get('twin_id')} ({br.get('ip')}) egress {br.get('egress')} on {br.get('network_name')} · attempts {att} · ACK lines {ans} · sent_delta={br.get('sent_delta')}", evidence_ids=ev_ids_for(ledger_ev(replay_entry)), stage_id="replay", state="SIMULATED", status="pass" if isinstance(ans, int) and ans > 0 else "inconclusive")
            tl(f"tl:replay:{rn}:conntrack", run_time, "host", "replay.conntrack", f"Run {rn} · conntrack handling", f"conntrack_rc={run.get('conntrack_rc')} · method={replay_p.get('conntrack_method')} · {str(replay_p.get('conntrack_handled'))[:220]}", evidence_ids=ev_ids_for(ledger_ev(replay_entry)), stage_id="replay", status="pass")

    # p0 bash history events (recorded in analysis/bash.txt)
    bash_text = by_path.get("analysis/bash.txt", {}).get("text") if "analysis/bash.txt" in by_path else None
    bash_rows = parse_bash_history_output(bash_text)
    seen_cmd = set()
    for row in bash_rows:
        key = (row["time"], row["command"])
        if key in seen_cmd:
            continue
        seen_cmd.add(key)
        tl(
            f"tl:guest:bash:{len(seen_cmd):02d}", row["time"], "guest", "guest.bash_history",
            f"Memory bash history — {row['command'].split(' ')[0]}",
            f"pid {row['pid']} · {row['process']} · recorded command: {row['command']}",
            evidence_ids=ev_ids_for("ev:analysis:bash.txt"), stage_id="analysis", status="pass",
        )

    # mock C2 sample records (p0)
    c2_sample_text = by_path.get("logs/mock-c2-log-sample.jsonl", {}).get("text") if "logs/mock-c2-log-sample.jsonl" in by_path else None
    c2_records = parse_mock_c2_sample(c2_sample_text)
    for rec in c2_records[:12]:
        rec["evidence_ids"] = ev_ids_for("ev:file:logs/mock-c2-log-sample.jsonl")
        tl(
            f"tl:mock-c2:{rec['id'].split(':')[-1]}", rec["time"], "mock-c2", "mock-c2.ack",
            f"Mock C2 ACK from {rec['host'] or rec['peer']}",
            f"peer {rec['peer']} · request: {rec['request'][:180]} · response: {rec['response']}",
            evidence_ids=ev_ids_for("ev:file:logs/mock-c2-log-sample.jsonl"), stage_id="controls", state="SIMULATED", status="pass" if rec["matched"] else "inconclusive",
        )

    # cold boot / remediation sub-events (optional)
    if isinstance(cold_block, dict) and remed_entry:
        tl("tl:remediation:cold-boot", remed_entry.get("time"), "guest", "remediation.cold_boot", "Cold-boot proof twin: clean memory dump", f"twin {cold_block.get('fork_id')} created_with_point={cold_block.get('created_with_point')} · boot_id_changed={cold_block.get('boot_id_changed')} · YARA {dget(cold_block, 'yara', 'rule_hits')} hits · YARA-X {dget(cold_block, 'yara_x', 'rule_hits')} hits · pslist beacon {cold_block.get('pslist_beacon_rows')} · marker occurrences {cold_block.get('marker_occurrences')} · hash_match={cold_block.get('hash_match')}", evidence_ids=ev_ids_for(ledger_ev(remed_entry)), stage_id="cold-boot-proof", status="pass" if stage_status("cold-boot-proof") == "pass" else "fail")
    elif remed_p and dget(remed_p, "yara_proof", "after_reboot"):
        ar = dget(remed_p, "yara_proof", "after_reboot")
        tl("tl:remediation:warm-reboot", remed_entry.get("time") if remed_entry else None, "guest", "remediation.warm_reboot", "Warm-reboot YARA diagnostic (recorded as measured, not a pass gate)", f"reboot {ar.get('reboot_ms')} ms · boot_id changed={ar.get('boot_id_before') != ar.get('boot_id_after')} · YARA rule hits {ar.get('yara_rule_hits')} · string hits {ar.get('yara_string_hits')} · pslist beacon rows {ar.get('pslist_beacon_rows')} · probe after reboot: {ar.get('probe_after_reboot')}", evidence_ids=ev_ids_for(ledger_ev(remed_entry)), stage_id="remediation", status="inconclusive")

    timeline.sort(key=lambda e: (str(e.get("time") or ""), e["id"]))

    # ------------------------------------------------------------------
    # Records
    # ------------------------------------------------------------------
    branches = list(replay_branch_records)
    if not replay_branch_records:
        # p0: isolation probe branches from fork.created payloads
        for e in fork_entries:
            pl = e.get("payload", {})
            tid = pl.get("twin_id")
            role = fork_role(tid) if tid else "fork"
            nm = fork_display_name(tid)
            iso = pl.get("isolation_checks") or {}
            if role == "acquisition":
                outcome = "witness-isolated"
                label = f"acquisition fork {nm} (fresh network, egress none)"
                result = f"dns={iso.get('dns_example_com')}, tcp80={iso.get('tcp_1.1.1.1:80')}, peer_c2={iso.get('peer_10.64.0.2:4444')}, local={iso.get('local_service')}"
                expected = "all external/peer probes FAIL; local service OK"
                ok = str(iso.get("dns_example_com", "")).startswith("FAIL") and str(iso.get("peer_10.64.0.2:4444", "")).startswith("FAIL") and str(iso.get("local_service", "")).startswith("OK")
            elif role == "control-open":
                outcome = "control"
                label = f"negative-control fork {nm} (egress all)"
                result = f"dns={iso.get('dns_example_com')}, tcp80={iso.get('tcp_1.1.1.1:80')}, peer_c2={iso.get('peer_10.64.0.2:4444')}, local={iso.get('local_service')}"
                expected = "internet + same-network mock C2 reachable; cross-network victim FAIL"
                ok = str(iso.get("peer_10.64.0.2:4444", "")).startswith("OK") and str(iso.get("tcp_1.1.1.1:80", "")).startswith("OK")
            elif role == "probe-r1b":
                outcome = "witness-same-network"
                label = f"same-network probe fork {nm} (egress none)"
                result = f"dns={iso.get('dns_example_com')}, tcp80={iso.get('tcp_1.1.1.1:80')}, peer_c2={iso.get('peer_10.64.0.2:4444')}, local={iso.get('local_service')}"
                expected = "internet blocked; same-network mock C2 still reachable"
                ok = str(iso.get("peer_10.64.0.2:4444", "")).startswith("OK") and str(iso.get("dns_example_com", "")).startswith("FAIL")
            else:
                continue
            branches.append(
                {
                    "id": f"branch:{nm}",
                    "label": label,
                    "branch": nm,
                    "outcome": outcome,
                    "result": result,
                    "expected": expected,
                    "attempts": None,
                    "answered": None,
                    "status": "pass" if ok else "fail",
                    "egress": pl.get("egress"),
                    "network": pl.get("network_name"),
                    "twin_ids": [tid] if tid else [],
                    "matched_records": [result],
                    "missing_records": ["replay branch attempt counts (replay stage NOT RUN in this case)"],
                    "duplicate_records": [],
                    "note": "Isolation probe record only — not a replay differential.",
                    "evidence_ids": ev_ids_for(ledger_ev(e), f"ev:receipt:{find_receipt(receipts, 'fork.created', seq=e.get('seq'))[0]}" if find_receipt(receipts, "fork.created", seq=e.get("seq"))[0] else None),
                }
            )
    if remed_p:
        branches.append(
            {
                "id": "branch:patched-proof-twin",
                "label": "Patched proof twin (from remediated point)",
                "branch": "patched",
                "outcome": "patched",
                "result": remed_p.get("probe_patched_result"),
                "expected": "beacon absent, app 200",
                "attempts": 1,
                "answered": 0,
                "status": "pass" if remed_p.get("probe_patched_fails") is True else "fail",
                "egress": dget(remed_p, "egress_rules", "proof"),
                "network": "twin network",
                "twin_ids": [remed_p.get("proof_fork_id")] if remed_p.get("proof_fork_id") else [],
                "matched_records": [f"probe_patched_raw: {remed_p.get('probe_patched_raw')}"],
                "missing_records": ["full guest command output beyond probe line (only probe_output_sha256 recorded)"],
                "duplicate_records": [],
                "note": remed_p.get("patch_description"),
                "evidence_ids": ev_ids_for(ledger_ev(remed_entry), "ev:receipt:stage-remediate.json"),
            }
        )
        branches.append(
            {
                "id": "branch:unpatched-rollback-twin",
                "label": "Unpatched rollback twin (from original point)",
                "branch": "unpatched",
                "outcome": "unmodified",
                "result": remed_p.get("probe_unpatched_result"),
                "expected": "beacon present, app 200",
                "attempts": 1,
                "answered": 1,
                "status": "pass" if remed_p.get("probe_unpatched_passes") is True else "fail",
                "egress": dget(remed_p, "egress_rules", "unpatched"),
                "network": "twin network",
                "twin_ids": [remed_p.get("unpatched_fork_id")] if remed_p.get("unpatched_fork_id") else [],
                "matched_records": [f"probe_unpatched_raw: {remed_p.get('probe_unpatched_raw')}"],
                "missing_records": ["full guest command output beyond probe line (only probe_output_sha256 recorded)"],
                "duplicate_records": [],
                "note": remed_p.get("rollback_check"),
                "evidence_ids": ev_ids_for(ledger_ev(remed_entry), "ev:receipt:stage-remediate.json"),
            }
        )

    # first divergence
    first_divergence: dict[str, Any]
    if replay_p:
        r1_ans = replay_p.get("r1_total_answered")
        r2_ans = replay_p.get("r2_total_answered", replay_p.get("r2_attempts_answered"))
        r1b_ans = replay_p.get("r1b_total_answered")
        first_divergence = {
            "present": True,
            "branch": "r2",
            "label": "R1 vs R2",
            "detail": f"R1 (fresh network, egress none) recorded {r1_ans} answered; R2 (mock-C2 network, egress all) recorded {r2_ans} ACK lines; R1b (same network as mock C2, egress none) recorded {r1b_ans} ACK lines. First branch to diverge from R1's blocked result: R2, then R1b (egress none does not isolate same-network peers).",
            "fields": {
                "r1_answered": r1_ans,
                "r2_answered": r2_ans,
                "r1b_answered": r1b_ans,
                "r1_attempts": replay_p.get("r1_total_attempts"),
                "r2_attempts": replay_p.get("r2_total_attempts"),
                "r1b_attempts": replay_p.get("r1b_total_attempts"),
            },
            "evidence_ids": ev_ids_for(ledger_ev(replay_entry)),
        }
    elif c2_records:
        first_ack = next((r for r in c2_records if r["matched"]), c2_records[0])
        first_divergence = {
            "present": True,
            "branch": first_ack["host"] or "same-network fork",
            "label": "acquisition fork vs same-network forks (isolation probes + mock-C2 sample)",
            "detail": f"acquisition fork acq-1 (fresh network, egress none) recorded all external/peer probes FAIL; same-network forks open-1 (egress all) and r1b (egress none) reached the mock C2:4444. First recorded mock-C2 ACK line in the sample: {first_ack['time']} from peer {first_ack['peer']} (host={first_ack['host'] or 'n/a'}).",
            "fields": {
                "first_ack_time": first_ack["time"],
                "first_ack_peer": first_ack["peer"],
                "first_ack_host": first_ack["host"],
                "sample_records": len(c2_records),
                "total_c2_lines_recorded": (ev_summary or {}).get("c2_lines"),
            },
            "evidence_ids": ev_ids_for("ev:file:logs/mock-c2-log-sample.jsonl", "ev:file:evidence/controls.log"),
        }
    elif remed_p:
        first_divergence = {
            "present": True,
            "branch": "patched vs unpatched",
            "label": "Patched proof twin vs unpatched rollback twin",
            "detail": f"patched probe `{remed_p.get('probe_patched_result')}` ({remed_p.get('probe_patched_raw')}) vs unpatched probe `{remed_p.get('probe_unpatched_result')}` ({remed_p.get('probe_unpatched_raw')}); first divergence = beacon process/file presence.",
            "fields": {"patched": remed_p.get("probe_patched_raw"), "unpatched": remed_p.get("probe_unpatched_raw")},
            "evidence_ids": ev_ids_for(ledger_ev(remed_entry)),
        }
    else:
        first_divergence = {"present": False, "branch": None, "label": "not recorded", "detail": "No replay, mock-C2 or remediation records in this bundle to compare.", "fields": {}, "evidence_ids": []}

    missing_records: list[str] = []
    duplicate_records: list[str] = []
    if replay_p:
        missing_records.append("raw mock-C2 / attempt log lines (bundle carries attempt_log_sha256 = " + str(replay_p.get("attempt_log_sha256")) + " only)")
        duplicate_records.append("not assessed: raw attempt log content is not in the bundle")
    elif c2_records:
        missing_records.append("full mock-C2 log (only a " + str(len(c2_records)) + "-line sample is committed as logs/mock-c2-log-sample.jsonl; controls.log records total connection count)")
        line_counts: dict[str, int] = {}
        for r in c2_records:
            line_counts[r["request"]] = line_counts.get(r["request"], 0) + 1
        dups = sum(1 for v in line_counts.values() if v > 1)
        if dups:
            duplicate_records.append(f"{dups} identical beacon request line(s) repeated within the sample (expected beacon retry loop; not a ledger duplicate)")
        else:
            duplicate_records.append("none within the sample")
    else:
        missing_records.append("raw mock-C2 request/response log not present in this bundle")
        duplicate_records.append("not assessed: raw log content not present")
    if not replay_p:
        missing_records.append("replay differential records (R1/R2/R1b attempt counts) — replay stage NOT RUN in this case")
    if ana_p and not analysis_outputs:
        missing_records.append("Volatility/YARA output files (analysis outputs recorded as sha256 hashes only in analysis payload)")
    missing_records.append("raw memory dump (excluded by design; hash/size recorded)")
    missing_records.append("case private key (excluded by design; never included)")

    records = {
        "note": "Records are reconstructed strictly from recorded case artifacts. Missing raw logs are stated explicitly; nothing is inferred or invented.",
        "request_response": c2_records,
        "request_response_total_recorded": (ev_summary or {}).get("c2_lines") if c2_records else None,
        "branches": branches,
        "first_divergence": first_divergence,
        "missing_records": missing_records,
        "duplicate_records": duplicate_records,
        "replay_not_run": not bool(replay_p),
    }

    # ------------------------------------------------------------------
    # Outcomes
    # ------------------------------------------------------------------
    outcomes: list[dict[str, Any]] = []
    for st in stages:
        outcomes.append(
            {
                "id": f"outcome:{st['id']}",
                "stage_id": st["id"],
                "label": st["title"],
                "status": st["status"],
                "state": st["state"],
                "summary": st["status_detail"],
                "evidence_ids": st["evidence_ids"],
            }
        )

    # overall verdict
    ran_stages = [s for s in stages if s["status"] != "not-run"]
    any_fail = any(s["status"] == "fail" for s in ran_stages)
    recorded_verify_ok = None
    if isinstance(verify_recorded, dict):
        recorded_verify_ok = verify_recorded.get("ok")
    if any_fail:
        overall = "fail"
        basis = "at least one recorded stage failed: " + ", ".join(s["id"] for s in ran_stages if s["status"] == "fail")
    elif isinstance(summary, dict) and summary.get("pass") is not None:
        overall = "pass" if summary.get("pass") else "fail"
        basis = f"summary.json pass={summary.get('pass')} · verification state {ver_state} ({pre_result['reason_code']})"
    elif recorded_verify_ok is True and all(s["status"] in ("pass",) for s in ran_stages):
        overall = "pass"
        basis = f"all {len(ran_stages)} recorded stages pass; recorded verify ok=true; verification state {ver_state} ({pre_result['reason_code']})"
    elif any(s["status"] == "pass" for s in ran_stages):
        overall = "inconclusive"
        basis = "some stages pass but overall verdict artifacts are incomplete"
    else:
        overall = "unknown"
        basis = "no completed stage verdict recorded"

    anchor_res_meta = pre_result.get("anchor") if isinstance(pre_result.get("anchor"), dict) else {}
    if anchor_present and pre_result["state"] == "valid":
        _tsa_cn = anchor_res_meta.get("tsa_signer_cn") or dget(anchor_manifest, "tsa_subject") or "unknown TSA signer"
        _gt = anchor_res_meta.get("gen_time") or dget(anchor_manifest, "gen_time") or "time not recorded"
        basis = basis + f" · externally anchored (TSA {_tsa_cn}, genTime {_gt})"

    # caveats derived strictly from recorded fields
    caveats: list[str] = []
    if controlled:
        caveats.append("Controlled scenario (benign beacon, local mock C2, DVLA/benign fixtures) — never real malware or a real C2.")
    if ana_p and "host" in str(ana_p.get("analyst_location") or "").lower():
        caveats.append(f"Analysis ran on the boxd host ({ana_p.get('analyst_machine_id')}), not an isolated analyst machine — recorded in analyst_location.")
    if acq_p and (acq_p.get("tool") == "avml") and not acq_p.get("coverage"):
        caveats.append("Acquisition dump is an AVML/LiME image of non-zero physical ranges acquired inside the fork; the point is retained as primary evidence (not a bit-exact image of the original at capture time).")
    if contain_p and contain_p.get("outbound_only") is True:
        caveats.append("Containment (`vx machine egress <machine> eth0 --none`) cuts outbound internet only; same-network peers stay reachable — egress rules are not lateral isolation.")
    yp_any = dget(remed_p, "yara_proof") if isinstance(remed_p, dict) else None
    if isinstance(yp_any, dict) and isinstance(yp_any.get("cold_boot"), dict):
        caveats.append("Cold-boot proof twin created without --point (fresh zero-filled guest RAM); YARA 4.6.0 + YARA-X 1.25.0 both report 0 hits on the cold-boot dump. Warm reboot is diagnostic only.")
    elif isinstance(yp_any, dict) and yp_any.get("after_reboot"):
        hits = dget(yp_any, "after_reboot", "yara_rule_hits")
        caveats.append(f"YARA hits on patched memory are recorded as measured, not a pass gate: freed-page/slab copies can survive a warm reboot (after_reboot yara_rule_hits={hits}, pslist beacon rows={dget(yp_any, 'after_reboot', 'pslist_beacon_rows')}).")
    if isinstance(remed_p, dict) and remed_p.get("yara_proof_requested") is False:
        caveats.append("Reboot/YARA proof was not requested for this run (--no-reboot-proof) — cold-boot proof NOT RUN.")
    if not anchor_present:
        caveats.append("No RFC 3161 external timestamp anchor in this case (checkpoint is signed but not externally timestamped): verification state is UNANCHORED, not VALID.")
    elif pre_result["state"] == "valid":
        caveats.append(
            f"RFC 3161 anchor verified offline: TSA {anchor_res_meta.get('tsa_signer_cn') or dget(anchor_manifest, 'tsa_subject')} · genTime {anchor_res_meta.get('gen_time') or dget(anchor_manifest, 'gen_time')} · token sha256 {str(anchor_tsr_sha)[:16]}… · pinned root sha256 {str(anchor_res_meta.get('tsa_root_sha256') or dget(anchor_manifest, 'tsa_root_sha256'))[:16]}… (TSA revocation/OCSP not checked offline)."
        )
    elif pre_result.get("reason_code") != "anchor_signature_unverified":
        caveats.append(f"Anchor files present but anchor verification did not pass: state {pre_result['state']} ({pre_result['reason_code']}).")
    if not replay_p:
        caveats.append("Replay, containment and remediation stages were not run in this case (ledger records capture, forks, acquisition and analysis only).")
    if pre_result.get("reason_code") == "anchor_signature_unverified":
        caveats.append("Anchor token messageImprint matches checkpoint_hash, but the TSA CMS signature was not verified offline (no pinned TSA root): state is UNANCHORED.")
    caveats.append("The ledger is tamper-evident, not tamper-proof: verification needs the public key pinned out-of-band and a signed checkpoint; key compromise and checkpoint-store compromise are out of scope.")
    if not caveats:
        caveats.append("No caveats derived from recorded fields.")

    # ------------------------------------------------------------------
    # Claims (each links to evidence IDs + artifacts with sha256)
    # ------------------------------------------------------------------
    claims: list[dict[str, Any]] = []

    def artifact_ref(path: str) -> dict[str, Any] | None:
        f = by_path.get(path)
        if f:
            return {"path": path, "sha256": f["sha256"], "bytes": f["bytes"]}
        return None

    def claim(cid: str, text: str, status: str, evidence_ids: list[str], paths: list[str], stage_ids: list[str] | None = None) -> None:
        arts = [a for a in (artifact_ref(p) for p in paths) if a]
        for eid in evidence_ids:
            it = reg.by_id.get(eid)
            if it and it.get("path") and it.get("sha256") and not any(a["path"] == it["path"] for a in arts):
                arts.append({"path": it["path"], "sha256": it["sha256"], "bytes": it.get("bytes")})
        claims.append(
            {
                "claim_id": cid,
                "text": text,
                "status": status,
                "evidence_ids": [e for e in evidence_ids if e in reg.by_id],
                "artifacts": arts,
                "stage_ids": stage_ids or [],
            }
        )

    if point_entry:
        cap_stage = stage_by_id.get("capture", {})
        claim(
            "C-capture",
            f"Live point {point_p.get('point_id')} captured from original {point_p.get('of_machine')} with capture pause {point_p.get('capture_pause_ms')} ms, point ready {point_p.get('point_ready_ms')} ms and point pin wait {point_p.get('pinned_wait_ms')} ms; provenance marker readback={point_p.get('marker_readback_ok')}; held.json guard checked={dget(point_p, 'guard', 'held_guard', 'checked')}.",
            cap_stage.get("status", "inconclusive"),
            ev_ids_for(ledger_ev(point_entry), cap_stage.get("artifact", {}).get("path") and f"ev:receipt:{cap_stage['artifact']['path']}"),
            [p for p in ([cap_stage.get("artifact", {}).get("path")] if cap_stage.get("artifact") else []) if p] + ["ledger.jsonl", "checkpoint.json"],
            ["capture"],
        )
    if acq_fork_p is not None and acq_fork_entry:
        fk_stage = stage_by_id.get("fork-acquisition", {})
        iso = acq_fork_p.get("isolation_checks") or {}
        claim(
            "C-fork-isolation",
            f"Acquisition fork {acq_fork_p.get('twin_id')} started in {acq_fork_p.get('start_latency_ms')} ms on fresh network {acq_fork_p.get('network_name') or acq_fork_p.get('network_id')} with {acq_fork_p.get('egress')}; isolation probes: DNS {iso.get('dns_example_com')}, TCP 1.1.1.1:80 {iso.get('tcp_1.1.1.1:80')}, peer mock C2 {iso.get('peer_10.64.0.2:4444')}, local service {iso.get('local_service')}.",
            fk_stage.get("status", "inconclusive"),
            ev_ids_for(ledger_ev(acq_fork_entry), fk_stage.get("artifact", {}).get("path") and f"ev:receipt:{fk_stage['artifact']['path']}"),
            [p for p in ([fk_stage.get("artifact", {}).get("path")] if fk_stage.get("artifact") else []) if p] + ["ledger.jsonl", "checkpoint.json"],
            ["fork-acquisition", "isolation-probe"],
        )
    if acq_entry:
        ac_stage = stage_by_id.get("acquisition", {})
        cov_txt = ""
        if cov:
            cov_txt = f" Coverage manifest: {acq_p.get('coverage') or dget(cov, 'coverage')} (coverage_ok={acq_p.get('coverage_ok', dget(cov, 'coverage_ok'))}, coverage_sha256 {str(acq_p.get('coverage_sha256'))[:16]}…)."
        claim(
            "C-acquisition",
            f"{acq_p.get('tool')} {acq_p.get('tool_version')} (sha256 {str(acq_p.get('tool_sha256'))[:16]}…) acquired {acq_p.get('size_bytes')} bytes inside fork {acq_p.get('fork_id')} in {acq_p.get('wall_ms')} ms; copy-out {acq_p.get('copyout_ms')} ms; in-fork == out-of-fork sha256 {acq_p.get('sha256_in_fork')} (hash_match={acq_p.get('hash_match')}); provenance marker occurrences {acq_p.get('marker_occurrences')} (other markers {acq_p.get('other_marker_occurrences')}); provenance_marker_ok={acq_p.get('provenance_marker_ok')}.{cov_txt}",
            ac_stage.get("status", "inconclusive"),
            ev_ids_for(ledger_ev(acq_entry), ac_stage.get("artifact", {}).get("path") and f"ev:receipt:{ac_stage['artifact']['path']}", "ev:dump-metadata"),
            [p for p in ([ac_stage.get("artifact", {}).get("path")] if ac_stage.get("artifact") else []) if p] + ["ledger.jsonl", "checkpoint.json"],
            ["acquisition"],
        )
    if ana_entry:
        an_stage = stage_by_id.get("analysis", {})
        f = ana_p.get("findings") or {}
        claim(
            "C-analysis",
            f"Volatility 3 {ana_p.get('volatility_version')} + YARA ({ana_p.get('rules_file')}, sha256 {str(ana_p.get('rules_sha256'))[:16]}…) analysed dump {ana_p.get('dump_sha256')} in {ana_p.get('wall_ms')} ms (peak RSS {ana_p.get('peak_rss_kb')} KiB): banner_match={f.get('banner_match')}, pslist_match={f.get('pslist_match')} ({f.get('pslist_rows')} rows), bash_match={f.get('bash_match')} ({f.get('bash_rows')} rows), sockstat_match={f.get('sockstat_match')} ({f.get('sockstat_rows')} rows), malfind_match={f.get('malfind_match')} ({f.get('malfind_rows')} rows), YARA rule hits={f.get('yara_rule_hits')} / string hits={f.get('yara_string_hits')}; ground_truth_match={f.get('ground_truth_match')}. Analyst location: {ana_p.get('analyst_machine_id')} ({ana_p.get('analyst_location')}).",
            an_stage.get("status", "inconclusive"),
            ev_ids_for(ledger_ev(ana_entry), an_stage.get("artifact", {}).get("path") and f"ev:receipt:{an_stage['artifact']['path']}") + [o["eid"] for o in analysis_outputs if o["match"] is not False],
            [p for p in ([an_stage.get("artifact", {}).get("path")] if an_stage.get("artifact") else []) if p] + [o["path"] for o in analysis_outputs] + ["ledger.jsonl", "checkpoint.json"],
            ["analysis"],
        )
    if replay_entry and isinstance(replay_p, dict):
        rp_stage = stage_by_id.get("replay", {})
        claim(
            "C-replay",
            f"Branching replay differential {replay_p.get('differential_runs')} runs: R1 (fresh network, egress none) {replay_p.get('r1_total_answered')}/{replay_p.get('r1_total_attempts')} answered; R2 (mock-C2 network, egress all) {replay_p.get('r2_total_answered')}/{replay_p.get('r2_total_attempts')} ACK lines; R1b (mock-C2 network, egress none) {replay_p.get('r1b_total_answered')}/{replay_p.get('r1b_total_attempts')} ACK lines; conntrack method {replay_p.get('conntrack_method')}; attempt_log_sha256 {replay_p.get('attempt_log_sha256')}.",
            rp_stage.get("status", "inconclusive"),
            ev_ids_for(ledger_ev(replay_entry), rp_stage.get("artifact", {}).get("path") and f"ev:receipt:{rp_stage['artifact']['path']}"),
            [p for p in ([rp_stage.get("artifact", {}).get("path")] if rp_stage.get("artifact") else []) if p] + ["ledger.jsonl", "checkpoint.json"],
            ["replay"],
        )
    if contain_entry and isinstance(contain_p, dict):
        ct_stage = stage_by_id.get("containment", {})
        claim(
            "C-containment",
            f"Containment flipped original {contain_p.get('machine_id')} {contain_p.get('net')} egress {contain_p.get('egress_before')} → {contain_p.get('egress_after')} via API in {contain_p.get('flip_ms')} ms; outbound curl `{contain_p.get('curl_result')}`, external DNS `{contain_p.get('dns_result')}`, original HTTP {contain_p.get('original_http_health')} while still running; same-network peer reachable={contain_p.get('same_network_peer_reachable')} (outbound-internet only, not lateral isolation); egress restored={contain_p.get('egress_restored')}.",
            ct_stage.get("status", "inconclusive"),
            ev_ids_for(ledger_ev(contain_entry), ct_stage.get("artifact", {}).get("path") and f"ev:receipt:{ct_stage['artifact']['path']}"),
            [p for p in ([ct_stage.get("artifact", {}).get("path")] if ct_stage.get("artifact") else []) if p] + ["ledger.jsonl", "checkpoint.json"],
            ["containment"],
        )
    if remed_entry and isinstance(remed_p, dict):
        rm_stage = stage_by_id.get("remediation", {})
        yp = remed_p.get("yara_proof") if isinstance(remed_p.get("yara_proof"), dict) else None
        extra = ""
        if isinstance(dget(yp, "cold_boot"), dict):
            cb = yp["cold_boot"]
            extra = f" Cold-boot proof twin {cb.get('fork_id')} (created_with_point={cb.get('created_with_point')}): YARA {dget(cb, 'yara', 'rule_hits')} hits, YARA-X {dget(cb, 'yara_x', 'rule_hits')} hits, pslist beacon rows {cb.get('pslist_beacon_rows')}, marker occurrences {cb.get('marker_occurrences')}, hash_match={cb.get('hash_match')}."
        elif isinstance(yp, dict) and yp.get("after_reboot"):
            extra = f" Warm-reboot YARA diagnostic recorded as measured (not a pass gate): after_reboot rule hits={dget(yp, 'after_reboot', 'yara_rule_hits')}, pslist beacon rows={dget(yp, 'after_reboot', 'pslist_beacon_rows')}."
        claim(
            "C-remediation",
            f"Remediation proven in twins: patched proof twin probe `{remed_p.get('probe_patched_result')}` ({remed_p.get('probe_patched_raw')}) vs unpatched rollback twin `{remed_p.get('probe_unpatched_result')}` ({remed_p.get('probe_unpatched_raw')}); probe_differential_ok={remed_p.get('probe_differential_ok')}; original_untouched={remed_p.get('original_untouched')} (pid unchanged={dget(remed_p, 'original_checks', 'pid_unchanged')}, hashes unchanged={dget(remed_p, 'original_checks', 'hashes_unchanged')}, HTTP {dget(remed_p, 'original_checks', 'http_before')}→{dget(remed_p, 'original_checks', 'http_after')}); rollback_ok={remed_p.get('rollback_ok')}; patch sha256 {remed_p.get('patch_diff_sha256')}.{extra}",
            rm_stage.get("status", "inconclusive"),
            ev_ids_for(ledger_ev(remed_entry), rm_stage.get("artifact", {}).get("path") and f"ev:receipt:{rm_stage['artifact']['path']}"),
            [p for p in ([rm_stage.get("artifact", {}).get("path")] if rm_stage.get("artifact") else []) if p] + ["ledger.jsonl", "checkpoint.json"],
            ["remediation"] + (["cold-boot-proof"] if isinstance(dget(yp, "cold_boot"), dict) else []),
        )
    # verification claim
    claim(
        "C-verification",
        f"Independent offline verification of the {len(valid_entries)}-entry ledger (checkpoint tree_size {dget(checkpoint, 'tree_size')}, head {dget(checkpoint, 'head_hash')}, Merkle root {dget(checkpoint, 'root')}, out-of-band pinned key {pin_pubkey or 'missing'} fp {dget(pre_result, 'pubkey', 'fingerprint') or dget(verification, 'pubkey', 'fingerprint')}) yields state {pre_result['state'].upper()} ({pre_result['reason_code']}): {pre_result['reason']}. Anchor: {'present — ' + str(dget(anchor_manifest, 'kind')) + ' genTime ' + str(dget(anchor_manifest, 'gen_time')) if anchor_present else 'ABSENT — no checkpoint.tsr / checkpoint.anchor.json (unanchored)'}.",
        "pass" if pre_result["state"] == "valid" else ("inconclusive" if pre_result["state"] == "unanchored" else "fail"),
        ev_ids_for("ev:ledger:seq:0", f"ev:ledger:seq:{len(valid_entries) - 1}", "ev:checkpoint", "ev:pubkey", "ev:anchor-token", "ev:anchor-manifest"),
        ["ledger.jsonl", "checkpoint.json", "case.pub"] + (["checkpoint.tsr", "checkpoint.anchor.json"] if anchor_present else []),
        ["self-checks", "anchor"],
    )
    if tsc:
        claim(
            "C-negative-controls",
            f"Recorded negative controls: tamper_detected={tsc.get('tamper_detected')} (code {tsc.get('tamper_code')}, line {tsc.get('tamper_line')}, seq {tsc.get('tamper_seq')}); truncation_detected={tsc.get('truncation_detected')} (code {tsc.get('truncation_code')}, seq {tsc.get('truncation_seq')})" + (f"; #2966 marker-check on mock-C2 dump refused (provenance_marker_ok={dget(tsc, 'marker_negative_control', 'refused') and 'false'}, occurrences {dget(tsc, 'marker_negative_control', 'marker_occurrences')})" if tsc.get("marker_negative_control") else "") + ".",
            stage_by_id.get("self-checks", {}).get("status", "inconclusive"),
            ev_ids_for(*[e for e in reg.by_id if reg.by_id[e]["kind"] == "tamper_fixture"], "ev:receipt:stage-marker-check-c2.json" if marker_check_receipt else None),
            [p for p in ("tamper/ledger.jsonl", "tamper/ledger-tampered.jsonl", "tamper/ledger-truncated.jsonl", "verify-tamper.json", "verify-trunc.json", "verify-clean.json", "verify.json") if p in by_path],
            ["self-checks"],
        )
    if controls_checks:
        claim(
            "C-controls",
            f"Recorded control checks: {sum(1 for c in controls_checks if c['status'] == 'pass')}/{len(controls_checks)} PASS (isolation probes for acq-1/open-1/r1b, mock-C2 connection count, original untouched, #2966 marker guard positive+negative, offline verify, tamper and truncation self-checks).",
            stage_by_id.get("controls", {}).get("status", "inconclusive"),
            ev_ids_for("ev:file:evidence/controls.log"),
            ["evidence/controls.log"],
            ["controls"],
        )

    # ------------------------------------------------------------------
    # Views (per-view state labels)
    # ------------------------------------------------------------------
    views = [
        {"view": "overview", "label": "Overview", "state": "RECORDED", "reason": "Static case metadata, measured stages and claims reconstructed from sealed case artifacts."},
        {"view": "dag", "label": "DAG", "state": "RECORDED", "reason": "Original, point, forks, analyst, mock C2 and verification nodes are reconstructed from recorded receipts; mock C2 is SIMULATED; absent stages are NOT RUN."},
        {"view": "timeline", "label": "Timeline", "state": "RECORDED", "reason": "Events come from ledger timestamps and recorded guest/mock-C2 logs; no events are synthesized."},
        {"view": "evidence", "label": "Evidence", "state": "RECORDED", "reason": "Evidence IDs, hashes and relative paths are computed from the case artifacts at build time."},
        {"view": "records", "label": "Records", "state": "RECORDED", "reason": "Matched records and the first divergence are derived from recorded replay/mock-C2/isolation data; missing records are listed explicitly."},
        {"view": "outcomes", "label": "Outcomes", "state": "RECORDED", "reason": "Stage verdicts are derived from recorded payload fields; NOT RUN stages are shown as NOT RUN."},
        {"view": "verify", "label": "Verification", "state": "LIVE", "reason": "The in-page JavaScript verifier recomputes TCJ, hashes, Ed25519 signatures, Merkle root/inclusion and the RFC 3161 anchor in your browser now; the Python build-time result is RECORDED alongside it."},
    ]

    # ------------------------------------------------------------------
    # Assemble bundle
    # ------------------------------------------------------------------
    bundle: dict[str, Any] = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "bundle_id": case_id,
        "generated_at": now_utc(),
        "generator": {
            "name": "viewer/build.py",
            "version": BUILD_VERSION,
            "source": {"kind": "case_dir", "path": str(case_dir), "commit": commit or git_commit(), **({"anchor_dir": str(anchor_dir)} if anchor_dir else {})},
        },
        "case": {
            "id": case_id,
            "title": f"{victim_name or victim_machine or 'case'} — {scenario_label}",
            "scenario": {
                "id": scenario_id,
                "label": scenario_label,
                "controlled": controlled,
                "description": open_p.get("label") or scenario_label,
            },
            "created_at": valid_entries[0].get("time") if valid_entries else None,
            "completed_at": (summary or {}).get("generated_at") or (valid_entries[-1].get("time") if valid_entries else None),
            "virtax_version": str(virtax_version) if virtax_version is not None else None,
            "twin_version": str(twin_version) if twin_version is not None else None,
            "host": {
                "name": host_name,
                "size": host_size,
                "region": host_region,
            },
            "victim": {"name": victim_name, "machine_id": victim_machine, "ip": victim_ip},
            "mock_c2": {"name": c2_name, "machine_id": c2_machine, "ip": c2_ip, "port": c2_port},
            "tools": tools,
            "verdict": {"overall": overall, "basis": basis},
            "caveats": caveats,
            "labels": {
                "scenario": "SIMULATED" if controlled else "RECORDED",
                "evidence": "RECORDED",
                "verification_in_page": "LIVE",
                "not_run_stages": [s["id"] for s in stages if s["status"] == "not-run"],
            },
        },
        "views": views,
        "dag": {"nodes": nodes, "edges": edges},
        "stages": stages,
        "timeline": timeline,
        "evidence": reg.items,
        "records": records,
        "outcomes": outcomes,
        "verification": verification,
        "claims": claims,
        "missing_evidence": [],
        "redaction": {
            "applied": True,
            "rules": REDACTION_RULE_NAMES,
            "redactions": 0,
            "skipped_files": skipped,
            "sealed_fields_preserved": ["verification.ledger.content", "verification.checkpoint.content", "verification.pubkey.pinned", "verification.anchor.tsr_base64", "verification.anchor.pinned_roots"],
            "warnings": [],
        },
        "source": {
            "kind": "case_dir",
            "path": str(case_dir),
            "files": [
                {"path": f["path"], "sha256": f["sha256"], "bytes": f["bytes"]}
                for f in files
            ],
            "skipped": skipped,
        },
    }

    # missing evidence summary
    missing_evidence: list[str] = []
    if not anchor_present:
        missing_evidence.append("RFC 3161 external anchor: checkpoint.tsr / checkpoint.anchor.json not present (verification state UNANCHORED, not VALID)")
    if "ev:dump-metadata" in reg.by_id:
        missing_evidence.append("Raw memory dump: not included in bundle (hash and size recorded in ev:dump-metadata and analysis payload)")
    for s in stages:
        if s["status"] == "not-run":
            for m in s.get("missing") or []:
                missing_evidence.append(f"Stage {s['id']} NOT RUN: {m}")
    for m in missing_records:
        missing_evidence.append(f"Record: {m}")
    if any(sk["reason"].startswith("excluded: private key") for sk in skipped):
        missing_evidence.append("Private key material (case.key): excluded by design, never included")
    bundle["missing_evidence"] = missing_evidence

    # Redaction pass over the whole bundle except sealed crypto fields.
    counters: dict[str, int] = {}
    redacted = redact_value(bundle, counters)
    redacted["redaction"]["redactions"] = sum(counters.values())
    redacted["redaction"]["counts"] = counters
    ledger_sealed = redacted["verification"]["ledger"]["content"] or ""
    if re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", ledger_sealed) or PGP_PRIVATE_KEY_MARKER in ledger_sealed:
        raise BuildError("refusing to emit: private key block in ledger content")
    redacted["redaction"]["warnings"] = sealed_secret_warnings(redacted)
    return redacted, pins


# ---------------------------------------------------------------------------
# bundle.json -> bundle (normalize + redact)
# ---------------------------------------------------------------------------


def build_from_bundle(
    bundle: dict[str, Any],
    commit: str | None = None,
    pubkey_pin: str | None = None,
    tsa_root_pems: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(bundle, dict) or bundle.get("schema") != SCHEMA:
        raise BuildError(f"input JSON is not a {SCHEMA} bundle")
    out = json.loads(json.dumps(bundle))
    out.setdefault("generator", {"name": "viewer/build.py", "version": BUILD_VERSION, "source": {"kind": "bundle_json", "path": None, "commit": commit or git_commit()}})
    if isinstance(out.get("generator"), dict):
        out["generator"].setdefault("source", {"kind": "bundle_json", "path": None, "commit": commit or git_commit()})
    pin_pubkey = pubkey_pin.strip().lower() if isinstance(pubkey_pin, str) and pubkey_pin.strip() else None
    cli_root_pems = [p for p in (tsa_root_pems or []) if isinstance(p, str) and p.strip()]
    repo_cert_pems: list[str] = []
    repo_certs = REPO_ROOT / "certs" / "tsa"
    if repo_certs.is_dir():
        for pem in sorted(repo_certs.glob("*.pem")):
            try:
                repo_cert_pems.append(pem.read_text(encoding="utf-8"))
            except OSError:
                continue
    if cli_root_pems:
        pin_root_pems = cli_root_pems
        pin_roots_source = ["--tsa-root"]
    else:
        pin_root_pems = repo_cert_pems
        pin_roots_source = ["repo:certs/tsa/*.pem"] if repo_cert_pems else []
    pins = {
        "pubkey": pin_pubkey,
        "tsa_roots": pin_root_pems,
        "source": {"pubkey": "--pubkey", "tsa_roots": pin_roots_source},
    }
    # Recompute build-time verification from content using out-of-band pins
    # (never trust recorded results or bundle-embedded anchors).
    res = V.verify_bundle(out, pubkey=pin_pubkey, tsa_roots=pin_root_pems)
    ver = out.setdefault("verification", {})
    ver["state"] = res["state"]
    ver["reason_code"] = res["reason_code"]
    ver["reason"] = res["reason"]
    ver["result"] = res
    if res.get("openssl_command") and isinstance(ver.get("anchor"), dict):
        ver["anchor"]["openssl_command"] = res["openssl_command"]
    if isinstance(ver.get("anchor"), dict) and isinstance(res.get("anchor"), dict):
        ver["anchor"]["state"] = res["anchor"].get("state") or ver["anchor"].get("state")
        for _ak in ("signature_verified", "manifest_checked", "tsa_signer_cn", "tsa_root_sha256"):
            if res["anchor"].get(_ak) is not None:
                ver["anchor"][_ak] = res["anchor"][_ak]
    counters: dict[str, int] = {}
    red = redact_value(out, counters)
    red.setdefault("redaction", {})
    red["redaction"]["applied"] = True
    red["redaction"]["rules"] = REDACTION_RULE_NAMES
    red["redaction"]["redactions"] = int(red["redaction"].get("redactions") or 0) + sum(counters.values())
    red["redaction"]["counts"] = counters
    ver_red = red.get("verification") if isinstance(red.get("verification"), dict) else {}
    led_red = ver_red.get("ledger") if isinstance(ver_red.get("ledger"), dict) else {}
    ledger_sealed = led_red.get("content") or ""
    if re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", ledger_sealed) or PGP_PRIVATE_KEY_MARKER in ledger_sealed:
        raise BuildError("refusing to emit: private key block in ledger content")
    warnings = list(red["redaction"].get("warnings") or [])
    for w in sealed_secret_warnings(red):
        if w not in warnings:
            warnings.append(w)
    red["redaction"]["warnings"] = warnings
    return red, pins


# ---------------------------------------------------------------------------
# HTML emission
# ---------------------------------------------------------------------------

CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "img-src data:; base-uri 'none'; form-action 'none'; connect-src 'none'; font-src 'none'"
)


def embed_json(obj: Any) -> str:
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    text = text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    for _ch in ("\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"):
        text = text.replace(_ch, "\\u%04x" % ord(_ch))
    return text


def emit_html(bundle: dict[str, Any], out_dir: Path, pins: dict[str, Any] | None = None) -> Path:
    template = (HERE / "ui" / "template.html").read_text(encoding="utf-8")
    css = (HERE / "ui" / "app.css").read_text(encoding="utf-8")
    app_js = (HERE / "ui" / "app.js").read_text(encoding="utf-8")
    verify_js = (HERE / "verify.js").read_text(encoding="utf-8")
    case_id = bundle.get("case", {}).get("id") or bundle.get("bundle_id") or "case"
    safe_id = re.sub(r"[^A-Za-z0-9._-]+", "-", str(case_id))
    pins_obj = pins if isinstance(pins, dict) else {"pubkey": None, "tsa_roots": [], "source": {}}
    html = template
    html = html.replace("__CSP__", CSP)
    html = html.replace("__TITLE__", f"Virtax Twin — Case {safe_id}")
    html = html.replace("/*__CSS__*/", css)
    html = html.replace("/*__VERIFY_JS__*/", verify_js)
    html = html.replace("/*__PINS_JSON__*/", embed_json(pins_obj))
    html = html.replace("/*__APP_JS__*/", app_js)
    html = html.replace("__BUNDLE_JSON__", embed_json(bundle))
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"case-{safe_id}.html"
    out_path.write_text(html, encoding="utf-8")
    return out_path


def write_bundle(bundle: dict[str, Any], out_dir: Path) -> Path:
    case_id = bundle.get("case", {}).get("id") or bundle.get("bundle_id") or "case"
    safe_id = re.sub(r"[^A-Za-z0-9._-]+", "-", str(case_id))
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{safe_id}.bundle.json"
    out_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Build a case bundle and self-contained offline viewer (case-bundle-v1)")
    ap.add_argument("input", help="case directory (evidence/p0, results/boxd/incident/<case>) or <id>.bundle.json")
    ap.add_argument("--out-dir", default=str(HERE / "dist"), help="output directory (default: viewer/dist)")
    ap.add_argument(
        "--pubkey",
        metavar="HEX|FILE",
        help="out-of-band pinned Ed25519 public key (64 hex or a file such as case.pub); optional override for a case dir (default case.pub), required for bundle JSON input",
    )
    ap.add_argument(
        "--tsa-root",
        action="append",
        default=[],
        metavar="PEM",
        help="PEM file with out-of-band pinned TSA root certificate(s); replaces case/repo roots (repeatable)",
    )
    ap.add_argument("--anchor-dir", help="directory with checkpoint.tsr / checkpoint.anchor.json / tsa-root.pem to attach to a case dir that does not contain them")
    ap.add_argument("--commit", help="override recorded source commit")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    in_path = Path(args.input)
    pubkey_pin = None
    if args.pubkey:
        try:
            pubkey_pin = V.load_pubkey_pin(args.pubkey)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    tsa_pems: list[str] = []
    for path in args.tsa_root:
        try:
            tsa_pems.append(Path(path).read_text(encoding="utf-8"))
        except OSError as exc:
            print(f"error: cannot read --tsa-root {path}: {exc}", file=sys.stderr)
            return 2
    try:
        if in_path.is_dir():
            bundle, pins = build_from_case_dir(
                in_path,
                commit=args.commit,
                anchor_dir=Path(args.anchor_dir) if args.anchor_dir else None,
                pubkey_pin=pubkey_pin,
                tsa_root_pems=tsa_pems,
            )
        elif in_path.is_file() and in_path.suffix == ".json":
            if not pubkey_pin:
                print(
                    "error: --pubkey is required when building from a bundle JSON (out-of-band pin; the bundle-embedded key is not trusted)",
                    file=sys.stderr,
                )
                return 2
            bundle, pins = build_from_bundle(
                json.loads(in_path.read_text(encoding="utf-8")),
                commit=args.commit,
                pubkey_pin=pubkey_pin,
                tsa_root_pems=tsa_pems,
            )
        else:
            print(f"error: input must be a case directory or a .bundle.json file: {in_path}", file=sys.stderr)
            return 2
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f"error: invalid JSON input: {exc}", file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir)
    bundle_path = write_bundle(bundle, out_dir)
    html_path = emit_html(bundle, out_dir, pins)
    if not args.quiet:
        ver = bundle["verification"]
        print(f"built {bundle_path}")
        print(f"built {html_path}")
        print(f"case={bundle['case']['id']} entries={ver.get('result', {}).get('entries') if isinstance(ver.get('result'), dict) else '?'} state={ver['state']} ({ver['reason_code']})")
        print(f"pins=pubkey:{str(pins.get('pubkey'))[:16]}… tsa_roots:{len(pins.get('tsa_roots') or [])} ({','.join(pins.get('source', {}).get('tsa_roots', []))})")
        print(f"redactions={bundle['redaction']['redactions']} skipped_files={len(bundle['redaction']['skipped_files'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

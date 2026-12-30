#!/usr/bin/env python3
"""Strict scorer: external-observer truth vs analysis findings (Virtax Twin fixture).

Compares a `twin-observer-truth-v1` document (from collect.py; independent of
Volatility/YARA) against a `twin-analysis-findings-v1` document (Vol3 + YARA
output converted by findings_from_vol.py or produced by any analysis pipeline).

Strict rules:
  - PASS only when every required expectation is positively matched and the
    observer truth is complete;
  - FAIL when a required expectation is contradicted or missing in a channel
    that was actually present (e.g. channel present with an empty list, wrong
    socket state, decoy nonce found, malfind non-empty, wrong file hash);
  - INCONCLUSIVE when evidence is missing/unparseable (channel absent, channel
    error, incomplete truth, fixture mismatch, unknown expectation kind) —
    missing evidence is never a pass.

Exit codes: 0 = all fixtures PASS; 1 = any FAIL; 2 = no FAIL and any INCONCLUSIVE; 3 = error.

Usage:
  python3 score.py --truth truth.json --findings findings.json [--json-out score.json]
  python3 score.py --pair truth1.json:findings1.json --pair truth2.json:findings2.json
"""

from __future__ import annotations

import argparse
import json
import sys

SCHEMA = "twin-score-v1"
CHANNEL_ALIASES = {
    "pslist": ["pslist"],
    "cmdline": ["cmdline", "psaux"],
    "envars": ["envars", "env"],
    "sockstat": ["sockstat", "netsockstat"],
    "malfind": ["malfind"],
    "yara": ["yara"],
    "files": ["files"],
    "bash": ["bash"],
}
OK_WORDS = ("ok", "true", "present", "1", "yes", "parsed")
INCONCLUSIVE_WORDS = ("error", "inconclusive", "partial", "timeout", "failed")


def channel_state(findings: dict, channel: str) -> tuple[str, list | None]:
    incomplete = set(findings.get("incomplete_channels") or [])
    if channel in incomplete:
        return "inconclusive", None
    channels = findings.get("channels") or {}
    decl = None
    for name in CHANNEL_ALIASES.get(channel, [channel]):
        if name in channels:
            decl = channels[name]
            break
    if decl is not None:
        if isinstance(decl, bool):
            if not decl:
                return "missing", None
        else:
            word = str(decl).strip().lower()
            if word in INCONCLUSIVE_WORDS:
                return "inconclusive", None
            if word not in OK_WORDS:
                return "missing", None
    data = None
    for name in CHANNEL_ALIASES.get(channel, [channel]):
        if isinstance(findings.get(name), list):
            data = findings[name]
            break
    if data is None:
        if decl is not None and not isinstance(decl, bool) and str(decl).strip().lower() in OK_WORDS:
            return "inconclusive", None  # declared present but no rows array: malformed evidence
        return "missing", None
    return "ok", data


def as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def norm_state(value) -> str:
    return str(value or "").strip().upper().replace("-", "_").replace(" ", "_")


def norm_addr(value) -> str:
    return str(value or "").strip().lower()


def norm_port(value) -> int | None:
    """Normalized TCP/UDP port from 'host:port', '[v6]:port', or a bare port."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.isdigit():
        port_text = text
    elif text.startswith("["):
        end = text.find("]")
        if end == -1 or not text[end + 1:].startswith(":"):
            return None
        port_text = text[end + 2:]
    else:
        if ":" not in text:
            return None
        _host, _sep, port_text = text.rpartition(":")
    try:
        port = int(port_text)
    except (TypeError, ValueError):
        return None
    if 0 <= port <= 65535:
        return port
    return None


def entry_text(entry: dict, keys: list[str]) -> str:
    if not isinstance(entry, dict):
        return ""
    parts = []
    for key in keys:
        val = entry.get(key)
        if isinstance(val, str):
            parts.append(val)
        elif isinstance(val, list):
            parts.extend(str(v) for v in val)
        elif val is not None:
            parts.append(str(val))
    return " ".join(parts)


def yara_strings(findings: dict) -> list[str]:
    out: list[str] = []

    def add(val) -> None:
        if isinstance(val, str):
            out.append(val)
        elif isinstance(val, dict):
            for key in ("text", "matched", "string", "value", "bytes"):
                if isinstance(val.get(key), str):
                    out.append(val[key])
            for key in ("strings", "matched_strings"):
                if isinstance(val.get(key), list):
                    for item in val[key]:
                        add(item)
        elif isinstance(val, list):
            for item in val:
                add(item)

    for match in findings.get("yara") or []:
        add(match)
    for item in findings.get("memory_strings") or []:
        add(item)
    return out


def walk_strings(obj) -> list[tuple[str, str]]:
    """All string values in the findings document with a JSON-path-ish location."""
    found: list[tuple[str, str]] = []

    def rec(value, path: str) -> None:
        if isinstance(value, str):
            found.append((path, value))
        elif isinstance(value, dict):
            for k, v in value.items():
                rec(v, "%s.%s" % (path, k) if path else str(k))
        elif isinstance(value, list):
            for i, v in enumerate(value):
                rec(v, "%s[%d]" % (path, i))

    rec(obj, "")
    return found


def combine(checks: list[dict]) -> str:
    if any(c["status"] == "fail" for c in checks):
        return "fail"
    if any(c["status"] == "inconclusive" for c in checks):
        return "inconclusive"
    return "pass"


def eval_process_cmdline(exp: dict, findings: dict) -> tuple[str, str, list[dict]]:
    checks = []
    pid = as_int(exp.get("pid"))
    nonce = exp.get("nonce") or ""
    state, rows = channel_state(findings, "pslist")
    if state != "ok":
        checks.append({"name": "pslist", "channel": "pslist", "status": "inconclusive",
                       "detail": "pslist channel %s" % state})
    else:
        hit = next((r for r in rows if as_int(r.get("pid")) == pid), None)
        checks.append({"name": "pslist", "channel": "pslist",
                       "status": "pass" if hit else "fail",
                       "detail": "pid %s present" % pid if hit else "pid %s absent from pslist rows" % pid})
    state, rows = channel_state(findings, "cmdline")
    if state != "ok":
        checks.append({"name": "cmdline", "channel": "cmdline", "status": "inconclusive",
                       "detail": "cmdline channel %s" % state})
    else:
        pid_rows = [r for r in rows if as_int(r.get("pid")) == pid]
        if not pid_rows:
            checks.append({"name": "cmdline", "channel": "cmdline", "status": "fail",
                           "detail": "pid %s has no cmdline row" % pid})
        else:
            hit = any(nonce in entry_text(r, ["args", "cmdline", "command", "comm"]) for r in pid_rows)
            checks.append({"name": "cmdline", "channel": "cmdline",
                           "status": "pass" if hit else "fail",
                           "detail": "cmdline nonce present" if hit else "cmdline nonce absent for pid %s" % pid})
    verdict = combine(checks)
    return verdict, "process_cmdline pid=%s" % pid, checks


def eval_process_env(exp: dict, findings: dict) -> tuple[str, str, list[dict]]:
    checks = []
    pid = as_int(exp.get("pid"))
    nonce = exp.get("nonce") or ""
    state, rows = channel_state(findings, "pslist")
    if state != "ok":
        checks.append({"name": "pslist", "channel": "pslist", "status": "inconclusive",
                       "detail": "pslist channel %s" % state})
    else:
        hit = next((r for r in rows if as_int(r.get("pid")) == pid), None)
        checks.append({"name": "pslist", "channel": "pslist",
                       "status": "pass" if hit else "fail",
                       "detail": "pid %s present" % pid if hit else "pid %s absent from pslist rows" % pid})
    state, rows = channel_state(findings, "envars")
    if state != "ok":
        checks.append({"name": "envars", "channel": "envars", "status": "inconclusive",
                       "detail": "envars channel %s" % state})
    else:
        pid_rows = [r for r in rows if as_int(r.get("pid")) == pid]
        if not pid_rows:
            checks.append({"name": "envars", "channel": "envars", "status": "fail",
                           "detail": "pid %s has no envars row" % pid})
        else:
            hit = any(nonce in entry_text(r, ["args", "env", "kv", "value", "command", "text"]) for r in pid_rows)
            checks.append({"name": "envars", "channel": "envars",
                           "status": "pass" if hit else "fail",
                           "detail": "env nonce present" if hit else "env nonce absent for pid %s" % pid})
    verdict = combine(checks)
    return verdict, "process_env pid=%s" % pid, checks


def eval_string_in_memory(exp: dict, findings: dict) -> tuple[str, str, list[dict]]:
    nonce = exp.get("nonce") or ""
    state, rows = channel_state(findings, "yara")
    if state != "ok":
        return "inconclusive", "yara channel %s" % state, [
            {"name": "yara", "channel": "yara", "status": "inconclusive", "detail": "yara channel %s" % state}
        ]
    strings = yara_strings(findings)
    hit = any(nonce in s for s in strings)
    status = "pass" if hit else "fail"
    detail = "sentinel nonce in YARA match" if hit else "sentinel nonce absent from YARA matches (%d strings)" % len(strings)
    return status, detail, [{"name": "yara", "channel": "yara", "status": status, "detail": detail}]


def eval_file_hash(exp: dict, findings: dict) -> tuple[str, str, list[dict]]:
    path = exp.get("path") or ""
    expected_sha = str(exp.get("sha256") or "").lower()
    state, rows = channel_state(findings, "files")
    if state != "ok":
        return "inconclusive", "files channel %s" % state, [
            {"name": "files", "channel": "files", "status": "inconclusive", "detail": "files channel %s" % state}
        ]
    hit = next((r for r in rows if isinstance(r, dict) and r.get("path") == path), None)
    if hit is None:
        status, detail = "fail", "file %s absent from findings.files" % path
    else:
        actual = str(hit.get("sha256") or "").lower()
        if actual == expected_sha and expected_sha:
            status, detail = "pass", "file hash matches"
        else:
            status, detail = "fail", "file hash mismatch expected=%s actual=%s" % (expected_sha, actual)
    return status, detail, [{"name": "files", "channel": "files", "status": status, "detail": detail}]


def eval_socket(exp: dict, findings: dict) -> tuple[str, str, list[dict]]:
    pid = as_int(exp.get("pid"))
    local = norm_addr(exp.get("local"))
    local_port = norm_port(local)
    remote = norm_addr(exp.get("remote"))
    state_exp = norm_state(exp.get("state"))
    state, rows = channel_state(findings, "sockstat")
    if state != "ok":
        return "inconclusive", "sockstat channel %s" % state, [
            {"name": "sockstat", "channel": "sockstat", "status": "inconclusive", "detail": "sockstat channel %s" % state}
        ]
    candidates = []
    observed = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        row_pid = as_int(row.get("pid"))
        row_local = norm_addr(row.get("local") or row.get("source") or row.get("source_addr"))
        row_remote = norm_addr(row.get("remote") or row.get("destination") or row.get("foreign"))
        row_state = norm_state(row.get("state"))
        if pid is not None and row_pid != pid:
            continue
        if remote and row_remote != remote:
            continue
        observed.append((row_pid, row_local, row_remote, row_state))
        if local_port is not None and norm_port(row_local) != local_port:
            continue
        candidates.append((row_pid, row_local, row_remote, row_state))
    hit = any(c[3] == state_exp for c in candidates)
    if hit:
        return "pass", "socket pid=%s local=%s remote=%s state=%s" % (pid, local, remote, state_exp), [
            {"name": "sockstat", "channel": "sockstat", "status": "pass", "detail": "socket row matched"}
        ]
    observed_text = ", ".join("%s %s->%s:%s" % c for c in observed[:4]) or "no rows for pid/remote"
    detail = "expected pid=%s local=%s remote=%s state=%s; observed: %s" % (pid, local, remote, state_exp, observed_text)
    return "fail", detail, [{"name": "sockstat", "channel": "sockstat", "status": "fail", "detail": detail}]


def eval_absent(exp: dict, findings: dict) -> tuple[str, str, list[dict]]:
    nonce = exp.get("nonce") or ""
    state, _rows = channel_state(findings, "yara")
    if state != "ok":
        return "inconclusive", "yara channel %s" % state, [
            {"name": "yara", "channel": "yara", "status": "inconclusive", "detail": "yara channel %s" % state}
        ]
    hits = [(path, text) for path, text in walk_strings(findings) if nonce and nonce in text]
    if hits:
        path, _text = hits[0]
        detail = "decoy nonce found at %s (%d occurrence(s))" % (path, len(hits))
        return "fail", detail, [{"name": "decoy", "channel": "yara", "status": "fail", "detail": detail}]
    detail = "decoy nonce absent from findings"
    return "pass", detail, [{"name": "decoy", "channel": "yara", "status": "pass", "detail": detail}]


def eval_empty(exp: dict, findings: dict) -> tuple[str, str, list[dict]]:
    channel = exp.get("channel") or "malfind"
    state, rows = channel_state(findings, channel)
    if state != "ok":
        return "inconclusive", "%s channel %s" % (channel, state), [
            {"name": channel, "channel": channel, "status": "inconclusive", "detail": "%s channel %s" % (channel, state)}
        ]
    if len(rows) == 0:
        return "pass", "%s empty as expected" % channel, [
            {"name": channel, "channel": channel, "status": "pass", "detail": "%s empty" % channel}
        ]
    detail = "%s has %d unexpected row(s)" % (channel, len(rows))
    return "fail", detail, [{"name": channel, "channel": channel, "status": "fail", "detail": detail}]


EVALUATORS = {
    "process_cmdline": eval_process_cmdline,
    "process_env": eval_process_env,
    "string_in_memory": eval_string_in_memory,
    "file_hash": eval_file_hash,
    "socket": eval_socket,
    "absent": eval_absent,
    "empty": eval_empty,
}


def score_fixture(truth: dict, findings: dict) -> dict:
    fixture_id = truth.get("fixture_id")
    result = {
        "schema": SCHEMA,
        "fixture_id": fixture_id,
        "verdict": "inconclusive",
        "counts": {"pass": 0, "fail": 0, "inconclusive": 0},
        "optional": [],
        "expectations": [],
        "reasons": [],
    }
    if truth.get("schema") != "twin-observer-truth-v1":
        result["reasons"].append("unexpected_truth_schema")
        return result
    if not isinstance(findings, dict):
        result["reasons"].append("findings_not_object")
        return result
    findings_fixture = findings.get("fixture_id")
    if findings_fixture and fixture_id and findings_fixture != fixture_id:
        result["reasons"].append("fixture_id_mismatch:%s!=%s" % (findings_fixture, fixture_id))
        return result

    evaluated = []
    for exp in truth.get("expectations", []):
        kind = exp.get("kind")
        evaluator = EVALUATORS.get(kind)
        if evaluator is None:
            verdict, detail, checks = "inconclusive", "unknown expectation kind %r" % kind, [
                {"name": kind or "?", "channel": exp.get("channel"), "status": "inconclusive",
                 "detail": "unknown expectation kind"}
            ]
        else:
            verdict, detail, checks = evaluator(exp, findings)
        item = {
            "id": exp.get("id"),
            "kind": kind,
            "channel": exp.get("channel"),
            "required": bool(exp.get("required", True)),
            "verdict": verdict,
            "detail": detail,
            "checks": checks,
        }
        evaluated.append(item)

    required = [e for e in evaluated if e["required"]]
    optional = [e for e in evaluated if not e["required"]]
    result["expectations"] = evaluated
    result["optional"] = optional
    for e in required:
        result["counts"][e["verdict"]] = result["counts"].get(e["verdict"], 0) + 1

    if truth.get("complete") is False:
        result["reasons"].append("observer_truth_incomplete")
        result["reasons"].extend(truth.get("errors") or [])
        result["verdict"] = "inconclusive"
        return result
    if any(e["verdict"] == "fail" for e in required):
        result["verdict"] = "fail"
    elif any(e["verdict"] == "inconclusive" for e in required):
        result["verdict"] = "inconclusive"
    else:
        result["verdict"] = "pass"
    return result


def format_text(result: dict) -> str:
    lines = [
        "FIXTURE %s VERDICT=%s pass=%d fail=%d inconclusive=%d optional=%d"
        % (
            result["fixture_id"],
            result["verdict"].upper(),
            result["counts"].get("pass", 0),
            result["counts"].get("fail", 0),
            result["counts"].get("inconclusive", 0),
            len(result.get("optional", [])),
        )
    ]
    for item in result.get("expectations", []):
        tag = item["verdict"].upper()
        req = "required" if item["required"] else "optional"
        lines.append("  [%s] %s (%s, %s): %s" % (tag, item["id"], item["kind"], req, item["detail"]))
    for reason in result.get("reasons", []):
        lines.append("  reason: %s" % reason)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Strict scorer: observer truth vs analysis findings")
    parser.add_argument("--truth", default=None)
    parser.add_argument("--findings", default=None)
    parser.add_argument("--pair", action="append", default=[], help="TRUTH_JSON:FINDINGS_JSON (repeatable)")
    parser.add_argument("--json-out", default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    pairs: list[tuple[str, str]] = []
    if args.truth or args.findings:
        if not (args.truth and args.findings):
            sys.stderr.write("score: --truth and --findings must be given together\n")
            return 3
        pairs.append((args.truth, args.findings))
    for item in args.pair:
        if ":" not in item:
            sys.stderr.write("score: --pair expects TRUTH_JSON:FINDINGS_JSON, got %r\n" % item)
            return 3
        t, f = item.split(":", 1)
        pairs.append((t, f))
    if not pairs:
        sys.stderr.write("score: give --truth/--findings or --pair\n")
        return 3

    results = []
    try:
        for truth_path, findings_path in pairs:
            with open(truth_path, "r", encoding="utf-8") as fh:
                truth = json.load(fh)
            with open(findings_path, "r", encoding="utf-8") as fh:
                findings = json.load(fh)
            results.append(score_fixture(truth, findings))
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("score: %s\n" % exc)
        return 3

    for res in results:
        if not args.quiet:
            print(format_text(res))
    verdicts = [r["verdict"] for r in results]
    summary = {
        "schema": "twin-score-batch-v1",
        "fixtures": len(results),
        "pass": verdicts.count("pass"),
        "fail": verdicts.count("fail"),
        "inconclusive": verdicts.count("inconclusive"),
        "results": results,
    }
    if not args.quiet:
        print(
            "SUMMARY fixtures=%d pass=%d fail=%d inconclusive=%d"
            % (summary["fixtures"], summary["pass"], summary["fail"], summary["inconclusive"])
        )
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2, sort_keys=False)
            fh.write("\n")
    if summary["fail"]:
        return 1
    if summary["inconclusive"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

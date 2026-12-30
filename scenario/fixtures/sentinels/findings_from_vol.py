#!/usr/bin/env python3
"""Convert Volatility 3 text outputs + YARA output into twin-analysis-findings-v1.

Reads an analysis directory (as produced by `twin analyze` / the P0-P1 lab runs)
and emits the findings JSON consumed by score.py. Missing plugin outputs are
recorded as channel `missing` (never as an empty pass). No Volatility/YARA code
is executed here; this is a pure text converter.

Expected files in --dir (all optional; present = channel ok):
  pslist.txt   -> pslist   [{pid, comm}]
  psaux.txt    -> cmdline  [{pid, comm, args}]     (also accepts cmdline.txt)
  envars.txt   -> envars   [{pid, comm, text}]
  sockstat.txt -> sockstat [{pid, comm, local, remote, state}]
  bash.txt     -> bash     [{pid, process, command}]
  malfind.txt  -> malfind  [{pid, process, start, end, protection}]
  yara.txt     -> yara     [{rule, strings, offsets}]  (yara -s output)
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys

SCHEMA = "twin-analysis-findings-v1"


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_table(text: str) -> list[dict]:
    lines = text.splitlines()
    header = None
    rows: list[dict] = []
    for line in lines:
        if header is None:
            if "\t" in line and "PID" in [c.strip() for c in line.split("\t")]:
                header = [c.strip() for c in line.split("\t")]
            continue
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < len(header):
            parts = parts + [""] * (len(header) - len(parts))
        elif len(parts) > len(header):
            parts = parts[: len(header) - 1] + ["\t".join(parts[len(header) - 1 :])]
        row = {}
        for key, value in zip(header, parts):
            row[key] = value.strip()
        rows.append(row)
    return rows


def col(row: dict, *names: str) -> str:
    lowered = {k.strip().lower(): v for k, v in row.items()}
    for name in names:
        if name in lowered:
            return lowered[name]
    for name in names:
        for key, value in lowered.items():
            if key.startswith(name):
                return value
    return ""


def as_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def convert_pslist(text: str) -> list[dict]:
    out = []
    for row in parse_table(text):
        pid = as_int(col(row, "pid"))
        if pid is None:
            continue
        out.append({"pid": pid, "comm": col(row, "comm", "process name", "process", "name")})
    return out


def convert_psaux(text: str) -> list[dict]:
    out = []
    for row in parse_table(text):
        pid = as_int(col(row, "pid"))
        if pid is None:
            continue
        out.append(
            {
                "pid": pid,
                "comm": col(row, "comm", "process name", "process", "name"),
                "args": col(row, "args", "command", "cmdline"),
            }
        )
    return out


def convert_envars(text: str) -> list[dict]:
    out = []
    for row in parse_table(text):
        pid = as_int(col(row, "pid"))
        if pid is None:
            continue
        comm = col(row, "process", "comm", "process name", "name")
        skip = {"pid", "process", "comm", "process name", "name", "tid", "ppid"}
        parts = []
        for key, value in row.items():
            if key.strip().lower() in skip:
                continue
            if value:
                parts.append(value)
        out.append({"pid": pid, "comm": comm, "args": " ".join(parts)})
    return out


def convert_sockstat(text: str) -> list[dict]:
    out = []
    for row in parse_table(text):
        pid = as_int(col(row, "pid"))
        if pid is None:
            continue
        src = col(row, "source addr", "local addr", "local address", "local")
        sport = col(row, "source port", "local port")
        dst = col(row, "destination addr", "foreign addr", "remote addr", "destination", "remote")
        dport = col(row, "destination port", "foreign port", "remote port")
        out.append(
            {
                "pid": pid,
                "comm": col(row, "process name", "process", "comm", "name"),
                "local": "%s:%s" % (src, sport) if src or sport else "",
                "remote": "%s:%s" % (dst, dport) if dst or dport else "",
                "state": col(row, "state"),
                "proto": col(row, "proto", "protocol"),
                "family": col(row, "family"),
            }
        )
    return out


def convert_bash(text: str) -> list[dict]:
    out = []
    for row in parse_table(text):
        pid = as_int(col(row, "pid"))
        if pid is None:
            continue
        out.append(
            {
                "pid": pid,
                "process": col(row, "process", "comm"),
                "command_time": col(row, "commandtime", "command time"),
                "command": col(row, "command", "cmd"),
            }
        )
    return out


def convert_malfind(text: str) -> list[dict]:
    out = []
    for row in parse_table(text):
        pid = as_int(col(row, "pid"))
        if pid is None:
            continue
        out.append(
            {
                "pid": pid,
                "process": col(row, "process", "comm"),
                "start": col(row, "start"),
                "end": col(row, "end"),
                "protection": col(row, "protection"),
            }
        )
    return out


def parse_yara(text: str) -> list[dict]:
    matches: list[dict] = []
    cur = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if lower.startswith("warning") or lower.startswith("error"):
            continue
        if not line[0].isspace() and not stripped.startswith("0x"):
            rule = stripped.split()[0]
            cur = {"rule": rule, "strings": [], "offsets": []}
            matches.append(cur)
            continue
        if stripped.startswith("0x"):
            rest = stripped.split(":", 2)
            offset = rest[0].strip()
            sid = rest[1].strip() if len(rest) > 1 else ""
            text_part = rest[2].strip() if len(rest) > 2 else ""
            if cur is None:
                cur = {"rule": "unknown", "strings": [], "offsets": []}
                matches.append(cur)
            cur["offsets"].append(offset)
            cur["strings"].append(text_part if text_part else sid)
    return matches


def find_file(directory: str, names: list[str]) -> str | None:
    for name in names:
        path = os.path.join(directory, name)
        if os.path.isfile(path):
            return path
    return None


def build_findings(directory: str, fixture_id: str, source: str, yara_override: str | None,
                   files_json: str | None) -> dict:
    def read(path: str | None) -> str | None:
        if not path:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()

    inputs: dict[str, dict] = {}

    def note(channel: str, path: str | None) -> None:
        if path:
            inputs[channel] = {"file": os.path.basename(path), "sha256": sha256_file(path), "size": os.path.getsize(path)}
        else:
            inputs[channel] = {"file": None, "sha256": None, "size": None}

    findings: dict = {"schema": SCHEMA, "fixture_id": fixture_id, "source": source,
                      "generated_utc": now_utc(), "inputs": inputs, "channels": {}}

    path = find_file(directory, ["pslist.txt"])
    note("pslist", path)
    text = read(path)
    findings["pslist"] = convert_pslist(text) if text is not None else []
    findings["channels"]["pslist"] = "ok" if text is not None else "missing"

    path = find_file(directory, ["psaux.txt", "cmdline.txt"])
    note("cmdline", path)
    text = read(path)
    findings["cmdline"] = convert_psaux(text) if text is not None else []
    findings["channels"]["cmdline"] = "ok" if text is not None else "missing"

    path = find_file(directory, ["envars.txt"])
    note("envars", path)
    text = read(path)
    findings["envars"] = convert_envars(text) if text is not None else []
    findings["channels"]["envars"] = "ok" if text is not None else "missing"

    path = find_file(directory, ["sockstat.txt", "netsockstat.txt"])
    note("sockstat", path)
    text = read(path)
    findings["sockstat"] = convert_sockstat(text) if text is not None else []
    findings["channels"]["sockstat"] = "ok" if text is not None else "missing"

    path = find_file(directory, ["bash.txt"])
    note("bash", path)
    text = read(path)
    findings["bash"] = convert_bash(text) if text is not None else []
    findings["channels"]["bash"] = "ok" if text is not None else "missing"

    path = find_file(directory, ["malfind.txt"])
    note("malfind", path)
    text = read(path)
    findings["malfind"] = convert_malfind(text) if text is not None else []
    findings["channels"]["malfind"] = "ok" if text is not None else "missing"

    path = yara_override or find_file(directory, ["yara.txt", "yara-s.txt"])
    note("yara", path)
    text = read(path)
    findings["yara"] = parse_yara(text) if text is not None else []
    findings["channels"]["yara"] = "ok" if text is not None else "missing"

    if files_json:
        with open(files_json, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            data = data.get("files", [])
        findings["files"] = data if isinstance(data, list) else []
        findings["channels"]["files"] = "ok"
        inputs["files"] = {"file": os.path.basename(files_json), "sha256": sha256_file(files_json),
                           "size": os.path.getsize(files_json)}
    else:
        findings["files"] = []
        findings["channels"]["files"] = "missing"
        inputs["files"] = {"file": None, "sha256": None, "size": None}

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert Vol3 + YARA text outputs to findings JSON")
    parser.add_argument("--dir", required=True, help="analysis output directory")
    parser.add_argument("--fixture-id", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--source", default="vol3+yara")
    parser.add_argument("--yara", default=None, help="override yara output path")
    parser.add_argument("--files-json", default=None, help="optional JSON list of {path, sha256}")
    args = parser.parse_args(argv)
    try:
        findings = build_findings(args.dir, args.fixture_id, args.source, args.yara, args.files_json)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("findings_from_vol: %s\n" % exc)
        return 1
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(findings, fh, indent=2, sort_keys=False)
        fh.write("\n")
    ch = findings["channels"]
    print(
        "FINDINGS fixture=%s out=%s pslist=%d cmdline=%d envars=%d sockstat=%d bash=%d malfind=%d yara=%d channels=%s"
        % (
            args.fixture_id,
            args.out,
            len(findings["pslist"]),
            len(findings["cmdline"]),
            len(findings["envars"]),
            len(findings["sockstat"]),
            len(findings["bash"]),
            len(findings["malfind"]),
            len(findings["yara"]),
            ",".join("%s=%s" % (k, v) for k, v in ch.items()),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

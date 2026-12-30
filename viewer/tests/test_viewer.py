#!/usr/bin/env python3
"""Offline test suite for the Virtax Twin case-bundle viewer and verifiers.

Standard library + `node` (for the independent JavaScript verifier) only.
No network access. Run with:  python3 viewer/tests/test_viewer.py
or via viewer/tests/test.sh (also runs the optional headless-Chrome smoke test).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
VIEWER = HERE.parent
ROOT = VIEWER.parent
FIX = HERE / "fixtures"
_OUT_ENV = os.environ.get("VIEWER_TEST_OUT")
OUT = Path(_OUT_ENV) if _OUT_ENV else Path(tempfile.mkdtemp(prefix="virtax-twin-viewer-tests-"))
DIST = VIEWER / "dist"
sys.path.insert(0, str(VIEWER))
import verify as V  # noqa: E402
import build as B  # noqa: E402

BUILD = VIEWER / "build.py"
VERIFY_PY = VIEWER / "verify.py"
VERIFY_JS = VIEWER / "verify.js"
SCHEMA_PATH = VIEWER / "schema" / "case-bundle-v1.schema.json"
TEST_TSA = FIX / "test-tsa"
CASE_ID = "p0-1229215503-279870"

FIXTURES: dict[str, dict[str, Any]] = {
    "clean": {"state": "valid", "reason_code": "ok", "reason_has": []},
    "unanchored": {"state": "unanchored", "reason_code": "anchor_absent", "reason_has": ["RFC 3161"]},
    "tail-truncated": {"state": "invalid", "reason_code": "tail_truncation", "reason_has": ["seq 6"]},
    "altered-entry": {"state": "invalid", "reason_code": "payload_hash_mismatch", "reason_has": ["line 4 seq 3"]},
    "wrong-key": {"state": "invalid", "reason_code": "key_mismatch", "reason_has": ["line 1 seq 0"]},
    "missing-artifact": {"state": "incomplete", "reason_code": "missing_ledger", "reason_has": ["missing"]},
    "anchor-mismatch": {
        "state": "invalid", "reason_code": "anchor_manifest_mismatch",
        "reason_has": ["manifest disagrees", "checkpoint_hash"], "case_id": "dvwa-beacon-1798618788",
    },
    "anchor-token-mismatch": {
        "state": "invalid", "reason_code": "anchor_message_imprint_mismatch",
        "reason_has": ["messageImprint", "checkpoint_hash"], "case_id": "dvwa-beacon-1798618788",
    },
    "forged-key": {
        "state": "invalid", "reason_code": "pubkey_pin_mismatch",
        "reason_has": ["out-of-band pinned key"],
    },
    "forged-tsa": {
        "state": "invalid", "reason_code": "anchor_chain_untrusted",
        "reason_has": ["out-of-band pinned root"],
    },
    "hostile-XSS": {"state": "valid", "reason_code": "ok", "reason_has": []},
    "redaction-canary": {"state": "valid", "reason_code": "ok", "reason_has": []},
}

# Forged fixtures are verified against genuine out-of-band pins, never their own forged key/root.
FIXTURE_BUILD_ARGS: dict[str, list[str]] = {
    "forged-key": ["--pubkey", str(FIX / "clean" / "case.pub")],
    "forged-tsa": ["--tsa-root", str(FIX / "test-tsa" / "test-tsa-root.pem")],
}

REAL_CASES: dict[str, dict[str, Any]] = {
    "p0-1229215503-279870": {
        "entries": 7, "state": "valid", "reason_code": "ok", "anchored": True,
        "source": ROOT / "evidence" / "p0",
        "anchor_dir": ROOT / "results" / "boxd" / "hardening" / "anchors" / "p0",
        "gen_time": "2026-12-30T07:42:56Z",
        "token_sha256": "b3d1bfb48b1d2668fc3fd21dd6e523be2b11b618907e882f54f4f9a5e1240fdc",
        "tsa_cn": "Sectigo Public Time Stamping Signer R37",
    },
    "dvwa-beacon-1798618788": {
        "entries": 8, "state": "valid", "reason_code": "ok", "anchored": True,
        "source": ROOT / "results" / "boxd" / "incident" / "inc-4",
        "gen_time": "2026-12-30T08:25:08Z",
        "token_sha256": "e8dee3241c494ffc60ac3c4169db5c06c1acc3b0601f66bb64a2ba86b72870f9",
        "tsa_cn": "Sectigo Public Time Stamping Signer R37",
        "hardening": True,
    },
    "dvwa-beacon-1798619110": {
        "entries": 8, "state": "valid", "reason_code": "ok", "anchored": True,
        "source": ROOT / "results" / "boxd" / "incident" / "inc-5",
        "gen_time": "2026-12-30T08:30:58Z",
        "token_sha256": "8dc09c9e9d37b74a8290c1078a4e59d1bcb4bce5d7b7ac5deedd64f92036c1b0",
        "tsa_cn": "Sectigo Public Time Stamping Signer R37",
        "hardening": True,
    },
    "dvwa-beacon-1798592155": {
        "entries": 8, "state": "unanchored", "reason_code": "anchor_absent", "anchored": False,
        "source": ROOT / "results" / "boxd" / "incident" / "inc-2",
    },
    "dvwa-beacon-1798592588": {
        "entries": 8, "state": "unanchored", "reason_code": "anchor_absent", "anchored": False,
        "source": ROOT / "results" / "boxd" / "incident" / "inc-3",
    },
}

# Cross-language vectors (independently computed; see src/canonical.rs, tests/merkle_vectors.rs)
MERKLE_ROOTS = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "3f16c0c2cd28088814f15c300b46158e83203cde690169a74602ca926fa2a8bc",
    "d3b4dcb90fabca433a71833cdc3f15c8827a424cf3f138675bccd1fca5b5bc76",
    "17b728310cebcc8bacd012024a708aa1a537ee01a4ce8881d2a803ebb3156d05",
    "3c83971924586eff51ef0248eb89b444439bad1cf54802638da4b099b91a8f6f",
    "2547bc21863a7989f484cf2be15bf376a8a726f31381ebece03a8431603f5a5d",
]
ED25519_PUB = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
ED25519_SIG = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append(msg)
        print(f"FAIL: {msg}")


def section(title: str) -> None:
    print(f"\n== {title}")


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd or ROOT), capture_output=True, text=True, timeout=timeout, check=False)


def node_eval(js: str) -> Any:
    r = run(["node", "-e", js])
    if r.returncode != 0:
        raise AssertionError(f"node failed: {r.stderr}")
    return json.loads(r.stdout)


def build_fixture(name: str) -> tuple[Path, Path]:
    out_dir = OUT / name
    if out_dir.exists():
        shutil.rmtree(out_dir)
    extra = FIXTURE_BUILD_ARGS.get(name, [])
    r = run([sys.executable, str(BUILD), str(FIX / name), "--out-dir", str(out_dir), "--quiet", *extra])
    if r.returncode != 0:
        raise AssertionError(f"build {name} failed: {r.stdout}\n{r.stderr}")
    bundles = sorted(out_dir.glob("*.bundle.json"))
    htmls = sorted(out_dir.glob("case-*.html"))
    assert len(bundles) == 1 and len(htmls) == 1, f"expected one bundle + one html for {name}, got {bundles} {htmls}"
    return bundles[0], htmls[0]


def repo_tsa_root_pems() -> list[str]:
    return [p.read_text(encoding="utf-8") for p in sorted((ROOT / "certs" / "tsa").glob("*.pem"))]


def fixture_pin_files(name: str) -> tuple[str, list[Path]]:
    if name == "forged-key":
        pub = FIX / "clean" / "case.pub"
        roots = [FIX / name / "tsa-root.pem"] + sorted((ROOT / "certs" / "tsa").glob("*.pem"))
    elif name == "forged-tsa":
        pub = FIX / name / "case.pub"
        roots = [FIX / "test-tsa" / "test-tsa-root.pem"]
    else:
        pub = FIX / name / "case.pub"
        roots = []
        if (FIX / name / "tsa-root.pem").is_file():
            roots.append(FIX / name / "tsa-root.pem")
        roots += sorted((ROOT / "certs" / "tsa").glob("*.pem"))
    return str(pub), roots


def fixture_pins(name: str) -> dict[str, Any]:
    pub_path, root_paths = fixture_pin_files(name)
    return {"pubkey": Path(pub_path).read_text(encoding="utf-8").strip(), "tsa_roots": [p.read_text(encoding="utf-8") for p in root_paths]}


def fixture_pin_cli_args(name: str) -> list[str]:
    pub_path, root_paths = fixture_pin_files(name)
    args = ["--pubkey", pub_path]
    for p in root_paths:
        args += ["--tsa-root", str(p)]
    return args


def js_verify(bundle_path: Path, pins: dict[str, Any]) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(pins, fh)
        pin_path = fh.name
    try:
        js = (
            "const v=require(process.argv[1]);"
            "const b=require(process.argv[2]);"
            "const p=require(process.argv[3]);"
            "console.log(JSON.stringify(v.verifyBundle(b, p)));"
        )
        r = run(["node", "-e", js, str(VERIFY_JS), str(bundle_path), pin_path])
        if r.returncode != 0:
            raise AssertionError(f"node verify failed for {bundle_path}: {r.stderr}")
        return json.loads(r.stdout)
    finally:
        try:
            os.unlink(pin_path)
        except OSError:
            pass


def py_verify(bundle_path: Path, pins: dict[str, Any]) -> dict[str, Any]:
    return V.verify_bundle(json.loads(bundle_path.read_text(encoding="utf-8")), pubkey=pins.get("pubkey"), tsa_roots=pins.get("tsa_roots"))


def html_pins(html: str) -> dict[str, Any]:
    m = re.search(r"window\.__VIRTAX_PINS__ = (\{.*?\});", html, re.S)
    return json.loads(m.group(1)) if m else {}


# ---------------------------------------------------------------------------
# Minimal JSON Schema (draft 2020-12 subset) validator — stdlib only
# ---------------------------------------------------------------------------


def schema_errors(instance: Any, schema: dict[str, Any], root: dict[str, Any] | None = None, path: str = "$") -> list[str]:
    root = root or schema
    errs: list[str] = []
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            return [f"{path}: unsupported $ref {ref}"]
        target = root["$defs"][ref.split("/")[-1]]
        return schema_errors(instance, target, root, path)
    if "anyOf" in schema:
        if not any(not schema_errors(instance, sub, root, path) for sub in schema["anyOf"]):
            errs.append(f"{path}: does not match anyOf")
        return errs
    if "const" in schema and instance != schema["const"]:
        errs.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errs.append(f"{path}: {instance!r} not in enum {schema['enum']!r}")
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        ok = False
        for t in types:
            if t == "null" and instance is None:
                ok = True
            elif t == "boolean" and isinstance(instance, bool):
                ok = True
            elif t == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
                ok = True
            elif t == "number" and isinstance(instance, (int, float)) and not isinstance(instance, bool):
                ok = True
            elif t == "string" and isinstance(instance, str):
                ok = True
            elif t == "array" and isinstance(instance, list):
                ok = True
            elif t == "object" and isinstance(instance, dict):
                ok = True
        if not ok:
            errs.append(f"{path}: type {type(instance).__name__} not in {types}")
            return errs
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errs.append(f"{path}: shorter than minLength {schema['minLength']}")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errs.append(f"{path}: below minimum {schema['minimum']}")
    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                errs.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties", {})
        for key, val in instance.items():
            if key in props:
                errs.extend(schema_errors(val, props[key], root, f"{path}.{key}"))
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unexpected additional property {key!r}")
            elif isinstance(schema.get("additionalProperties"), dict):
                errs.extend(schema_errors(val, schema["additionalProperties"], root, f"{path}.{key}"))
    if isinstance(instance, list) and "items" in schema:
        for i, item in enumerate(instance):
            errs.extend(schema_errors(item, schema["items"], root, f"{path}[{i}]"))
    return errs


# ---------------------------------------------------------------------------
# Offline HTML safety helpers
# ---------------------------------------------------------------------------

FORBIDDEN_HTML = [
    (r"<script[^>]+\bsrc\s*=", "script with src"),
    (r"<link\b", "link element"),
    (r"<img\b", "img element"),
    (r"<iframe\b", "iframe element"),
    (r"<object\b", "object element"),
    (r"<embed\b", "embed element"),
    (r"@import\b", "CSS @import"),
    (r"url\(\s*['\"]?https?:", "CSS url(http…)"),
    (r"\bhref\s*=\s*['\"]https?:", "href to http"),
    (r"\bsrc\s*=\s*['\"]https?:", "src to http"),
    (r"\bfetch\s*\(", "fetch() call"),
    (r"XMLHttpRequest", "XMLHttpRequest"),
    (r"\bWebSocket\b", "WebSocket"),
    (r"\bimport\s*\(", "dynamic import()"),
]


def html_safety_errors(html: str) -> list[str]:
    errs: list[str] = []
    if 'http-equiv="Content-Security-Policy"' not in html or "default-src 'none'" not in html:
        errs.append("missing restrictive CSP meta tag")
    script_count = len(re.findall(r"<script\b", html, re.I))
    if script_count != 3:
        errs.append(f"expected exactly 3 inline script tags (bundle JSON + verify.js + app.js), found {script_count}")
    for pat, label in FORBIDDEN_HTML:
        if re.search(pat, html, re.I):
            errs.append(f"forbidden offline pattern: {label}")
    for marker in ("LIVE", "RECORDED", "SIMULATED", "NOT RUN"):
        if marker not in html:
            errs.append(f"missing state label {marker}")
    if "bundle-data" not in html:
        errs.append("missing embedded bundle-data")
    return errs


def main() -> int:
    if not TEST_TSA.is_dir():
        print("missing test-tsa fixture directory", file=sys.stderr)
        return 2

    # .gitignore excludes *.key and *.lime, so the fake canary files for the
    # redaction-canary fixture are materialized here (clearly fake, never real keys/dumps).
    rc_dir = FIX / "redaction-canary"
    (rc_dir / "case.key").write_text("FAKE FIXTURE KEY FILE — NOT A SECRET — CANARY_REDACT_KEYFILE_3f19\n", encoding="utf-8")
    (rc_dir / "mem.lime").write_text("FAKE RAW DUMP FIXTURE — CANARY_RAW_DUMP_DO_NOT_INCLUDE_5e10\n", encoding="utf-8")

    # ------------------------------------------------------------------
    section("1. build all fixtures into the temporary output dir and verify with Python + JavaScript")
    # ------------------------------------------------------------------
    OUT.mkdir(parents=True, exist_ok=True)
    built: dict[str, tuple[Path, Path]] = {}
    for name in FIXTURES:
        bundle_path, html_path = build_fixture(name)
        built[name] = (bundle_path, html_path)
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        exp = FIXTURES[name]
        pins = fixture_pins(name)
        py_res = py_verify(bundle_path, pins)
        js_res = js_verify(bundle_path, pins)
        for label, res in (("python", py_res), ("javascript", js_res)):
            check(res["state"] == exp["state"], f"{name}/{label}: state {res['state']} != {exp['state']}")
            check(res["reason_code"] == exp["reason_code"], f"{name}/{label}: reason_code {res['reason_code']} != {exp['reason_code']}")
            for sub in exp["reason_has"]:
                check(sub in res["reason"], f"{name}/{label}: reason missing {sub!r}: {res['reason']}")
        check(py_res["state"] == js_res["state"], f"{name}: py/js state mismatch")
        check(py_res["reason_code"] == js_res["reason_code"], f"{name}: py/js reason_code mismatch")
        for key in ("entries", "case", "head_hash", "merkle_root"):
            check(py_res.get(key) == js_res.get(key), f"{name}: py/js {key} mismatch: {py_res.get(key)} vs {js_res.get(key)}")
        py_checks = [(c["id"], c["status"]) for c in py_res["checks"]]
        js_checks = [(c["id"], c["status"]) for c in js_res["checks"]]
        check(py_checks == js_checks, f"{name}: py/js check list/status mismatch")
        if exp.get("case_id"):
            check(py_res["case"] == exp["case_id"], f"{name}: case id {py_res['case']} != {exp['case_id']}")
        rec = bundle["verification"]
        check(rec["state"] == exp["state"] and rec["reason_code"] == exp["reason_code"], f"{name}: build-time recorded result mismatch")
        check(rec["result"]["state"] == py_res["state"], f"{name}: recorded result != fresh Python verify")
        print(f"  {name:18s} {py_res['state']:10s} {py_res['reason_code']:22s} entries={py_res['entries']}")

    # real anchored case tampered at the anchor: manifest hash vs token imprint
    am_b = json.loads(built["anchor-mismatch"][0].read_text(encoding="utf-8"))
    am_stage = next(s for s in am_b["stages"] if s["id"] == "anchor")
    check(am_stage["status"] == "fail", f"anchor-mismatch: anchor stage should fail, got {am_stage['status']}")
    check(any(c["id"] == "anchor_manifest" and c["status"] == "fail" for c in am_stage["checks"]), "anchor-mismatch: anchor_manifest check should fail")
    check(am_b["verification"]["anchor"]["state"] == "invalid", "anchor-mismatch: anchor state should be invalid")
    check("manifest disagrees" in am_b["verification"]["reason"] and "checkpoint_hash" in am_b["verification"]["reason"], f"anchor-mismatch: reason {am_b['verification']['reason']}")
    at_b = json.loads(built["anchor-token-mismatch"][0].read_text(encoding="utf-8"))
    at_stage = next(s for s in at_b["stages"] if s["id"] == "anchor")
    check(at_stage["status"] == "fail", f"anchor-token-mismatch: anchor stage should fail, got {at_stage['status']}")
    check(any(c["id"] == "anchor_imprint" and c["status"] == "fail" for c in at_stage["checks"]), "anchor-token-mismatch: anchor_imprint check should fail")
    check(at_b["verification"]["anchor"]["state"] == "invalid", "anchor-token-mismatch: anchor state should be invalid")
    check("messageImprint" in at_b["verification"]["reason"] and "checkpoint_hash" in at_b["verification"]["reason"], f"anchor-token-mismatch: reason {at_b['verification']['reason']}")
    check(at_b["verification"]["anchor"]["tsr_sha256"] == "b3d1bfb48b1d2668fc3fd21dd6e523be2b11b618907e882f54f4f9a5e1240fdc", "anchor-token-mismatch: expected p0 token sha256")
    print("  anchor-mismatch / anchor-token-mismatch: real anchored inc-4 tampered -> invalid, anchor stage fail")

    # forged-bundle fixtures: attacker key and attacker self-signed TSA root must be invalid
    clean_pins = fixture_pins("clean")
    clean_pub = clean_pins["pubkey"]
    clean_bundle = json.loads(built["clean"][0].read_text(encoding="utf-8"))
    fk_b = json.loads(built["forged-key"][0].read_text(encoding="utf-8"))
    fk_pins = html_pins(built["forged-key"][1].read_text(encoding="utf-8"))
    attacker_pub = (FIX / "forged-key" / "case.pub").read_text(encoding="utf-8").strip()
    check(fk_b["verification"]["pubkey"]["pinned"] == attacker_pub, "forged-key: bundle should claim attacker key")
    check(fk_pins.get("pubkey") == clean_pub and attacker_pub != clean_pub, f"forged-key: page pins should be genuine key, got {str(fk_pins.get('pubkey'))[:16]}")
    check(any(c["id"] == "pubkey_pin" and c["status"] == "fail" for c in fk_b["verification"]["result"]["checks"]), "forged-key: pubkey_pin check should fail")
    ft_b = json.loads(built["forged-tsa"][0].read_text(encoding="utf-8"))
    ft_html = built["forged-tsa"][1].read_text(encoding="utf-8")
    ft_pins = html_pins(ft_html)
    test_root_fp = hashlib.sha256(V.parse_pem_certificates((FIX / "test-tsa" / "test-tsa-root.pem").read_text(encoding="utf-8"))[0]).hexdigest()
    attacker_root_fp = hashlib.sha256(V.parse_pem_certificates((FIX / "forged-tsa" / "tsa-root.pem").read_text(encoding="utf-8"))[0]).hexdigest()
    ft_pin_fps = [hashlib.sha256(der).hexdigest() for pem in ft_pins.get("tsa_roots", []) for der in V.parse_pem_certificates(pem)]
    check(ft_b["verification"]["anchor"]["manifest"]["tsa_root_sha256"] == attacker_root_fp, "forged-tsa: manifest should claim attacker root")
    check(ft_pins.get("pubkey") == clean_pub, "forged-tsa: page pins should carry genuine case key")
    check(ft_pin_fps == [test_root_fp] and attacker_root_fp not in ft_pin_fps, f"forged-tsa: page pins should be test root only, got {ft_pin_fps}")
    check(any(c["id"] == "anchor_pinned_root" and c["status"] == "fail" for c in ft_b["verification"]["result"]["checks"]), "forged-tsa: anchor_pinned_root check should fail")
    # no out-of-band pins at all: never valid
    no_pin_py = V.verify_bundle(clean_bundle)
    no_pin_js = js_verify(built["clean"][0], {})
    check(no_pin_py["state"] == "unknown" and no_pin_py["reason_code"] == "missing_pubkey_pin", f"missing pin py: {no_pin_py['state']}/{no_pin_py['reason_code']}")
    check(no_pin_js["state"] == "unknown" and no_pin_js["reason_code"] == "missing_pubkey_pin", f"missing pin js: {no_pin_js['state']}/{no_pin_js['reason_code']}")
    forged_no_pin = V.verify_bundle(fk_b)
    check(forged_no_pin["state"] == "unknown" and forged_no_pin["reason_code"] == "missing_pubkey_pin", f"forged bundle without pin: {forged_no_pin['state']}/{forged_no_pin['reason_code']}")
    wrong_pin_py = V.verify_bundle(clean_bundle, pubkey=attacker_pub, tsa_roots=clean_pins["tsa_roots"])
    check(wrong_pin_py["state"] == "invalid" and wrong_pin_py["reason_code"] == "pubkey_pin_mismatch", f"wrong pubkey pin py: {wrong_pin_py['state']}/{wrong_pin_py['reason_code']}")
    # manifest policy_oid is cross-checked (F-05 sync)
    with tempfile.TemporaryDirectory() as td:
        mut = json.loads(json.dumps(clean_bundle))
        mut["verification"]["anchor"]["manifest"]["policy_oid"] = "1.2.3.4.5.6.7"
        mp = Path(td) / "policy.bundle.json"
        mp.write_text(json.dumps(mut), encoding="utf-8")
        pp = py_verify(mp, clean_pins)
        pj = js_verify(mp, clean_pins)
        for label, res in (("python", pp), ("javascript", pj)):
            check(res["state"] == "invalid" and res["reason_code"] == "anchor_manifest_mismatch", f"policy_oid tamper {label}: {res['state']}/{res['reason_code']}")
            check("policy_oid" in res["reason"], f"policy_oid tamper {label}: reason {res['reason']}")
    print("  forged-key / forged-tsa / missing-pin / wrong-pin / policy_oid tamper rejected in Python + JavaScript")

    # ------------------------------------------------------------------
    section("2. schema validation")
    # ------------------------------------------------------------------
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    check(schema.get("$schema", "").endswith("2020-12/schema"), "schema must declare draft 2020-12")
    for name, (bundle_path, _) in built.items():
        errs = schema_errors(json.loads(bundle_path.read_text(encoding="utf-8")), schema)
        check(not errs, f"{name}: schema errors: {errs[:4]}")
    bad = json.loads(built["clean"][0].read_text(encoding="utf-8"))
    bad_copy = json.loads(json.dumps(bad))
    bad_copy["schema"] = "virtax-twin.case-bundle/v2"
    check(bool(schema_errors(bad_copy, schema)), "schema validator accepted wrong schema const")
    bad_copy = json.loads(json.dumps(bad))
    del bad_copy["verification"]
    check(bool(schema_errors(bad_copy, schema)), "schema validator accepted missing required field")
    bad_copy = json.loads(json.dumps(bad))
    bad_copy["stages"][0]["status"] = "bogus"
    check(bool(schema_errors(bad_copy, schema)), "schema validator accepted invalid status enum")
    bad_copy = json.loads(json.dumps(bad))
    bad_copy["verification"]["state"] = "ok"
    check(bool(schema_errors(bad_copy, schema)), "schema validator accepted invalid verification.state")
    print(f"  validated {len(built)} fixture bundles + negative cases")

    # ------------------------------------------------------------------
    section("3. TCJ, Merkle and Ed25519 vectors in both languages")
    # ------------------------------------------------------------------
    tcj_vec = [
        ({"b": 1, "a": 2, "Z": 3, "aa": 4, "é": 5}, '{"Z":3,"a":2,"aa":4,"b":1,"é":5}'),
        ({"z": [1, True, None, {"y": "x", "b": -2}], "a": {}}, '{"a":{},"z":[1,true,null,{"b":-2,"y":"x"}]}'),
        ({"s": 'a"b\\c\n\r\t\b\f\x01é😀'}, '{"s":"a\\"b\\\\c\\n\\r\\t\\b\\f\\u0001é😀"}'),
        ({"x": 9007199254740991}, '{"x":9007199254740991}'),
    ]
    for obj, want in tcj_vec:
        check(V.tcj(obj) == want, f"python tcj mismatch for {want!r}")
    for bad_obj in ({"x": 1.5}, {"x": 1.0}, {"x": 9007199254740992}):
        try:
            V.tcj(bad_obj)
            check(False, f"python tcj accepted invalid {bad_obj}")
        except Exception:
            check(True, "rejected")
    leaves_py = [V.sha256(f"leaf-{i}".encode()) for i in range(5)]
    for n, want in enumerate(MERKLE_ROOTS):
        got = V.merkle_root(leaves_py[:n]).hex()
        check(got == want, f"python merkle root n={n}: {got} != {want}")
    root5 = V.merkle_root(leaves_py)
    for i in range(5):
        proof = V.inclusion_proof(leaves_py, i)
        check(V.verify_inclusion(leaves_py[i], i, 5, proof, root5), f"python inclusion proof failed for i={i}")
    check(not V.verify_inclusion(leaves_py[0], 0, 5, V.inclusion_proof(leaves_py, 1), root5), "python inclusion accepted wrong proof")
    check(V.ed25519_verify_strict(bytes.fromhex(ED25519_PUB), b"", bytes.fromhex(ED25519_SIG)), "python ed25519 RFC 8032 vector failed")
    check(not V.ed25519_verify_strict(bytes.fromhex(ED25519_PUB), b"x", bytes.fromhex(ED25519_SIG)), "python ed25519 accepted wrong message")
    bad_sig = bytearray(bytes.fromhex(ED25519_SIG))
    bad_sig[0] ^= 1
    check(not V.ed25519_verify_strict(bytes.fromhex(ED25519_PUB), b"", bytes(bad_sig)), "python ed25519 accepted tampered signature")

    js_vec = node_eval(
        """
        const v=require('./viewer/verify.js'); const I=v._internals;
        const out={};
        out.tcj=[
          I.tcj({b:1,a:2,Z:3,aa:4,'é':5}),
          I.tcj({z:[1,true,null,{y:'x',b:-2}],a:{}}),
          I.tcj({s:'a"b\\\\c\\n\\r\\t\\b\\f\\x01é😀'}),
          I.tcj({x:9007199254740991}),
        ];
        out.tcjReject=[];
        for (const bad of [{x:1.5},{x:9007199254740992}]) {
          try { I.tcj(bad); out.tcjReject.push(false); } catch(e) { out.tcjReject.push(true); }
        }
        const leaves=[]; for(let i=0;i<5;i++) leaves.push(I.sha256(I.utf8('leaf-'+i)));
        out.roots=[];
        for(let n=0;n<=5;n++) out.roots.push(I.toHex(I.merkleRoot(leaves.slice(0,n))));
        out.inclusion=[];
        const root=I.merkleRoot(leaves);
        for(let i=0;i<5;i++) out.inclusion.push(I.verifyInclusion(leaves[i], i, 5, I.inclusionProof(leaves, i), root));
        out.inclusionWrong=I.verifyInclusion(leaves[0], 0, 5, I.inclusionProof(leaves, 1), root);
        const pub=I.fromHex(process.argv[1]), sig=I.fromHex(process.argv[2]);
        out.edOk=I.ed25519VerifyStrict(pub, I.utf8(''), sig);
        out.edMsg=I.ed25519VerifyStrict(pub, I.utf8('x'), sig);
        const bad=Uint8Array.from(sig); bad[0]^=1;
        out.edSig=I.ed25519VerifyStrict(pub, I.utf8(''), bad);
        out.stateExit=['valid','invalid','unanchored','incomplete','unknown'].map(s=>v.stateExit(s));
        console.log(JSON.stringify(out));
        """.replace("process.argv[1]", json.dumps(ED25519_PUB)).replace("process.argv[2]", json.dumps(ED25519_SIG))
    )
    for got, (_, want) in zip(js_vec["tcj"], tcj_vec):
        check(got == want, f"js tcj mismatch: {got!r} != {want!r}")
    check(js_vec["tcjReject"] == [True, True], f"js tcj float/range rejection: {js_vec['tcjReject']}")
    check(js_vec["roots"] == MERKLE_ROOTS, f"js merkle roots mismatch: {js_vec['roots']}")
    check(js_vec["inclusion"] == [True] * 5, f"js inclusion proofs: {js_vec['inclusion']}")
    check(js_vec["inclusionWrong"] is False, "js inclusion accepted wrong proof")
    check(js_vec["edOk"] is True and js_vec["edMsg"] is False and js_vec["edSig"] is False, f"js ed25519 vectors: {js_vec}")
    check(js_vec["stateExit"] == [0, 1, 3, 4, 5], f"js stateExit mapping: {js_vec['stateExit']}")
    print("  TCJ / Merkle / Ed25519 vectors agree in Python and JavaScript")

    # ------------------------------------------------------------------
    section("4. clean anchored fixture: CMS + RFC 3161 verification + openssl cross-check")
    # ------------------------------------------------------------------
    clean_bundle = json.loads(built["clean"][0].read_text(encoding="utf-8"))
    ver = clean_bundle["verification"]
    check(ver["state"] == "valid" and ver["reason_code"] == "ok", "clean fixture not valid")
    anchor = ver["anchor"]
    check(anchor["present"] is True and anchor["state"] == "valid", f"clean anchor state: {anchor.get('state')}")
    check(anchor.get("signature_verified") is True, "clean anchor signature not verified")
    check(anchor.get("manifest_checked") is True, "clean anchor manifest not checked")
    check("TEST TSA Signer" in str(anchor.get("tsa_signer_cn")), f"clean anchor signer: {anchor.get('tsa_signer_cn')}")
    token_bytes = (TEST_TSA / "checkpoint.tsr").read_bytes()
    check(base64.b64decode(anchor["tsr_base64"]) == token_bytes, "embedded TSR does not equal fixture token bytes")
    check(hashlib.sha256(token_bytes).hexdigest() == anchor["tsr_sha256"], "embedded TSR sha mismatch")
    root_pem = (TEST_TSA / "test-tsa-root.pem").read_text(encoding="utf-8")
    root_sha = hashlib.sha256(V.parse_pem_certificates(root_pem)[0]).hexdigest()
    check(anchor["tsa_root_sha256"] == root_sha, "clean anchor root sha mismatch")
    check(anchor["pinned_roots"] and anchor["pinned_roots"][0]["sha256"] == root_sha, "clean pinned root mismatch")
    manifest = json.loads((TEST_TSA / "checkpoint.anchor.json").read_text(encoding="utf-8"))
    check(manifest["checkpoint_hash"] == "c7cd6af113ffb8e90ad08267b0c73cf315eff5d72ef8d5cf1122e3a9f5499f90", "manifest checkpoint hash mismatch")
    check(manifest["token_sha256"] == anchor["tsr_sha256"], "manifest token_sha256 mismatch")
    js_clean = js_verify(built["clean"][0], fixture_pins("clean"))
    check(js_clean["state"] == "valid" and js_clean["anchor"]["signature_verified"] is True, "js clean anchor verify failed")
    openssl = shutil.which("openssl")
    if openssl:
        r = run([
            openssl, "ts", "-verify",
            "-in", str(TEST_TSA / "checkpoint.tsr"),
            "-digest", manifest["checkpoint_hash"],
            "-CAfile", str(TEST_TSA / "test-tsa-root.pem"),
            "-attime", str(manifest["gen_time_unix"]),
        ])
        check(r.returncode == 0 and "Verification: OK" in (r.stdout + r.stderr), f"openssl ts -verify failed: {r.stderr[-300:]}")
        print("  openssl ts -verify: OK")
    else:
        print("  openssl not found — skipped independent openssl cross-check")
    print("  clean anchored fixture verified: CMS signature + chain to pinned test root + manifest")

    # ------------------------------------------------------------------
    section("5. unanchored fixture must never be reported as valid")
    # ------------------------------------------------------------------
    un_bundle = json.loads(built["unanchored"][0].read_text(encoding="utf-8"))
    check(un_bundle["verification"]["state"] == "unanchored", "unanchored state wrong")
    check(un_bundle["verification"]["reason_code"] == "anchor_absent", "unanchored reason wrong")
    check(un_bundle["verification"]["anchor"]["present"] is False, "unanchored bundle claims anchor present")
    check("UNANCHORED" in built["unanchored"][1].read_text(encoding="utf-8"), "unanchored HTML lacks UNANCHORED label")

    # ------------------------------------------------------------------
    section("6. redaction canaries and sealed-field preservation")
    # ------------------------------------------------------------------
    rc_bundle_path, rc_html_path = built["redaction-canary"]
    rc_raw = rc_bundle_path.read_text(encoding="utf-8")
    rc_html = rc_html_path.read_text(encoding="utf-8")
    rc = json.loads(rc_raw)
    canaries = [
        "CANARY_REDACT_PASSWORD_7f3a",
        "CANARY_REDACT_TOKEN_9c2e",
        "CANARYREDACT5b81",
        "CANARYREDACT4D2A",
        "CANARY_REDACT_BEARER_1e7c",
        "CANARY_REDACT_KEYFILE_3f19",
        "CANARY_REDACT_PRIVATEKEY_8a44",
        "CANARY_RAW_DUMP_DO_NOT_INCLUDE_5e10",
        "CANARYREDACT7a2b3c4d5e6f",
        "CANARYREDACTsig123456",
        "CANARY_REDACT_ENV_PASSWORD_2a41",
        "CANARY_REDACT_AWS_SECRET_3b52",
        "CANARY_REDACT_SESSION_TOKEN_4c63",
        "CANARY_REDACT_MYSQL_PASSWORD_5d74",
        "CANARY_REDACT_MY_TOKEN_6e85",
        "CANARY_REDACT_BARE_TOKEN_7f96",
        "Q0FOQVJZX1JFREFDVF9CQVNJQ184YTk3",
        "CANARY_REDACT_URI_PASSWORD_9b08",
        "CANARY_REDACT_COOKIE_SESSION_0c19",
        "CANARY_REDACT_JSON_PASSWORD_1d2a",
        "CANARY_REDACT_JSON_APIKEY_2e3b",
        "CANARY_REDACT_WEBHOOK_3f4c",
        "CANARY_REDACT_PGP_BLOCK_405d",
        "CANARY_REDACT_PGP_BODY_516e",
        "canary-lower-pass-2a41",
        "canary-lower-token-def123",
        "canary-lower-secret-foo-bar",
        "canary-correct-horse-battery-staple-7f3a",
        "not-a-secret-canary-9c2e",
    ]
    for c in canaries:
        check(c not in rc_raw, f"canary leaked into bundle JSON: {c}")
        check(c not in rc_html, f"canary leaked into HTML: {c}")
    check("[REDACTED:" in rc_raw and "[REDACTED:" in rc_html, "redaction markers missing")
    red = rc["redaction"]
    check(red["applied"] is True, "redaction.applied false")
    check(red["redactions"] == sum(red["counts"].values()) and red["redactions"] >= 25, f"redaction counts inconsistent: {red['redactions']} {red['counts']}")
    for rule in (
        "aws-access-key-id", "github-token", "openai-style-key", "jwt", "bearer-token",
        "secret-assignment", "token-assignment", "pgp-private-key", "webhook-url",
        "authorization-basic", "uri-userinfo", "cookie-header",
    ):
        check(red["counts"].get(rule, 0) >= 1, f"expected redaction rule hit: {rule}")
    skipped_paths = {s["path"] for s in red["skipped_files"]}
    check({"case.key", "logs/leaked-notes.log", "mem.lime"} <= skipped_paths, f"skipped files missing entries: {skipped_paths}")
    src_paths = {f["path"] for f in rc["source"]["files"]}
    check("case.key" not in src_paths and "logs/leaked-notes.log" not in src_paths and "mem.lime" not in src_paths, "excluded files appear in source.files")
    check("TWINPROV_4412e0d5ac93ddfa090c7a43536571c1" in rc_html, "benign provenance token was redacted from HTML")
    check("TWIN_BENIGN_BEACON_MARKER_7f3a9c" in rc_html, "benign marker was redacted from HTML")
    fix_dir = FIX / "redaction-canary"
    check(rc["verification"]["ledger"]["content"] == (fix_dir / "ledger.jsonl").read_text(encoding="utf-8"), "sealed ledger content altered by redaction")
    check(rc["verification"]["checkpoint"]["content"] == json.loads((fix_dir / "checkpoint.json").read_text(encoding="utf-8")), "sealed checkpoint altered by redaction")
    check(rc["verification"]["pubkey"]["pinned"] == (fix_dir / "case.pub").read_text(encoding="utf-8").strip(), "sealed pubkey altered by redaction")
    check(base64.b64decode(rc["verification"]["anchor"]["tsr_base64"]) == (fix_dir / "checkpoint.tsr").read_bytes(), "sealed anchor token altered by redaction")
    check(rc["verification"]["anchor"]["pinned_roots"][0]["pem"] == (fix_dir / "tsa-root.pem").read_text(encoding="utf-8"), "sealed pinned root altered by redaction")
    check(rc["verification"]["state"] == "valid", "redaction-canary fixture no longer verifies valid")
    op_excerpt = next((e.get("excerpt", "") for e in rc["evidence"] if e["id"] == "ev:file:logs/operator-notes.log"), "")
    check("[REDACTED:secret-assignment]" in op_excerpt and "[REDACTED:github-token]" in op_excerpt, "operator-notes excerpt not redacted")
    broad_excerpt = next((e.get("excerpt", "") for e in rc["evidence"] if e["id"] == "ev:file:logs/redaction-canaries.log"), "")
    for marker in ("[REDACTED:secret-assignment]", "[REDACTED:authorization-basic]", "[REDACTED:uri-userinfo]", "[REDACTED:cookie-header]", "[REDACTED:webhook-url]", "[REDACTED:pgp-private-key]"):
        check(marker in broad_excerpt, f"redaction-canaries excerpt missing {marker}")
    lower_excerpt = next((e.get("excerpt", "") for e in rc["evidence"] if e["id"] == "ev:file:logs/redaction-lowercase.log"), "")
    check(lower_excerpt.count("[REDACTED:secret-assignment]") >= 5, f"lowercase excerpt missing redactions: {lower_excerpt}")
    check("password=not-set" in lower_excerpt and "password=N/A" in lower_excerpt, f"benign placeholders should be preserved: {lower_excerpt}")
    # bare-key lowercase-hyphen/underscore values are redacted (R-01); only explicit placeholders survive
    for sample, secret in [
        ("password=my-secret-value", "my-secret-value"),
        ("token=abc-def123", "abc-def123"),
        ("secret=foo-bar", "foo-bar"),
        ("password: correct-horse-battery-staple", "correct-horse-battery-staple"),
        ("password=not-a-secret", "not-a-secret"),
        ("password=my_underscore_secret", "my_underscore_secret"),
    ]:
        c: dict[str, int] = {}
        out = B.redact_string(sample, c)
        check(secret not in out and c.get("secret-assignment") == 1, f"lowercase bare-key not redacted: {sample!r} -> {out!r} {c}")
    for placeholder in ("password=not-set", "token=not-applicable", "secret=none", "password: N/A", "token=null", "password=missing"):
        c = {}
        out = B.redact_string(placeholder, c)
        check(out == placeholder and c == {}, f"benign placeholder should be preserved: {placeholder!r} -> {out!r} {c}")
    # sealed fields are preserved byte-exact even if they contain secret-like text; warnings report it
    sealed_bundle = {"verification": {"ledger": {"content": "DB_PASSWORD=SEALED_CANARY_1234\n"}, "checkpoint": {"content": None}}}
    sc: dict[str, int] = {}
    sealed_red = B.redact_value(sealed_bundle, sc)
    check(sealed_red["verification"]["ledger"]["content"] == "DB_PASSWORD=SEALED_CANARY_1234\n" and sc == {}, "sealed ledger content must be preserved byte-exact")
    warnings = B.sealed_secret_warnings(sealed_bundle)
    check(any("sealed field verification.ledger.content" in w and "secret-assignment" in w for w in warnings), f"sealed secret warning missing: {warnings}")
    print(f"  {len(canaries)} canaries absent; {red['redactions']} redactions; {len(skipped_paths)} files skipped; sealed fields byte-exact + warnings")

    # ------------------------------------------------------------------
    section("7. hostile-XSS escaping and zero-network HTML checks")
    # ------------------------------------------------------------------
    hx_html = built["hostile-XSS"][1].read_text(encoding="utf-8")
    hx_bundle = built["hostile-XSS"][0].read_text(encoding="utf-8")
    raw_danger = [
        "<script>window.__xss",
        "<img src=x",
        'onerror="window.__xss',
        "<svg/onload",
        "<iframe srcdoc",
        "\u202e",
        "\u202d",
    ]
    for d in raw_danger:
        check(d not in hx_html, f"hostile payload unescaped in HTML: {d!r}")
    check('onerror="' not in hx_html, "raw onerror attribute in hostile HTML")
    check("\\u003cscript\\u003ewindow.__xss=1\\u003c/script\\u003e" in hx_html, "escaped script payload missing from hostile HTML")
    check("\\u202e" in hx_html, "bidi control not escaped in hostile HTML")
    check(hx_bundle.count("<script>window.__xss=1</script>") >= 2, "hostile fixture payload not present in bundle (test not exercising renderer)")
    check(len(re.findall(r"<script\b", hx_html, re.I)) == 3, "hostile HTML has unexpected script count")
    check(len(re.findall(r"<img\b", hx_html, re.I)) == 0 and len(re.findall(r"<iframe\b", hx_html, re.I)) == 0, "hostile HTML has injected elements")
    for name, (_, html_path) in built.items():
        errs = html_safety_errors(html_path.read_text(encoding="utf-8"))
        check(not errs, f"{name}: HTML safety errors: {errs[:4]}")
    # UI source files must not contain network APIs or external URLs (SVG namespace excepted)
    for rel in ("ui/template.html", "ui/app.css", "ui/app.js", "verify.js"):
        text = (VIEWER / rel).read_text(encoding="utf-8")
        for pat, label in FORBIDDEN_HTML:
            if label in ("img element", "link element", "iframe element", "object element", "embed element"):
                continue
            hits = re.findall(pat, text, re.I)
            if label == "href to http" or label == "src to http":
                continue
            check(not hits, f"viewer/{rel} contains forbidden pattern {label}")
        for m in re.finditer(r"https?://[^\s'\"<>)]+", text):
            check(m.group(0) == "http://www.w3.org/2000/svg", f"viewer/{rel} contains external URL {m.group(0)}")
    print(f"  hostile payloads escaped; all {len(built)} fixture HTML files have CSP, 3 inline scripts and zero network APIs")

    # ------------------------------------------------------------------
    section("8. verify.py CLI exit codes")
    # ------------------------------------------------------------------
    cli_cases = [
        ("clean", 0, "valid"),
        ("altered-entry", 1, "invalid"),
        ("unanchored", 3, "unanchored"),
        ("missing-artifact", 4, "incomplete"),
        ("forged-key", 1, "invalid"),
        ("forged-tsa", 1, "invalid"),
    ]
    for name, code, state in cli_cases:
        r = run([sys.executable, str(VERIFY_PY), str(built[name][0]), "--json", *fixture_pin_cli_args(name)])
        check(r.returncode == code, f"verify.py {name}: exit {r.returncode} != {code} (stderr {r.stderr[:120]})")
        try:
            res = json.loads(r.stdout)
            check(res["state"] == state, f"verify.py {name}: JSON state {res.get('state')} != {state}")
            if name == "forged-key":
                check(res["reason_code"] == "pubkey_pin_mismatch", f"verify.py forged-key code {res['reason_code']}")
            if name == "forged-tsa":
                check(res["reason_code"] == "anchor_chain_untrusted", f"verify.py forged-tsa code {res['reason_code']}")
        except Exception as exc:  # noqa: BLE001
            check(False, f"verify.py {name}: invalid JSON output: {exc}")
    # --pubkey accepts hex directly; --tsa-root is required for anchored VALID; wrong/non-PEM roots fail closed
    r_hex = run([sys.executable, str(VERIFY_PY), str(built["clean"][0]), "--json", "--pubkey", clean_pub, "--tsa-root", str(FIX / "test-tsa" / "test-tsa-root.pem")])
    check(r_hex.returncode == 0 and json.loads(r_hex.stdout)["state"] == "valid", f"verify.py --pubkey hex failed: rc={r_hex.returncode}")
    r_nopk = run([sys.executable, str(VERIFY_PY), str(built["clean"][0]), "--json"])
    check(r_nopk.returncode == 2, f"verify.py missing --pubkey exit {r_nopk.returncode} != 2")
    r_noroot = run([sys.executable, str(VERIFY_PY), str(built["clean"][0]), "--json", "--pubkey", clean_pub])
    check(r_noroot.returncode == 3 and json.loads(r_noroot.stdout)["reason_code"] == "anchor_signature_unverified", f"verify.py no tsa-root: rc={r_noroot.returncode} {r_noroot.stdout[:120]}")
    r_wrongroot = run([sys.executable, str(VERIFY_PY), str(built["clean"][0]), "--json", "--pubkey", clean_pub, "--tsa-root", str(ROOT / "certs" / "tsa" / "sectigo-usertrust-rsa.pem")])
    check(r_wrongroot.returncode == 1 and json.loads(r_wrongroot.stdout)["reason_code"] == "anchor_chain_untrusted", f"verify.py unpinned root: rc={r_wrongroot.returncode} {r_wrongroot.stdout[:160]}")
    with tempfile.TemporaryDirectory() as td:
        unknown_path = Path(td) / "unknown.bundle.json"
        unknown_path.write_text(json.dumps({"foo": 1}), encoding="utf-8")
        r = run([sys.executable, str(VERIFY_PY), str(unknown_path), "--json", "--pubkey", clean_pub])
        check(r.returncode == 5, f"verify.py unknown exit {r.returncode} != 5")
        if r.stdout.strip():
            check(json.loads(r.stdout)["state"] == "unknown", "verify.py unknown state mismatch")
        r2 = run([sys.executable, str(VERIFY_PY), str(Path(td) / "nope.json"), "--pubkey", clean_pub])
        check(r2.returncode == 2, f"verify.py missing file exit {r2.returncode} != 2")
        nonpem = Path(td) / "not-a-pem.txt"
        nonpem.write_text("this is not a certificate\n", encoding="utf-8")
        r3 = run([sys.executable, str(VERIFY_PY), str(built["clean"][0]), "--json", "--pubkey", clean_pub, "--tsa-root", str(nonpem)])
        check(r3.returncode == 1 and json.loads(r3.stdout)["reason_code"] == "anchor_invalid", f"verify.py non-PEM root: rc={r3.returncode} {r3.stdout[:160]}")
    print("  exit codes: valid=0 invalid=1 usage=2 unanchored=3 incomplete=4 unknown=5; pins enforced (hex|file, restrictive --tsa-root)")

    # ------------------------------------------------------------------
    section("9. bundle.json -> build.py roundtrip")
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as td:
        clean_root_file = str(FIX / "test-tsa" / "test-tsa-root.pem")
        clean_pub_file = str(FIX / "clean" / "case.pub")
        r_nopub = run([sys.executable, str(BUILD), str(built["clean"][0]), "--out-dir", td, "--quiet", "--tsa-root", clean_root_file])
        check(r_nopub.returncode == 2, f"build from bundle.json without --pubkey exit {r_nopub.returncode} != 2")
        r = run([sys.executable, str(BUILD), str(built["clean"][0]), "--out-dir", td, "--quiet", "--pubkey", clean_pub_file, "--tsa-root", clean_root_file])
        check(r.returncode == 0, f"build from bundle.json failed: {r.stderr[:200]}")
        rb = Path(td) / f"{CASE_ID}.bundle.json"
        rh = Path(td) / f"case-{CASE_ID}.html"
        check(rb.is_file() and rh.is_file(), "roundtrip outputs missing")
        if rb.is_file():
            rt_pins = {"pubkey": clean_pub, "tsa_roots": [(FIX / "test-tsa" / "test-tsa-root.pem").read_text(encoding="utf-8")]}
            res = py_verify(rb, rt_pins)
            jres = js_verify(rb, rt_pins)
            check(res["state"] == "valid" and jres["state"] == "valid", "roundtrip bundle no longer valid")
            check(not schema_errors(json.loads(rb.read_text(encoding="utf-8")), schema), "roundtrip bundle fails schema")
            rh_text = rh.read_text(encoding="utf-8")
            check(not html_safety_errors(rh_text), "roundtrip HTML safety failure")
            check(html_pins(rh_text).get("pubkey") == clean_pub, "roundtrip HTML page pins missing pubkey")
    print("  build.py accepted <id>.bundle.json with out-of-band pins and re-emitted a valid bundle + safe HTML")

    # ------------------------------------------------------------------
    section("10. committed real-case outputs in viewer/dist/")
    # ------------------------------------------------------------------
    for cid, meta in REAL_CASES.items():
        bundle_path = DIST / f"{cid}.bundle.json"
        html_path = DIST / f"case-{cid}.html"
        check(bundle_path.is_file(), f"dist bundle missing: {bundle_path.name}")
        check(html_path.is_file(), f"dist HTML missing: {html_path.name}")
        if not (bundle_path.is_file() and html_path.is_file()):
            continue
        b = json.loads(bundle_path.read_text(encoding="utf-8"))
        html_text = html_path.read_text(encoding="utf-8")
        src_pub = (meta["source"] / "case.pub").read_text(encoding="utf-8").strip()
        dist_pins = {"pubkey": src_pub, "tsa_roots": repo_tsa_root_pems()}
        py_res = py_verify(bundle_path, dist_pins)
        js_res = js_verify(bundle_path, dist_pins)
        check(py_res["state"] == meta["state"] and py_res["reason_code"] == meta["reason_code"], f"dist {cid}: {py_res['state']}/{py_res['reason_code']}")
        check(js_res["state"] == meta["state"] and js_res["reason_code"] == meta["reason_code"], f"dist {cid}: js {js_res['state']}/{js_res['reason_code']}")
        check(py_res["entries"] == meta["entries"], f"dist {cid}: entries {py_res['entries']} != {meta['entries']}")
        check(py_res["case"] == cid, f"dist {cid}: case mismatch {py_res['case']}")
        check(not schema_errors(b, schema), f"dist {cid}: schema errors {schema_errors(b, schema)[:3]}")
        check(not html_safety_errors(html_text), f"dist {cid}: HTML safety errors")
        dp = html_pins(html_text)
        check(dp.get("pubkey") == src_pub, f"dist {cid}: page pins pubkey mismatch")
        dp_fps = sorted(hashlib.sha256(der).hexdigest() for pem in dp.get("tsa_roots", []) for der in V.parse_pem_certificates(pem))
        rp_fps = sorted(hashlib.sha256(der).hexdigest() for pem in dist_pins["tsa_roots"] for der in V.parse_pem_certificates(pem))
        check(dp_fps == rp_fps and len(dp_fps) == 4, f"dist {cid}: page pins tsa roots mismatch ({len(dp_fps)} vs {len(rp_fps)})")
        stages = {s["id"]: s for s in b["stages"]}
        if meta["anchored"]:
            av = b["verification"]["anchor"]
            check(stages["anchor"]["status"] == "pass" and stages["anchor"]["state"] == "RECORDED", f"dist {cid}: anchor stage should be RECORDED/pass, got {stages['anchor']['state']}/{stages['anchor']['status']}")
            check(av["present"] is True and av["state"] == "valid", f"dist {cid}: anchor block state {av.get('state')}")
            check(av.get("signature_verified") is True and av.get("manifest_checked") is True, f"dist {cid}: anchor signature/manifest not verified")
            check(meta["tsa_cn"] in str(av.get("tsa_signer_cn")), f"dist {cid}: tsa signer {av.get('tsa_signer_cn')}")
            check(av.get("gen_time") == meta["gen_time"], f"dist {cid}: gen_time {av.get('gen_time')} != {meta['gen_time']}")
            check(av.get("tsr_sha256") == meta["token_sha256"], f"dist {cid}: token sha {av.get('tsr_sha256')} != {meta['token_sha256']}")
            manifest = json.loads(((meta.get("anchor_dir") or meta["source"]) / "checkpoint.anchor.json").read_text(encoding="utf-8"))
            check(manifest["token_sha256"] == meta["token_sha256"] and manifest["gen_time"] == meta["gen_time"], f"dist {cid}: manifest token/gen_time mismatch")
            check(manifest["tsa_root_sha256"] == av.get("tsa_root_sha256"), f"dist {cid}: manifest root sha != matched root")
            check(any(r["sha256"] == manifest["tsa_root_sha256"] for r in av["pinned_roots"]), f"dist {cid}: pinned roots do not include manifest root")
            detail = stages["anchor"]["status_detail"]
            check("externally anchored" in detail and meta["tsa_cn"] in detail and meta["gen_time"] in detail and meta["token_sha256"][:16] in detail, f"dist {cid}: anchor status_detail incomplete: {detail}")
            check(all(c["status"] == "pass" for c in stages["anchor"]["checks"]) and any(c["id"] == "anchor_signature" for c in stages["anchor"]["checks"]), f"dist {cid}: anchor stage checks not all pass")
            check("RFC 3161 anchor verified offline" in " ".join(b["case"]["caveats"]), f"dist {cid}: anchored caveat missing")
            check("externally anchored" in b["case"]["verdict"]["basis"], f"dist {cid}: verdict basis missing externally anchored")
            check("externally anchored" in html_text and meta["tsa_cn"] in html_text and meta["gen_time"] in html_text, f"dist {cid}: HTML missing anchor facts")
        else:
            check(stages["anchor"]["status"] == "not-run", f"dist {cid}: anchor stage should be NOT RUN, got {stages['anchor']['status']}")
            check(b["verification"]["anchor"]["present"] is False, f"dist {cid}: anchor block should be absent")
            check(any("No RFC 3161 external timestamp anchor" in c for c in b["case"]["caveats"]), f"dist {cid}: unanchored caveat missing")
        if meta.get("hardening"):
            check(stages["coverage"]["status"] == "pass" and stages["coverage"]["state"] == "RECORDED", f"dist {cid}: coverage stage should be RECORDED/pass")
            cov_checks = {c["id"]: c["status"] for c in stages["coverage"]["checks"]}
            check(cov_checks.get("coverage_ok") == "pass" and cov_checks.get("coverage_sha256") == "pass" and cov_checks.get("coverage_file") == "pass", f"dist {cid}: coverage checks {cov_checks}")
            check("every_byte_of_system_ram_including_zero_pages" in stages["coverage"]["status_detail"], f"dist {cid}: coverage detail {stages['coverage']['status_detail']}")
            cov_metrics = {m["label"]: m["value"] for m in stages["coverage"]["metrics"]}
            check(cov_metrics.get("System RAM") == 2143334400 and cov_metrics.get("Omitted nonzero") is False, f"dist {cid}: coverage metrics {cov_metrics}")
            cb = stages["cold-boot-proof"]
            check(cb["status"] == "pass" and cb["state"] == "RECORDED", f"dist {cid}: cold-boot stage {cb['state']}/{cb['status']}")
            cb_checks = {c["id"]: c["status"] for c in cb["checks"]}
            for k in ("yara_zero", "yara_x_zero", "pslist_zero", "marker_zero", "fresh_ram"):
                check(cb_checks.get(k) == "pass", f"dist {cid}: cold-boot check {k}={cb_checks.get(k)}")
            check("created_with_point=False" in cb["status_detail"], f"dist {cid}: cold-boot detail {cb['status_detail']}")
            iso = stages["isolation-probe"]
            check(iso["status"] == "pass" and "9/9" in iso["status_detail"], f"dist {cid}: isolation-probe {iso['status']} {iso['status_detail']}")
            fork_checks = {c["id"]: c["status"] for c in stages["fork-acquisition"]["checks"]}
            check(fork_checks.get("network_fresh") == "pass" and fork_checks.get("gateway") == "pass", f"dist {cid}: fork isolation checks {fork_checks}")
            ana_checks = {c["id"]: c["status"] for c in stages["analysis"]["checks"]}
            check(ana_checks.get("yara_x") == "pass", f"dist {cid}: analysis yara_x check {ana_checks.get('yara_x')}")
            tool_names = {t["name"] for t in b["case"]["tools"]}
            check("YARA-X" in tool_names and "twin-memcap" in tool_names, f"dist {cid}: tools {tool_names}")
            rem_checks = {c["id"]: c["status"] for c in stages["remediation"]["checks"]}
            check(rem_checks.get("cold_boot_proof") == "pass", f"dist {cid}: remediation cold_boot_proof {rem_checks.get('cold_boot_proof')}")
            check(any("Cold-boot proof twin created without --point" in c for c in b["case"]["caveats"]), f"dist {cid}: cold-boot caveat missing")
        if cid == "p0-1229215503-279870":
            check(stages["replay"]["status"] == "not-run", "p0 replay should be NOT RUN")
            check(stages["containment"]["status"] == "not-run", "p0 containment should be NOT RUN")
            check(stages["remediation"]["status"] == "not-run", "p0 remediation should be NOT RUN")
            check(stages["cold-boot-proof"]["status"] == "not-run", "p0 cold-boot should be NOT RUN")
            check(stages["coverage"]["status"] == "not-run", "p0 coverage should be NOT RUN")
            check(stages["analysis"]["status"] == "pass", "p0 analysis should be pass")
            check(stages["controls"]["status"] == "pass", "p0 controls should be pass")
            check(b["records"]["replay_not_run"] is True, "p0 records.replay_not_run should be true")
            check(b["records"]["request_response_total_recorded"] == "35427", "p0 total C2 lines should be 35427")
            check(b["case"]["verdict"]["overall"] == "pass", "p0 verdict should be pass")
            check(not any("No RFC 3161 external timestamp anchor" in c for c in b["case"]["caveats"]), "p0 anchored dist should not carry the unanchored caveat")
        if cid == "dvwa-beacon-1798592155":
            check(stages["replay"]["status"] == "pass", "inc-2 replay should be pass")
            check(stages["remediation"]["status"] == "pass", "inc-2 remediation should be pass")
            check(stages["cold-boot-proof"]["status"] == "not-run", "inc-2 cold-boot should be NOT RUN")
            check(stages["coverage"]["status"] == "not-run", "inc-2 coverage should be NOT RUN")
            check(stages["analysis"]["status"] == "pass", "inc-2 analysis should be pass")
            check(b["records"]["replay_not_run"] is False, "inc-2 records.replay_not_run should be false")
            check(any("warm reboot" in c.lower() for c in b["case"]["caveats"]), "inc-2 warm-reboot caveat missing")
        if cid == "dvwa-beacon-1798592588":
            check(stages["replay"]["status"] == "pass", "inc-3 replay should be pass")
            check(stages["cold-boot-proof"]["status"] == "not-run", "inc-3 cold-boot should be NOT RUN")
            check("--no-reboot-proof" in stages["cold-boot-proof"]["status_detail"], "inc-3 cold-boot detail should mention --no-reboot-proof")
            check(any("--no-reboot-proof" in c for c in b["case"]["caveats"]), "inc-3 --no-reboot-proof caveat missing")
        print(f"  {cid}: {py_res['state']} ({py_res['reason_code']}) entries={py_res['entries']} anchored={meta['anchored']}")

    # ------------------------------------------------------------------
    section("10b. --anchor-dir attaches external anchor files without modifying the case dir")
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as td:
        r = run([
            sys.executable, str(BUILD), "evidence/p0", "--out-dir", td,
            "--anchor-dir", "results/boxd/hardening/anchors/p0", "--quiet",
        ])
        check(r.returncode == 0, f"build with --anchor-dir failed: {r.stderr[:200]}")
        bpath = Path(td) / "p0-1229215503-279870.bundle.json"
        hpath = Path(td) / "case-p0-1229215503-279870.html"
        check(bpath.is_file() and hpath.is_file(), "--anchor-dir build outputs missing")
        if bpath.is_file():
            p0_pins = {"pubkey": (ROOT / "evidence" / "p0" / "case.pub").read_text(encoding="utf-8").strip(), "tsa_roots": repo_tsa_root_pems()}
            res = py_verify(bpath, p0_pins)
            jres = js_verify(bpath, p0_pins)
            check(res["state"] == "valid" and jres["state"] == "valid", f"--anchor-dir p0 state {res['state']}/{jres['state']}")
            b = json.loads(bpath.read_text(encoding="utf-8"))
            check(b["generator"]["source"].get("anchor_dir") == "results/boxd/hardening/anchors/p0", f"--anchor-dir source metadata: {b['generator']['source']}")
            check(b["verification"]["anchor"]["gen_time"] == "2026-12-30T07:42:56Z", "--anchor-dir p0 genTime mismatch")
            check(not schema_errors(b, schema), f"--anchor-dir bundle schema errors: {schema_errors(b, schema)[:3]}")
            htext = hpath.read_text(encoding="utf-8")
            check(not html_safety_errors(htext), "--anchor-dir HTML safety errors")
            check(html_pins(htext).get("pubkey") == p0_pins["pubkey"], "--anchor-dir HTML pins pubkey mismatch")
            check(not (ROOT / "evidence" / "p0" / "checkpoint.tsr").exists(), "--anchor-dir must not copy files into evidence/p0")
    print("  --anchor-dir: p0 + results/boxd/hardening/anchors/p0 -> valid; case dir untouched")

    section("11. fixtures / outputs hygiene")
    # ------------------------------------------------------------------
    for p in TEST_TSA.iterdir():
        check(p.suffix != ".key", f"private key committed in test-tsa: {p.name}")
    for name in ("clean", "unanchored", "hostile-XSS", "tail-truncated", "altered-entry", "wrong-key", "missing-artifact", "anchor-mismatch", "anchor-token-mismatch", "forged-key", "forged-tsa"):
        d = FIX / name
        check(not (d / "case.key").exists(), f"{name} fixture must not contain case.key")
        check(not any(d.glob("*.key")), f"{name} fixture contains *.key")
    check(not any((FIX / "clean").glob("*.key")), "clean fixture contains *.key")
    for out_dir in (DIST, OUT):
        for html_file in out_dir.rglob("*.html"):
            text = html_file.read_text(encoding="utf-8")
            check("BEGIN PRIVATE KEY" not in text, f"private key block in {html_file}")
            check("BEGIN RSA PRIVATE KEY" not in text, f"private key block in {html_file}")
            check("BEGIN PGP PRIVATE KEY BLOCK" not in text, f"PGP private key block in {html_file}")
        for json_file in out_dir.rglob("*.json"):
            if json_file.name == "checkpoint.anchor.json":
                continue
            text = json_file.read_text(encoding="utf-8")
            check("BEGIN PRIVATE KEY" not in text, f"private key block in {json_file}")
            check("BEGIN PGP PRIVATE KEY BLOCK" not in text, f"PGP private key block in {json_file}")
    check((FIX / "redaction-canary" / "case.key").read_text(encoding="utf-8").startswith("FAKE FIXTURE KEY FILE"), "canary case.key must be clearly fake")
    print("  no private keys in fixtures outputs; canary files are clearly fake")

    if not _OUT_ENV:
        shutil.rmtree(OUT, ignore_errors=True)
    print(f"\n{CHECKS - len(FAILURES)}/{CHECKS} checks passed")
    if FAILURES:
        print(f"{len(FAILURES)} FAILURES:")
        for f in FAILURES:
            print(" -", f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

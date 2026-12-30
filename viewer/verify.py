#!/usr/bin/env python3
"""Independent offline verifier for Virtax Twin case bundles (case-bundle-v1).

Python 3 standard library only: pure-Python RFC 8032 Ed25519 verification,
TCJ canonical JSON exactly as docs/ledger.md defines, RFC 6962-style Merkle
root + inclusion proofs, the ledger/checkpoint rules of docs/ledger.md, and an
offline RFC 3161 anchor check (DER TimeStampResp/TimeStampToken parse,
messageImprint == SHA-256(checkpoint_hash), manifest cross-check, and CMS
SignedData signature + certificate chain verification against a pinned TSA
root using pure-Python RSA PKCS#1 v1.5).

Trust anchors are out-of-band and required; nothing carried inside the bundle
is trusted as an anchor:
  - the pinned case public key must be supplied by the caller (--pubkey <hex|file>,
    e.g. case.pub); a bundle whose verification.pubkey.pinned differs from the
    pin is rejected as invalid/pubkey_pin_mismatch;
  - the pinned TSA root certificate(s) must be supplied by the caller
    (--tsa-root <pem>, repeatable, replacing any roots in the bundle); bundle
    embedded pinned_roots are only checked for consistency with the out-of-band
    pins and are never used as a trust store;
  - verification.result (the build-time result recorded by build.py) is
    ignored for verification decisions.

States:
  valid       ledger chain, entry signatures, checkpoint signature, Merkle
              root/tree size/inclusion and the RFC 3161 anchor (imprint,
              manifest, CMS signature chain to an out-of-band pinned TSA root)
              all verify.
  invalid     a verification rule failed; reason_code names the failure.
  incomplete  a required artifact is missing from the bundle.
  unanchored  the chain verifies but external anchoring is absent or its TSA
              signature could not be verified offline (never reported green).
  unknown     the bundle is malformed, has an unsupported schema version, or no
              out-of-band public-key pin was supplied (missing_pubkey_pin).

Exit codes (CLI): 0 valid, 1 invalid, 2 usage/IO error, 3 unanchored,
4 incomplete, 5 unknown.
"""

from __future__ import annotations

import argparse
import base64
import calendar
import hashlib
import hmac
import json
import re
import sys
from typing import Any

SCHEMA = "virtax-twin.case-bundle/v1"
SCHEMA_VERSION = 1
MAX_SAFE_INTEGER = 2**53 - 1
ZERO_HASH = "0" * 64

# ---------------------------------------------------------------------------
# Twin Canonical JSON (TCJ v1) -- byte-identical to src/canonical.rs
# ---------------------------------------------------------------------------


class CanonicalError(Exception):
    pass


def tcj_string(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def tcj(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) is int:
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalError("integer outside TCJ safe range")
        return str(value)
    if isinstance(value, float):
        raise CanonicalError("floating-point numbers are not allowed in TCJ")
    if isinstance(value, str):
        return tcj_string(value)
    if isinstance(value, list):
        return "[" + ",".join(tcj(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-8"))
        return "{" + ",".join(tcj_string(k) + ":" + tcj(v) for k, v in items) + "}"
    raise CanonicalError("unsupported JSON type")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return sha256(data).hex()


# ---------------------------------------------------------------------------
# Pure-Python Ed25519 verification (RFC 8032, strict)
# ---------------------------------------------------------------------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(D * y * y + 1)
    x = pow(xx % P, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if x % 2 != 0:
        x = P - x
    return x


_BY = (4 * _inv(5)) % P
_BX = _xrecover(_BY)
B = (_BX, _BY)


def _to_ext(pt: tuple[int, int]) -> tuple[int, int, int, int]:
    x, y = pt
    return (x, y, 1, (x * y) % P)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (2 * D * t1 * t2) % P
    d = (2 * z1 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _point_double(p1: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _t1 = p1
    a = (x1 * x1) % P
    b = (y1 * y1) % P
    c = (2 * z1 * z1) % P
    h = (a + b) % P
    e = (h - ((x1 + y1) * (x1 + y1))) % P
    g = (a - b) % P
    f = (c + g) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _scalarmult_ext(pt: tuple[int, int], e: int) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    addend = _to_ext(pt)
    while e > 0:
        if e & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        e >>= 1
    return result


def _point_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _decodepoint_strict(s: bytes) -> tuple[int, int]:
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= P:
        raise ValueError("non-canonical point encoding (y >= p)")
    sign = s[31] >> 7
    x = _xrecover(y)
    if x == 0 and sign == 1:
        raise ValueError("non-canonical zero x with sign bit set")
    if x & 1 != sign:
        x = P - x
    if (-x * x + y * y - 1 - D * x * x * y * y) % P != 0:
        raise ValueError("point is not on the curve")
    return (x, y)


def _is_identity(pt: tuple[int, int, int, int]) -> bool:
    return pt[0] % P == 0 and (pt[1] - pt[2]) % P == 0


def ed25519_verify_strict(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    try:
        r_pt = _decodepoint_strict(signature[:32])
        a_pt = _decodepoint_strict(pubkey)
    except ValueError:
        return False
    # verify_strict rejects small-order public keys / R values.
    if _is_identity(_scalarmult_ext(a_pt, 8)) or _is_identity(_scalarmult_ext(r_pt, 8)):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(
        hashlib.sha512(signature[:32] + pubkey + message).digest(), "little"
    ) % L
    lhs = _scalarmult_ext(B, s)
    rhs = _point_add(_to_ext(r_pt), _scalarmult_ext(a_pt, h))
    return _point_eq(lhs, rhs)


# ---------------------------------------------------------------------------
# Twin Merkle v1 (RFC 6962-style) -- docs/ledger.md section 5
# ---------------------------------------------------------------------------


def leaf_hash(entry_hash: bytes) -> bytes:
    return sha256(b"\x00" + entry_hash)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def merkle_root(entry_hashes: list[bytes]) -> bytes:
    n = len(entry_hashes)
    if n == 0:
        return sha256(b"")
    if n == 1:
        return leaf_hash(entry_hashes[0])
    k = _largest_power_of_two_less_than(n)
    return node_hash(merkle_root(entry_hashes[:k]), merkle_root(entry_hashes[k:]))


def inclusion_proof(entry_hashes: list[bytes], index: int) -> list[bytes]:
    n = len(entry_hashes)
    if n == 0 or index < 0 or index >= n:
        raise ValueError("index outside tree")

    def path(m: int, leaves: list[bytes]) -> list[bytes]:
        ln = len(leaves)
        if ln == 1:
            return []
        k = _largest_power_of_two_less_than(ln)
        if m < k:
            proof = path(m, leaves[:k])
            proof.append(merkle_root(leaves[k:]))
        else:
            proof = path(m - k, leaves[k:])
            proof.append(merkle_root(leaves[:k]))
        return proof

    return path(index, entry_hashes)


def verify_inclusion(
    entry_hash: bytes, index: int, tree_size: int, proof: list[bytes], root: bytes
) -> bool:
    if tree_size == 0 or index < 0 or index >= tree_size:
        return False
    fn_ = index
    sn = tree_size - 1
    r = leaf_hash(entry_hash)
    for p in proof:
        if sn == 0:
            return False
        if fn_ & 1 == 1 or fn_ == sn:
            r = node_hash(p, r)
            while fn_ & 1 == 0 and fn_ != 0:
                fn_ >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn_ >>= 1
        sn >>= 1
    return sn == 0 and r == root


# ---------------------------------------------------------------------------
# Ledger + checkpoint verification -- docs/ledger.md section 6
# ---------------------------------------------------------------------------

DOMAIN_PAYLOAD = b"virtax-twin:payload:v1\n"
DOMAIN_ENTRY = b"virtax-twin:entry:v1\n"
DOMAIN_SIG = b"virtax-twin:sig:v1\n"
DOMAIN_CHECKPOINT = b"virtax-twin:checkpoint:v1\n"
DOMAIN_CHECKPOINT_SIG = b"virtax-twin:checkpoint-sig:v1\n"
DOMAIN_KEY = b"virtax-twin:key:v1\n"

ENTRY_KEYS = {
    "v",
    "case",
    "seq",
    "prev",
    "time",
    "kind",
    "actor",
    "payload",
    "payload_hash",
    "entry_hash",
    "key",
    "sig",
}
CHECKPOINT_KEYS = {
    "v",
    "case",
    "tree_size",
    "head_seq",
    "head_hash",
    "root",
    "time",
    "checkpoint_hash",
    "sig",
}

HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")
TIME_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$")


class LedgerFailure(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        line: int | None = None,
        seq: int | None = None,
        check: str = "ledger_chain",
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.line = line
        self.seq = seq
        self.check = check


def valid_time(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    m = TIME_RE.match(value)
    if not m:
        return False
    _, month, day, hour, minute, second = (int(x) for x in m.groups())
    return 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 60


def key_fingerprint(pubkey_hex: str) -> str:
    return sha256(DOMAIN_KEY + bytes.fromhex(pubkey_hex)).hex()[:16]


def compute_payload_hash(payload: Any) -> str:
    return sha256_hex(DOMAIN_PAYLOAD + tcj(payload).encode("utf-8"))


def compute_entry_hash(entry: dict[str, Any]) -> str:
    body = {
        "v": entry["v"],
        "case": entry["case"],
        "seq": entry["seq"],
        "prev": entry["prev"],
        "time": entry["time"],
        "kind": entry["kind"],
        "actor": entry["actor"],
        "payload_hash": entry["payload_hash"],
    }
    return sha256_hex(DOMAIN_ENTRY + tcj(body).encode("utf-8"))


def compute_checkpoint_hash(cp: dict[str, Any]) -> str:
    body = {k: cp[k] for k in ("v", "case", "tree_size", "head_seq", "head_hash", "root", "time")}
    return sha256_hex(DOMAIN_CHECKPOINT + tcj(body).encode("utf-8"))


def verify_ledger_chain(
    ledger_text: str,
    pubkey_hex: str,
    checkpoint: dict[str, Any] | None,
    expected_case: str | None = None,
) -> dict[str, Any]:
    """Verify ledger + optional checkpoint. Returns a report; raises LedgerFailure."""
    if not isinstance(pubkey_hex, str) or not HEX64.match(pubkey_hex):
        raise LedgerFailure("invalid_pubkey", "pinned pubkey must be 64 lowercase hex characters", check="pubkey_present")
    pubkey = bytes.fromhex(pubkey_hex)
    if not ledger_text:
        raise LedgerFailure("empty_ledger", "ledger has no entries", check="ledger_present")
    lines = ledger_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise LedgerFailure("empty_ledger", "ledger has no entries", check="ledger_present")

    expected_prev = ZERO_HASH
    ledger_case: str | None = None
    entry_hashes: list[bytes] = []
    entries_meta: list[dict[str, Any]] = []
    entry_sig_ok = 0

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if line == "":
            raise LedgerFailure("empty_line", f"empty line at line {line_no}", line=line_no, check="ledger_parse")
        try:
            entry = json.loads(
                line,
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"invalid constant {c}")),
            )
        except Exception as exc:  # noqa: BLE001
            raise LedgerFailure("invalid_json", f"invalid JSON at line {line_no}: {exc}", line=line_no, check="ledger_parse")
        if not isinstance(entry, dict) or set(entry.keys()) != ENTRY_KEYS:
            raise LedgerFailure(
                "invalid_json",
                f"schema mismatch at line {line_no}: missing or unknown fields",
                line=line_no,
                check="ledger_parse",
            )
        if type(entry["v"]) is not int or entry["v"] != 1:
            raise LedgerFailure("unsupported_version", f"unsupported entry version {entry['v']!r}", line=line_no, check="ledger_parse")
        if type(entry["seq"]) is not int:
            raise LedgerFailure("invalid_json", f"seq is not an integer at line {line_no}", line=line_no, check="ledger_parse")
        seq = entry["seq"]
        if seq != idx:
            raise LedgerFailure(
                "seq_mismatch",
                f"seq mismatch at line {line_no}: expected seq {idx}, found seq {seq} (entry reordered, removed, duplicated, or inserted)",
                line=line_no,
                seq=seq,
                check="ledger_chain",
            )
        if entry["prev"] != expected_prev:
            raise LedgerFailure(
                "prev_mismatch",
                f"prev hash mismatch at line {line_no} seq {seq}: expected {expected_prev}, found {entry['prev']}",
                line=line_no,
                seq=seq,
                check="ledger_chain",
            )
        try:
            payload_hash = compute_payload_hash(entry["payload"])
        except CanonicalError as exc:
            raise LedgerFailure(
                "payload_not_canonical",
                f"payload cannot be canonicalized: {exc}",
                line=line_no,
                seq=seq,
                check="payload_canonical",
            )
        if payload_hash != entry["payload_hash"]:
            raise LedgerFailure(
                "payload_hash_mismatch",
                f"payload was modified after sealing (recomputed {payload_hash} != recorded {entry['payload_hash']})",
                line=line_no,
                seq=seq,
                check="payload_hash",
            )
        try:
            entry_hash = compute_entry_hash(entry)
        except CanonicalError as exc:
            raise LedgerFailure(
                "entry_not_canonical",
                f"entry body cannot be canonicalized: {exc}",
                line=line_no,
                seq=seq,
                check="entry_hash",
            )
        if entry_hash != entry["entry_hash"]:
            raise LedgerFailure(
                "entry_hash_mismatch",
                f"entry body was modified after sealing (recomputed {entry_hash} != recorded {entry['entry_hash']})",
                line=line_no,
                seq=seq,
                check="entry_hash",
            )
        if entry["key"] != pubkey_hex:
            raise LedgerFailure(
                "key_mismatch",
                f"entry is signed with key {entry['key']}, pinned key is {pubkey_hex}",
                line=line_no,
                seq=seq,
                check="entry_key",
            )
        if not HEX128.match(entry["sig"]):
            raise LedgerFailure("signature_invalid", "signature encoding invalid", line=line_no, seq=seq, check="entry_signature")
        if not HEX64.match(entry["entry_hash"]):
            raise LedgerFailure("entry_hash_mismatch", "entry_hash encoding invalid", line=line_no, seq=seq, check="entry_hash")
        msg = DOMAIN_SIG + bytes.fromhex(entry["entry_hash"])
        if not ed25519_verify_strict(pubkey, msg, bytes.fromhex(entry["sig"])):
            raise LedgerFailure(
                "signature_invalid",
                "Ed25519 signature invalid under pinned key",
                line=line_no,
                seq=seq,
                check="entry_signature",
            )
        if not valid_time(entry["time"]):
            raise LedgerFailure("invalid_time", f"invalid timestamp {entry['time']!r}", line=line_no, seq=seq, check="ledger_parse")
        for field in ("kind", "actor", "case"):
            if not isinstance(entry[field], str) or entry[field] == "":
                raise LedgerFailure(
                    "invalid_field",
                    f"{field} must be a non-empty string",
                    line=line_no,
                    seq=seq,
                    check="ledger_parse",
                )
        if ledger_case is None:
            ledger_case = entry["case"]
            if expected_case is not None and ledger_case != expected_case:
                raise LedgerFailure(
                    "case_mismatch",
                    f"case mismatch: expected {expected_case!r}, found {ledger_case!r}",
                    line=line_no,
                    seq=seq,
                    check="ledger_chain",
                )
        elif entry["case"] != ledger_case:
            raise LedgerFailure(
                "case_mismatch",
                f"case changed mid-ledger: expected {ledger_case!r}, found {entry['case']!r}",
                line=line_no,
                seq=seq,
                check="ledger_chain",
            )
        expected_prev = entry["entry_hash"]
        entry_hashes.append(bytes.fromhex(entry["entry_hash"]))
        entry_sig_ok += 1
        entries_meta.append({"seq": seq, "kind": entry["kind"], "time": entry["time"], "entry_hash": entry["entry_hash"]})

    root_hex = merkle_root(entry_hashes).hex()
    result: dict[str, Any] = {
        "ok": True,
        "entries": len(entry_hashes),
        "case": ledger_case,
        "head_hash": entry_hashes[-1].hex(),
        "head_seq": len(entry_hashes) - 1,
        "merkle_root": root_hex,
        "entry_hashes": entry_hashes,
        "entries_meta": entries_meta,
        "entry_signatures_ok": entry_sig_ok,
        "anchored": checkpoint is not None,
        "checkpoint": None,
    }

    if checkpoint is not None:
        if not isinstance(checkpoint, dict) or set(checkpoint.keys()) != CHECKPOINT_KEYS:
            raise LedgerFailure(
                "checkpoint_invalid",
                "checkpoint schema mismatch: missing or unknown fields",
                check="checkpoint_schema",
            )
        cp = checkpoint
        if type(cp["v"]) is not int or cp["v"] != 1:
            raise LedgerFailure(
                "checkpoint_unsupported_version",
                f"unsupported checkpoint version {cp['v']!r}",
                check="checkpoint_schema",
            )
        try:
            expected_cp_hash = compute_checkpoint_hash(cp)
        except CanonicalError as exc:
            raise LedgerFailure("checkpoint_invalid", f"checkpoint body cannot be canonicalized: {exc}", check="checkpoint_schema")
        if not isinstance(cp["checkpoint_hash"], str) or not HEX64.match(cp["checkpoint_hash"]):
            raise LedgerFailure("checkpoint_invalid", "checkpoint hex encoding invalid", check="checkpoint_schema")
        if expected_cp_hash != cp["checkpoint_hash"]:
            raise LedgerFailure(
                "checkpoint_hash_mismatch",
                "checkpoint body was modified after signing (checkpoint_hash mismatch)",
                check="checkpoint_hash",
            )
        if not isinstance(cp["sig"], str) or not HEX128.match(cp["sig"]):
            raise LedgerFailure("checkpoint_invalid", "checkpoint hex encoding invalid", check="checkpoint_schema")
        msg = DOMAIN_CHECKPOINT_SIG + bytes.fromhex(cp["checkpoint_hash"])
        if not ed25519_verify_strict(pubkey, msg, bytes.fromhex(cp["sig"])):
            raise LedgerFailure(
                "checkpoint_signature_invalid",
                "checkpoint signature invalid under pinned key",
                check="checkpoint_signature",
            )
        if type(cp["tree_size"]) is not int or cp["tree_size"] == 0:
            raise LedgerFailure("checkpoint_invalid", "checkpoint commits to 0 entries", check="checkpoint_tree")
        if type(cp["head_seq"]) is not int or cp["head_seq"] != cp["tree_size"] - 1:
            raise LedgerFailure("checkpoint_invalid", "checkpoint head_seq != tree_size - 1", check="checkpoint_tree")
        if not valid_time(cp["time"]):
            raise LedgerFailure("checkpoint_invalid", "checkpoint timestamp invalid", check="checkpoint_tree")
        if not isinstance(cp["root"], str) or not HEX64.match(cp["root"]) or not isinstance(cp["head_hash"], str) or not HEX64.match(cp["head_hash"]):
            raise LedgerFailure("checkpoint_invalid", "checkpoint root/head_hash encoding invalid", check="checkpoint_tree")
        n = len(entry_hashes)
        t = cp["tree_size"]
        if n < t:
            last_seq = "none" if n == 0 else str(n - 1)
            raise LedgerFailure(
                "tail_truncation",
                f"tail truncation: ledger has {n} entries (last seq {last_seq}), checkpoint commits to {t} entries (missing seq {n}..{t - 1})",
                seq=n,
                check="tail_truncation",
            )
        if n > t:
            raise LedgerFailure(
                "ledger_longer_than_checkpoint",
                f"ledger has {n} entries, checkpoint commits to {t} entries; entries seq {t}..{n - 1} are not covered by the checkpoint",
                seq=t,
                check="tail_truncation",
            )
        if cp["case"] != ledger_case:
            raise LedgerFailure(
                "checkpoint_case_mismatch",
                f"checkpoint is for case {cp['case']!r}, ledger is case {ledger_case!r}",
                check="checkpoint_tree",
            )
        actual_head = entry_hashes[t - 1].hex()
        if cp["head_hash"] != actual_head:
            raise LedgerFailure(
                "history_rewritten",
                f"checkpoint head_hash mismatch: checkpoint commits to head {cp['head_hash']} at seq {cp['head_seq']}, ledger head is {actual_head}",
                seq=cp["head_seq"],
                check="checkpoint_tree",
            )
        recomputed_root = merkle_root(entry_hashes[:t]).hex()
        if recomputed_root != cp["root"]:
            raise LedgerFailure(
                "merkle_root_mismatch",
                f"checkpoint Merkle root mismatch: recomputed {recomputed_root} != checkpoint {cp['root']}",
                seq=cp["head_seq"],
                check="merkle_root",
            )
        # RFC 6962 inclusion proofs for every committed entry against the checkpoint root.
        root_bytes = bytes.fromhex(cp["root"])
        for i in range(t):
            proof = inclusion_proof(entry_hashes[:t], i)
            if not verify_inclusion(entry_hashes[i], i, t, proof, root_bytes):
                raise LedgerFailure(
                    "merkle_inclusion_failed",
                    f"RFC 6962 inclusion proof failed for seq {i}",
                    seq=i,
                    check="merkle_inclusion",
                )
        result["checkpoint"] = {
            "tree_size": t,
            "head_seq": cp["head_seq"],
            "head_hash": cp["head_hash"],
            "root": cp["root"],
            "time": cp["time"],
            "checkpoint_hash": cp["checkpoint_hash"],
            "case": cp["case"],
        }
        result["merkle_root"] = recomputed_root
    return result


# ---------------------------------------------------------------------------
# Minimal DER / ASN.1 parser for RFC 3161 TimeStampResp + CMS SignedData
# ---------------------------------------------------------------------------


class DerError(Exception):
    pass


class AnchorFailure(Exception):
    def __init__(self, code: str, message: str, check: str = "anchor_parse"):
        super().__init__(message)
        self.code = code
        self.message = message
        self.check = check


def der_read(data: bytes, off: int = 0) -> tuple[int, bytes, int, bytes]:
    if off < 0 or off >= len(data):
        raise DerError("truncated DER header")
    start = off
    tag = data[off]
    off += 1
    if tag & 0x1F == 0x1F:
        raise DerError("high-tag-number form unsupported")
    if off >= len(data):
        raise DerError("truncated DER length")
    first = data[off]
    off += 1
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4:
            raise DerError("unsupported DER length")
        if off + n > len(data):
            raise DerError("truncated DER length bytes")
        length = int.from_bytes(data[off : off + n], "big")
        off += n
    else:
        length = first
    end = off + length
    if end > len(data):
        raise DerError("truncated DER value")
    return tag, data[off:end], end, data[start:end]


def der_children(value: bytes) -> list[tuple[int, bytes, int, bytes]]:
    out = []
    off = 0
    while off < len(value):
        item = der_read(value, off)
        out.append(item)
        off = item[2]
    return out


def der_int(value: bytes) -> int:
    if not value:
        raise DerError("empty INTEGER")
    return int.from_bytes(value, "big", signed=True)


def der_oid(value: bytes) -> str:
    if not value:
        raise DerError("empty OID")
    first = value[0]
    if first < 40:
        parts = [0, first]
    elif first < 80:
        parts = [1, first - 40]
    else:
        parts = [2, first - 80]
    val = 0
    started = False
    for b in value[1:]:
        val = (val << 7) | (b & 0x7F)
        started = True
        if not (b & 0x80):
            parts.append(val)
            val = 0
            started = False
    if started:
        raise DerError("truncated OID")
    return ".".join(str(p) for p in parts)


def der_bitstring(value: bytes) -> tuple[int, bytes]:
    if not value:
        raise DerError("empty BIT STRING")
    unused = value[0]
    if unused > 7:
        raise DerError("invalid BIT STRING unused bits")
    return unused, value[1:]


def der_string(value: bytes) -> str:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value.decode("latin-1")


def parse_der_time(tag: int, value: bytes) -> int:
    s = value.decode("ascii", errors="strict")
    if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        if len(s) != 13 or not s.endswith("Z"):
            raise DerError(f"unsupported UTCTime {s!r}")
        yy = int(s[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        rest = s[2:]
    elif tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSS[.f]Z
        if not s.endswith("Z") or len(s) < 15:
            raise DerError(f"unsupported GeneralizedTime {s!r}")
        year = int(s[0:4])
        rest = s[4:-1]
        if "." in rest:
            rest = rest.split(".", 1)[0]
        if len(rest) != 10:
            raise DerError(f"unsupported GeneralizedTime {s!r}")
    else:
        raise DerError(f"not a DER time tag 0x{tag:02x}")
    month = int(rest[0:2])
    day = int(rest[2:4])
    hour = int(rest[4:6])
    minute = int(rest[6:8])
    second = int(rest[8:10])
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second <= 60):
        raise DerError(f"invalid time value {s!r}")
    return int(calendar.timegm((year, month, day, hour, minute, min(second, 59), 0, 0, 0)))


def parse_generalized_time(value: bytes) -> tuple[str, int]:
    unix = parse_der_time(0x18, value)
    t = calendar.timegm  # noqa: F841
    import time as _time

    tm = _time.gmtime(unix)
    return _time.strftime("%Y-%m-%dT%H:%M:%SZ", tm), unix


HASH_OIDS = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "1.3.14.3.2.26": "sha1",
}
HASH_FUNCS = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512, "sha1": hashlib.sha1}
RSA_SIG_OIDS = {
    "1.2.840.113549.1.1.1": None,  # rsaEncryption, hash from digestAlgorithm
    "1.2.840.113549.1.1.5": "sha1",
    "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384",
    "1.2.840.113549.1.1.13": "sha512",
}
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
SIG_ALG_INFO = {
    "1.2.840.113549.1.1.1": ("rsa", None),
    "1.2.840.113549.1.1.5": ("rsa", "sha1"),
    "1.2.840.113549.1.1.11": ("rsa", "sha256"),
    "1.2.840.113549.1.1.12": ("rsa", "sha384"),
    "1.2.840.113549.1.1.13": ("rsa", "sha512"),
    "1.2.840.10045.4.1": ("ecdsa", "sha1"),
    "1.2.840.10045.4.3.2": ("ecdsa", "sha256"),
    "1.2.840.10045.4.3.3": ("ecdsa", "sha384"),
    "1.2.840.10045.4.3.4": ("ecdsa", "sha512"),
}
EC_CURVES = {
    "1.2.840.10045.3.1.7": {
        "name": "P-256",
        "size": 32,
        "p": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "b": 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        "n": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "gx": 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        "gy": 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    },
    "1.3.132.0.34": {
        "name": "P-384",
        "size": 48,
        "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        "b": 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        "gx": 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        "gy": 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    },
}
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_EKU = "2.5.29.37"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_SUBJECT_KEY_ID = "2.5.29.14"
OID_CN = "2.5.4.3"
OID_KP_TIMESTAMPING = "1.3.6.1.5.5.7.3.8"


def parse_alg(value: bytes) -> tuple[str, bytes | None]:
    kids = der_children(value)
    if not kids or kids[0][0] != 0x06:
        raise DerError("AlgorithmIdentifier without OID")
    oid = der_oid(kids[0][1])
    params = kids[1][3] if len(kids) > 1 else None
    return oid, params


def _hash_name(oid: str) -> str:
    name = HASH_OIDS.get(oid)
    if not name:
        raise AnchorFailure("anchor_unsupported", f"unsupported hash algorithm OID {oid}", check="anchor_signature")
    return name


def _digest(name: str, data: bytes) -> bytes:
    return HASH_FUNCS[name](data).digest()


def parse_name_cn(name_der: bytes) -> str | None:
    tag, value, _, _ = der_read(name_der, 0)
    if tag != 0x30:
        return None
    for rdn in der_children(value):
        for atv in der_children(rdn[1]):
            kids = der_children(atv[1])
            if len(kids) >= 2 and der_oid(kids[0][1]) == OID_CN:
                return der_string(kids[1][1])
    return None


def parse_certificate(der: bytes) -> dict[str, Any]:
    tag, value, end, _ = der_read(der, 0)
    if tag != 0x30 or end != len(der):
        raise DerError("certificate is not a single SEQUENCE")
    kids = der_children(value)
    if len(kids) < 3:
        raise DerError("certificate too short")
    tbs = kids[0]
    sig_alg_oid, _ = parse_alg(kids[1][1])
    unused, sig_bytes = der_bitstring(kids[2][1])
    if unused != 0:
        raise DerError("certificate signature BIT STRING has unused bits")
    tk = der_children(tbs[1])
    i = 0
    version = 1
    if tk and tk[0][0] == 0xA0:
        inner = der_read(tk[0][1], 0)
        version = der_int(inner[1])
        i = 1
    if len(tk) < i + 6:
        raise DerError("TBSCertificate too short")
    serial = der_int(tk[i][1])
    i += 1
    tbs_sig_alg_oid, _ = parse_alg(tk[i][1])
    i += 1
    issuer_full = tk[i][3]
    i += 1
    validity_kids = der_children(tk[i][1])
    i += 1
    not_before = parse_der_time(validity_kids[0][0], validity_kids[0][1])
    not_after = parse_der_time(validity_kids[1][0], validity_kids[1][1])
    subject_full = tk[i][3]
    i += 1
    spki = tk[i][1]
    i += 1
    exts: dict[str, tuple[bool, bytes]] = {}
    for extra in tk[i:]:
        if extra[0] == 0xA3:
            seq = der_read(extra[1], 0)
            for ext in der_children(seq[1]):
                ek = der_children(ext[1])
                if len(ek) < 2 or ek[0][0] != 0x06:
                    raise DerError("bad Extension")
                oid = der_oid(ek[0][1])
                critical = False
                vidx = 1
                if ek[1][0] == 0x01:
                    critical = ek[1][1] != b"\x00"
                    vidx = 2
                if len(ek) <= vidx or ek[vidx][0] != 0x04:
                    raise DerError("bad Extension value")
                exts[oid] = (critical, ek[vidx][1])
    # SPKI
    sk = der_children(spki)
    if len(sk) < 2 or sk[0][0] != 0x30 or sk[1][0] != 0x03:
        raise DerError("bad SubjectPublicKeyInfo")
    spki_alg_oid, spki_params = parse_alg(sk[0][1])
    _, pubkey_bits = der_bitstring(sk[1][1])
    spki_params_oid = None
    if spki_params:
        try:
            ptag, pval, pend, _ = der_read(spki_params, 0)
            if ptag == 0x06 and pend == len(spki_params):
                spki_params_oid = der_oid(pval)
        except DerError:
            spki_params_oid = None
    rsa = None
    if spki_alg_oid == OID_RSA_ENCRYPTION:
        rtag, rval, _, _ = der_read(pubkey_bits, 0)
        if rtag != 0x30:
            raise DerError("RSAPublicKey is not a SEQUENCE")
        rk = der_children(rval)
        rsa = (der_int(rk[0][1]), der_int(rk[1][1]))
    ec = (spki_params_oid, pubkey_bits) if spki_alg_oid == OID_EC_PUBLIC_KEY and spki_params_oid else None
    return {
        "der": der,
        "tbs_full": tbs[3],
        "issuer_full": issuer_full,
        "subject_full": subject_full,
        "serial": serial,
        "version": version,
        "sig_alg_oid": sig_alg_oid,
        "signature": sig_bytes,
        "not_before": not_before,
        "not_after": not_after,
        "spki_alg_oid": spki_alg_oid,
        "spki_params_oid": spki_params_oid,
        "spki_bits": pubkey_bits,
        "rsa": rsa,
        "ec": ec,
        "exts": exts,
        "subject_cn": parse_name_cn(subject_full),
        "sha256": sha256_hex(der),
    }


def rsa_pkcs1_v15_verify(n: int, e: int, signature: bytes, digest_name: str, digest: bytes) -> bool:
    if n <= 0 or e <= 0:
        return False
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    m = pow(s, e, n)
    em = m.to_bytes(k, "big")
    if len(em) < 11 or em[0] != 0x00 or em[1] != 0x01:
        return False
    sep = em.find(b"\x00", 2)
    if sep < 10:
        return False
    if any(b != 0xFF for b in em[2:sep]):
        return False
    try:
        tag, val, end, _ = der_read(em, sep + 1)
        if tag != 0x30 or end != len(em):
            return False
        kids = der_children(val)
        if len(kids) != 2 or kids[0][0] != 0x30 or kids[1][0] != 0x04:
            return False
        alg_oid, _ = parse_alg(kids[0][1])
        if HASH_OIDS.get(alg_oid) != digest_name:
            return False
        return hmac.compare_digest(kids[1][1], digest)
    except (DerError, AnchorFailure):
        return False


def ecdsa_verify(curve_oid: str, pub_bits: bytes, hash_name: str, digest: bytes, sig_der: bytes) -> bool:
    curve = EC_CURVES.get(curve_oid)
    if curve is None:
        raise AnchorFailure("anchor_unsupported", f"unsupported EC curve {curve_oid}", check="anchor_signature")
    p = curve["p"]
    a = p - 3
    b = curve["b"]
    n = curve["n"]
    size = curve["size"]
    if len(pub_bits) != 1 + 2 * size or pub_bits[0] != 0x04:
        return False
    qx = int.from_bytes(pub_bits[1 : 1 + size], "big")
    qy = int.from_bytes(pub_bits[1 + size :], "big")
    if (qy * qy - (qx * qx * qx + a * qx + b)) % p != 0:
        return False
    try:
        tag, val, end, _ = der_read(sig_der, 0)
        if tag != 0x30:
            return False
        kids = der_children(val)
        if len(kids) != 2:
            return False
        r = der_int(kids[0][1])
        sg = der_int(kids[1][1])
    except DerError:
        return False
    if not (1 <= r < n and 1 <= sg < n):
        return False

    def inv(x: int) -> int:
        return pow(x, p - 2, p)

    def add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if p1 == p2:
            lam = ((3 * x1 * x1 + a) * inv(2 * y1)) % p
        else:
            lam = ((y2 - y1) * inv(x2 - x1)) % p
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    def mul(pt: tuple[int, int], e: int) -> tuple[int, int] | None:
        res = None
        addend: tuple[int, int] | None = pt
        while e > 0:
            if e & 1:
                res = add(res, addend)
            addend = add(addend, addend)
            e >>= 1
        return res

    z = int.from_bytes(digest[:size], "big")
    w = pow(sg, n - 2, n)
    u1 = (z * w) % n
    u2 = (r * w) % n
    pt = add(mul((curve["gx"], curve["gy"]), u1), mul((qx, qy), u2))
    if pt is None:
        return False
    return pt[0] % n == r


def verify_signature_with_key(
    key_cert: dict[str, Any],
    sig_alg_oid: str,
    signature: bytes,
    fallback_hash: str | None,
    digest_fn,
) -> bool:
    info = SIG_ALG_INFO.get(sig_alg_oid)
    if info is None:
        raise AnchorFailure("anchor_unsupported", f"unsupported signature algorithm {sig_alg_oid}", check="anchor_signature")
    kind, hash_name = info
    if hash_name is None:
        hash_name = fallback_hash
    if hash_name is None or hash_name not in HASH_FUNCS:
        raise AnchorFailure("anchor_unsupported", f"unsupported signature hash for {sig_alg_oid}", check="anchor_signature")
    digest = digest_fn(hash_name)
    if kind == "rsa":
        if key_cert.get("rsa") is None:
            return False
        n, e = key_cert["rsa"]
        return rsa_pkcs1_v15_verify(n, e, signature, hash_name, digest)
    if kind == "ecdsa":
        ec = key_cert.get("ec")
        if ec is None:
            return False
        return ecdsa_verify(ec[0], ec[1], hash_name, digest, signature)
    return False


def verify_cert_signature(cert: dict[str, Any], issuer: dict[str, Any]) -> bool:
    if cert["issuer_full"] != issuer["subject_full"]:
        return False
    fallback_hash = None
    sig_oid = cert["sig_alg_oid"]
    if sig_oid == OID_RSA_ENCRYPTION or sig_oid not in SIG_ALG_INFO:
        tbs_kids = der_children(der_read(cert["tbs_full"], 0)[1])
        idx = 1 if tbs_kids and tbs_kids[0][0] == 0xA0 else 0
        tbs_sig_oid, _ = parse_alg(tbs_kids[idx + 1][1])
        if sig_oid == OID_RSA_ENCRYPTION:
            sig_oid = tbs_sig_oid
        else:
            sig_oid = tbs_sig_oid
    return verify_signature_with_key(issuer, sig_oid, cert["signature"], fallback_hash, lambda h: _digest(h, cert["tbs_full"]))


def cert_has_eku_timestamping(cert: dict[str, Any]) -> bool:
    ext = cert["exts"].get(OID_EKU)
    if not ext:
        return False
    try:
        seq = der_read(ext[1], 0)
        if seq[0] != 0x30:
            return False
        for oid_tlv in der_children(seq[1]):
            if oid_tlv[0] == 0x06 and der_oid(oid_tlv[1]) == OID_KP_TIMESTAMPING:
                return True
    except DerError:
        return False
    return False


def cert_is_ca(cert: dict[str, Any]) -> bool:
    ext = cert["exts"].get(OID_BASIC_CONSTRAINTS)
    if not ext:
        return False
    try:
        seq = der_read(ext[1], 0)
        if seq[0] != 0x30:
            return False
        kids = der_children(seq[1])
        if not kids:
            return False
        if kids[0][0] == 0x01:
            return kids[0][1] != b"\x00"
        return False
    except DerError:
        return False


def cert_ski(cert: dict[str, Any]) -> bytes | None:
    ext = cert["exts"].get(OID_SUBJECT_KEY_ID)
    if not ext:
        return None
    try:
        tag, val, _, _ = der_read(ext[1], 0)
        return val if tag == 0x04 else None
    except DerError:
        return None


def parse_tsr(tsr: bytes) -> dict[str, Any]:
    """Parse an RFC 3161 TimeStampResp (DER). Raises AnchorFailure/AnchorFailure."""
    if not tsr or len(tsr) < 16:
        raise AnchorFailure("anchor_invalid", "timestamp response is empty or too short", check="anchor_parse")
    try:
        tag, val, end, _ = der_read(tsr, 0)
        if tag != 0x30 or end != len(tsr):
            raise AnchorFailure("anchor_invalid", "TimeStampResp is not a single DER SEQUENCE", check="anchor_parse")
        kids = der_children(val)
        if len(kids) < 1 or kids[0][0] != 0x30:
            raise AnchorFailure("anchor_invalid", "TimeStampResp has no PKIStatusInfo", check="anchor_parse")
        status_kids = der_children(kids[0][1])
        if not status_kids or status_kids[0][0] != 0x02:
            raise AnchorFailure("anchor_invalid", "PKIStatusInfo has no status", check="anchor_parse")
        status = der_int(status_kids[0][1])
        if status not in (0, 1):
            raise AnchorFailure("anchor_invalid", f"TSA response status is {status} (not Granted)", check="anchor_parse")
        if len(kids) < 2 or kids[1][0] != 0x30:
            raise AnchorFailure("anchor_invalid", "TSA response has no timeStampToken", check="anchor_parse")
        ci_kids = der_children(kids[1][1])
        if len(ci_kids) < 2 or der_oid(ci_kids[0][1]) != OID_SIGNED_DATA:
            raise AnchorFailure("anchor_invalid", "timeStampToken is not CMS SignedData", check="anchor_parse")
        sd = der_read(ci_kids[1][1], 0)
        if sd[0] != 0x30:
            raise AnchorFailure("anchor_invalid", "SignedData is not a SEQUENCE", check="anchor_parse")
        sd_kids = der_children(sd[1])
        if len(sd_kids) < 4:
            raise AnchorFailure("anchor_invalid", "SignedData too short", check="anchor_parse")
        encap_kids = der_children(sd_kids[2][1])
        if len(encap_kids) < 2 or der_oid(encap_kids[0][1]) != OID_TST_INFO:
            raise AnchorFailure("anchor_invalid", "SignedData eContentType is not id-ct-TSTInfo", check="anchor_parse")
        ec = der_read(encap_kids[1][1], 0)
        if ec[0] != 0x04:
            raise AnchorFailure("anchor_invalid", "TSTInfo eContent is not an OCTET STRING", check="anchor_parse")
        tst_info_bytes = ec[1]
        # TSTInfo
        ti = der_read(tst_info_bytes, 0)
        if ti[0] != 0x30:
            raise AnchorFailure("anchor_invalid", "TSTInfo is not a SEQUENCE", check="anchor_parse")
        tk = der_children(ti[1])
        if len(tk) < 5:
            raise AnchorFailure("anchor_invalid", "TSTInfo too short", check="anchor_parse")
        tst_version = der_int(tk[0][1])
        policy_oid = der_oid(tk[1][1])
        mi_kids = der_children(tk[2][1])
        if len(mi_kids) < 2:
            raise AnchorFailure("anchor_invalid", "TSTInfo messageImprint malformed", check="anchor_parse")
        imprint_alg_oid, _ = parse_alg(mi_kids[0][1])
        imprint_alg = HASH_OIDS.get(imprint_alg_oid, imprint_alg_oid)
        imprint_hex = mi_kids[1][1].hex()
        serial = der_int(tk[3][1])
        gen_time, gen_time_unix = parse_generalized_time(tk[4][1])
        # certificates + signerInfos
        certs: list[dict[str, Any]] = []
        signer_infos_tlv = None
        for item in sd_kids[3:]:
            if item[0] == 0xA0:
                off = 0
                while off < len(item[1]):
                    ctag, cval, off, cfull = der_read(item[1], off)
                    if ctag != 0x30:
                        raise AnchorFailure("anchor_invalid", "non-SEQUENCE certificate in SignedData", check="anchor_parse")
                    certs.append(parse_certificate(cfull))
            elif item[0] == 0x31:
                signer_infos_tlv = item
        if signer_infos_tlv is None:
            raise AnchorFailure("anchor_invalid", "SignedData has no signerInfos", check="anchor_parse")
        si_list = der_children(signer_infos_tlv[1])
        if not si_list:
            raise AnchorFailure("anchor_invalid", "SignedData signerInfos is empty", check="anchor_parse")
        si = der_children(si_list[0][1])
        if len(si) < 5:
            raise AnchorFailure("anchor_invalid", "SignerInfo too short", check="anchor_parse")
        si_version = der_int(si[0][1])
        sid_tlv = si[1]
        sid: dict[str, Any]
        if sid_tlv[0] == 0x30:
            sk = der_children(sid_tlv[1])
            if len(sk) < 2:
                raise AnchorFailure("anchor_invalid", "IssuerAndSerialNumber malformed", check="anchor_parse")
            sid = {"type": "issuer_serial", "issuer_full": sk[0][3], "serial": der_int(sk[1][1])}
        elif sid_tlv[0] == 0x80:
            sid = {"type": "ski", "ski": sid_tlv[1]}
        else:
            raise AnchorFailure("anchor_invalid", "unsupported SignerIdentifier", check="anchor_parse")
        idx = 2
        digest_alg_oid, _ = parse_alg(si[idx][1])
        idx += 1
        signed_attrs = None
        if idx < len(si) and si[idx][0] == 0xA0:
            signed_attrs = si[idx]
            idx += 1
        if idx + 1 >= len(si):
            raise AnchorFailure("anchor_invalid", "SignerInfo missing signature fields", check="anchor_parse")
        sig_alg_oid, _ = parse_alg(si[idx][1])
        idx += 1
        if si[idx][0] != 0x04:
            raise AnchorFailure("anchor_invalid", "SignerInfo signature is not an OCTET STRING", check="anchor_parse")
        signature = si[idx][1]
    except DerError as exc:
        raise AnchorFailure("anchor_invalid", f"cannot parse RFC 3161 token ({exc})", check="anchor_parse")

    return {
        "status": status,
        "tst_version": tst_version,
        "policy_oid": policy_oid,
        "imprint_alg_oid": imprint_alg_oid,
        "imprint_alg": imprint_alg,
        "imprint_hex": imprint_hex,
        "serial": serial,
        "gen_time": gen_time,
        "gen_time_unix": gen_time_unix,
        "tst_info_bytes": tst_info_bytes,
        "certs": certs,
        "signer_info": {
            "version": si_version,
            "sid": sid,
            "digest_alg_oid": digest_alg_oid,
            "signed_attrs": signed_attrs,
            "sig_alg_oid": sig_alg_oid,
            "signature": signature,
        },
        "token_sha256": sha256_hex(tsr),
        "token_bytes": len(tsr),
    }


def verify_tsa_signature(parsed: dict[str, Any], pinned_roots: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify CMS SignedData signature + certificate chain to a pinned root.

    Raises AnchorFailure with code anchor_signature_invalid / anchor_chain_untrusted /
    anchor_time_invalid / anchor_unsupported. Returns {root_sha256, tsa_subject, cn}.
    """
    si = parsed["signer_info"]
    certs: list[dict[str, Any]] = parsed["certs"]
    gen_unix = parsed["gen_time_unix"]
    digest_alg = HASH_OIDS.get(si["digest_alg_oid"])
    if not digest_alg:
        raise AnchorFailure("anchor_unsupported", f"unsupported CMS digest algorithm {si['digest_alg_oid']}", check="anchor_signature")
    # Locate the signer certificate.
    signer = None
    for c in certs:
        sid = si["sid"]
        if sid["type"] == "issuer_serial":
            if c["issuer_full"] == sid["issuer_full"] and c["serial"] == sid["serial"]:
                signer = c
                break
        else:
            ski = cert_ski(c)
            if ski is not None and ski == sid["ski"]:
                signer = c
                break
    if signer is None:
        raise AnchorFailure("anchor_chain_untrusted", "TSA signer certificate not found in token", check="anchor_signature")
    # signedAttrs: messageDigest and contentType
    if si["signed_attrs"] is None:
        raise AnchorFailure("anchor_signature_invalid", "SignerInfo has no signedAttrs (RFC 3161 requires them)", check="anchor_signature")
    sa_full = si["signed_attrs"][3]
    sa_val = si["signed_attrs"][1]
    msg_digest_attr = None
    content_type_attr = None
    for attr in der_children(sa_val):
        ak = der_children(attr[1])
        if len(ak) < 2 or ak[0][0] != 0x06:
            raise AnchorFailure("anchor_signature_invalid", "malformed signed attribute", check="anchor_signature")
        oid = der_oid(ak[0][1])
        vals = der_children(ak[1][1])
        if not vals:
            continue
        if oid == OID_MESSAGE_DIGEST and vals[0][0] == 0x04:
            msg_digest_attr = vals[0][1]
        elif oid == OID_CONTENT_TYPE and vals[0][0] == 0x06:
            content_type_attr = der_oid(vals[0][1])
    if content_type_attr != OID_TST_INFO:
        raise AnchorFailure("anchor_signature_invalid", "signedAttrs contentType is not id-ct-TSTInfo", check="anchor_signature")
    expected_md = _digest(digest_alg, parsed["tst_info_bytes"])
    if msg_digest_attr is None or not hmac.compare_digest(msg_digest_attr, expected_md):
        raise AnchorFailure("anchor_signature_invalid", "signedAttrs messageDigest does not match TSTInfo", check="anchor_signature")
    # Signature over DER SET OF signedAttrs (re-tag 0xA0 -> 0x31).
    if sa_full[0] != 0xA0:
        raise AnchorFailure("anchor_signature_invalid", "signedAttrs tag is not [0] IMPLICIT", check="anchor_signature")
    signed_attrs_set = b"\x31" + sa_full[1:]
    try:
        sig_ok = verify_signature_with_key(
            signer,
            si["sig_alg_oid"],
            si["signature"],
            digest_alg,
            lambda h: _digest(h, signed_attrs_set),
        )
    except AnchorFailure as exc:
        raise AnchorFailure(exc.code, exc.message, check="anchor_signature")
    if not sig_ok:
        raise AnchorFailure("anchor_signature_invalid", "CMS signature over signedAttrs is invalid", check="anchor_signature")
    # Validity at genTime + EKU timeStamping
    if not (signer["not_before"] <= gen_unix <= signer["not_after"]):
        raise AnchorFailure("anchor_time_invalid", "TSA signer certificate is not valid at genTime", check="anchor_time")
    if not cert_has_eku_timestamping(signer):
        raise AnchorFailure("anchor_chain_untrusted", "TSA signer certificate lacks the timeStamping extended key usage", check="anchor_signature")
    # Chain to a pinned root (backtracking; pinned roots are preferred issuers).
    pinned_by_sha = {r["sha256"]: r for r in pinned_roots}
    candidates = [r["cert"] for r in pinned_roots if r.get("cert")] + certs
    unsupported: list[str] = []

    def find_root(current: dict[str, Any], visited: set[str]) -> dict[str, Any] | None:
        if current["sha256"] in pinned_by_sha:
            if current["issuer_full"] != current["subject_full"]:
                return None
            try:
                if not verify_cert_signature(current, current):
                    return None
            except AnchorFailure:
                return None
            if not (current["not_before"] <= gen_unix <= current["not_after"]):
                raise AnchorFailure("anchor_time_invalid", "pinned TSA root is not valid at genTime", check="anchor_time")
            return current
        if current is not signer and not cert_is_ca(current):
            return None
        for cand in candidates:
            if cand["sha256"] in visited:
                continue
            if cand["subject_full"] != current["issuer_full"]:
                continue
            if not cert_is_ca(cand):
                continue
            try:
                ok = verify_cert_signature(current, cand)
            except AnchorFailure as exc:
                unsupported.append(exc.message)
                continue
            if not ok:
                continue
            if not (cand["not_before"] <= gen_unix <= cand["not_after"]):
                raise AnchorFailure("anchor_time_invalid", "TSA issuer certificate is not valid at genTime", check="anchor_time")
            res = find_root(cand, visited | {cand["sha256"]})
            if res is not None:
                return res
        return None

    matched_root = find_root(signer, {signer["sha256"]})
    if matched_root is None:
        if unsupported and len(unsupported) > 0:
            raise AnchorFailure("anchor_unsupported", unsupported[0], check="anchor_signature")
        raise AnchorFailure("anchor_chain_untrusted", "TSA token chain does not chain to a pinned TSA root", check="anchor_signature")
    return {
        "root_sha256": matched_root["sha256"],
        "tsa_subject_cn": signer["subject_cn"],
        "signer_sha256": signer["sha256"],
        "signer_subject": signer["subject_cn"],
    }


# ---------------------------------------------------------------------------
# Pinned roots helper
# ---------------------------------------------------------------------------


def _b64decode_strict(text: str) -> bytes:
    compact = "".join(text.split())
    try:
        return base64.b64decode(compact, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise AnchorFailure("anchor_invalid", f"invalid base64 in pinned root: {exc}", check="anchor_pinned_root")


def parse_pem_certificates(pem: str) -> list[bytes]:
    out: list[bytes] = []
    marker_begin = "-----BEGIN CERTIFICATE-----"
    marker_end = "-----END CERTIFICATE-----"
    rest = pem
    while True:
        start = rest.find(marker_begin)
        if start < 0:
            break
        after = rest[start + len(marker_begin) :]
        end = after.find(marker_end)
        if end < 0:
            raise AnchorFailure("anchor_invalid", "unterminated PEM certificate", check="anchor_pinned_root")
        body = "".join(line.strip() for line in after[:end].splitlines() if line.strip())
        out.append(_b64decode_strict(body))
        rest = after[end + len(marker_end) :]
    return out


def load_pinned_roots(pems: list[str]) -> list[dict[str, Any]]:
    """Load out-of-band pinned TSA root certificates from caller-supplied PEM strings.

    Bundle-embedded roots are never passed here and are never used as a trust
    store. A PEM with no certificate (non-PEM input) or unparseable content is
    `anchor_invalid`; a valid PEM is always accepted as an out-of-band pin (the
    caller chose it).
    """
    roots: list[dict[str, Any]] = []
    for idx, pem in enumerate(pems):
        if not isinstance(pem, str) or not pem.strip():
            continue
        try:
            ders = parse_pem_certificates(pem)
        except AnchorFailure:
            raise
        if not ders:
            raise AnchorFailure("anchor_invalid", f"pinned TSA root #{idx + 1}: no PEM certificate found", check="anchor_pinned_root")
        for der in ders:
            fp = sha256_hex(der)
            try:
                cert = parse_certificate(der)
            except DerError as exc:
                raise AnchorFailure("anchor_invalid", f"cannot parse pinned root certificate: {exc}", check="anchor_pinned_root")
            roots.append({"name": f"pin-{idx + 1}", "sha256": fp, "cert": cert})
    seen = set()
    uniq = []
    for r in roots:
        if r["sha256"] not in seen:
            seen.add(r["sha256"])
            uniq.append(r)
    return uniq


def _embedded_root_fps(entry: dict[str, Any], idx: int) -> set[str]:
    declared = entry.get("sha256")
    pem = entry.get("pem")
    fps: set[str] = set()
    if isinstance(pem, str):
        try:
            ders = parse_pem_certificates(pem)
        except AnchorFailure as exc:
            raise AnchorFailure(
                "anchor_chain_untrusted",
                f"bundle-embedded pinned root #{idx + 1} is not parseable: {exc.message}",
                check="anchor_pinned_root",
            )
        for der in ders:
            fps.add(sha256_hex(der))
        if not fps:
            raise AnchorFailure("anchor_chain_untrusted", f"bundle-embedded pinned root #{idx + 1} contains no certificate", check="anchor_pinned_root")
        if isinstance(declared, str) and declared not in fps:
            raise AnchorFailure(
                "anchor_chain_untrusted",
                f"bundle-embedded pinned root #{idx + 1} sha256 {declared} does not match its PEM ({', '.join(sorted(fps))})",
                check="anchor_pinned_root",
            )
    elif isinstance(declared, str):
        fps.add(declared)
    return fps


def validate_embedded_root_claims(anchor: dict[str, Any], manifest: dict[str, Any] | None, allowed_fps: set[str]) -> None:
    """Check bundle-embedded root claims against the out-of-band pin set.

    Embedded roots are untrusted provenance, never a trust store. A bundle that
    declares a root (or manifest tsa_root_sha256) outside the caller-supplied
    pins is rejected as anchor_chain_untrusted.
    """
    declared: set[str] = set()
    roots = anchor.get("pinned_roots") if isinstance(anchor.get("pinned_roots"), list) else []
    for i, r in enumerate(roots):
        if isinstance(r, dict):
            declared |= _embedded_root_fps(r, i)
    if isinstance(anchor.get("pinned_root_pem"), str):
        declared |= _embedded_root_fps(
            {"pem": anchor["pinned_root_pem"], "sha256": anchor.get("pinned_root_sha256")}, len(roots)
        )
    elif isinstance(anchor.get("pinned_root_sha256"), str):
        declared.add(anchor["pinned_root_sha256"])
    pin_list = ", ".join(sorted(x[:16] + "…" for x in allowed_fps))
    if declared and not (declared & allowed_fps):
        dec_list = ", ".join(sorted(x[:16] + "…" for x in declared))
        raise AnchorFailure(
            "anchor_chain_untrusted",
            f"bundle-embedded TSA root(s) {dec_list} do not match any out-of-band pinned root ({pin_list})",
            check="anchor_pinned_root",
        )
    if isinstance(manifest, dict) and isinstance(manifest.get("tsa_root_sha256"), str):
        mroot = manifest["tsa_root_sha256"]
        if mroot not in allowed_fps:
            raise AnchorFailure(
                "anchor_chain_untrusted",
                f"manifest tsa_root_sha256 {mroot[:16]}… is not an out-of-band pinned TSA root ({pin_list})",
                check="anchor_pinned_root",
            )


# ---------------------------------------------------------------------------
# Bundle verification
# ---------------------------------------------------------------------------

CHECK_LABELS = {
    "bundle_schema": "Bundle schema",
    "artifact_hashes": "Embedded artifact hashes",
    "ledger_present": "Ledger present",
    "pubkey_present": "Pinned public key present",
    "pubkey_pin": "Out-of-band public key pin",
    "ledger_parse": "Ledger JSON / schema",
    "payload_canonical": "TCJ payload canonical",
    "payload_hash": "Payload hashes",
    "entry_hash": "Entry body hashes",
    "entry_key": "Entries signed by pinned key",
    "entry_signature": "Ed25519 entry signatures",
    "ledger_chain": "Hash chain (seq / prev / case)",
    "checkpoint_present": "Checkpoint present",
    "checkpoint_schema": "Checkpoint schema",
    "checkpoint_hash": "Checkpoint hash",
    "checkpoint_signature": "Checkpoint Ed25519 signature",
    "checkpoint_tree": "Checkpoint tree size / head",
    "tail_truncation": "Tail coverage / truncation",
    "merkle_root": "Merkle root",
    "merkle_inclusion": "Merkle inclusion proofs",
    "anchor_present": "RFC 3161 external anchor",
    "anchor_parse": "RFC 3161 token parse",
    "anchor_imprint": "messageImprint == checkpoint_hash (RFC 3161 digest)",
    "anchor_manifest": "Anchor manifest cross-check",
    "anchor_time": "TSA genTime / validity",
    "anchor_pinned_root": "Pinned TSA root",
    "anchor_signature": "TSA CMS signature",
    "anchor_binding": "Anchor binding complete",
}

STATE_LABEL = {
    "valid": "VALID",
    "invalid": "INVALID",
    "incomplete": "INCOMPLETE",
    "unanchored": "UNANCHORED",
    "unknown": "UNKNOWN",
}


def _check(checks: list[dict[str, Any]], cid: str, status: str, detail: str = "", code: str | None = None) -> None:
    entry: dict[str, Any] = {"id": cid, "label": CHECK_LABELS.get(cid, cid), "status": status}
    if detail:
        entry["detail"] = detail
    if code:
        entry["code"] = code
    checks.append(entry)


def _anchor_openssl_command(checkpoint_hash: str, gen_time_unix: int | None = None) -> str:
    att = f" -attime {gen_time_unix}" if gen_time_unix else ""
    return (
        "openssl ts -verify -in checkpoint.tsr -digest " + checkpoint_hash + " -CAfile <pinned-tsa-root.pem>"
        + att
        + "   # then compare: openssl ts -reply -in checkpoint.tsr -text"
    )


def verify_bundle(
    bundle: Any,
    pubkey: str | None = None,
    tsa_root_pem: str | None = None,
    tsa_roots: list[str] | None = None,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        "verifier": "viewer/verify.py",
        "verifier_version": 1,
        "schema": SCHEMA,
        "state": "unknown",
        "reason_code": "malformed_bundle",
        "reason": "",
        "checks": checks,
        "ledger": {"present": False},
        "checkpoint": {"present": False},
        "pubkey": {"present": False},
        "anchor": {"present": False, "state": "absent"},
        "pins": {"pubkey": None, "pubkey_fingerprint": None, "tsa_roots": []},
        "openssl_command": None,
        "entries": 0,
        "case": None,
        "head_hash": None,
        "merkle_root": None,
        "tsa_signature_verified": False,
    }
    pin_pubkey = pubkey.strip().lower() if isinstance(pubkey, str) else None
    pin_pems = [p for p in ([tsa_root_pem] if isinstance(tsa_root_pem, str) else []) + list(tsa_roots or []) if isinstance(p, str) and p.strip()]

    def finish(state: str, code: str, reason: str, check_id: str | None = None, check_status: str = "fail") -> dict[str, Any]:
        result["state"] = state
        result["reason_code"] = code
        result["reason"] = reason
        if check_id:
            _check(checks, check_id, check_status, reason, code)
        return result

    if not isinstance(bundle, dict):
        return finish("unknown", "malformed_bundle", "bundle is not a JSON object", "bundle_schema")
    if bundle.get("schema") != SCHEMA or bundle.get("schema_version") != SCHEMA_VERSION:
        return finish(
            "unknown",
            "unsupported_schema",
            f"unsupported bundle schema {bundle.get('schema')!r} v{bundle.get('schema_version')!r}; expected {SCHEMA} v{SCHEMA_VERSION}",
            "bundle_schema",
        )
    _check(checks, "bundle_schema", "pass", f"{SCHEMA} v{SCHEMA_VERSION}")

    if not pin_pubkey or not HEX64.match(pin_pubkey):
        if not pin_pubkey:
            return finish(
                "unknown",
                "missing_pubkey_pin",
                "out-of-band public-key pin is required (--pubkey <hex|file>, e.g. case.pub); the bundle-embedded key is never trusted as a pin",
                "pubkey_pin",
            )
        return finish(
            "unknown",
            "invalid_pubkey_pin",
            "out-of-band public-key pin must be 64 lowercase hex characters (--pubkey <hex|file>)",
            "pubkey_pin",
        )
    result["pins"]["pubkey"] = pin_pubkey
    result["pins"]["pubkey_fingerprint"] = key_fingerprint(pin_pubkey)

    ver = bundle.get("verification")
    if not isinstance(ver, dict):
        return finish("unknown", "malformed_bundle", "bundle has no verification block", "bundle_schema")
    led_blk = ver.get("ledger") if isinstance(ver.get("ledger"), dict) else {}
    cp_blk = ver.get("checkpoint") if isinstance(ver.get("checkpoint"), dict) else {}
    pk_blk = ver.get("pubkey") if isinstance(ver.get("pubkey"), dict) else {}
    an_blk = ver.get("anchor") if isinstance(ver.get("anchor"), dict) else {}
    result["ledger"] = {"present": bool(led_blk.get("present")), "path": led_blk.get("path"), "sha256": led_blk.get("sha256")}
    result["checkpoint"] = {"present": bool(cp_blk.get("present")), "path": cp_blk.get("path"), "sha256": cp_blk.get("sha256")}
    result["pubkey"] = {"present": bool(pk_blk.get("present")), "path": pk_blk.get("path"), "sha256": pk_blk.get("sha256"), "pinned": pk_blk.get("pinned")}
    result["anchor"] = {
        "present": bool(an_blk.get("present")),
        "state": "absent",
        "kind": an_blk.get("kind"),
        "tsr_path": an_blk.get("tsr_path"),
        "tsr_sha256": an_blk.get("tsr_sha256"),
        "manifest_path": an_blk.get("manifest_path"),
    }

    ledger_text = led_blk.get("content") if isinstance(led_blk.get("content"), str) else None
    checkpoint = cp_blk.get("content") if isinstance(cp_blk.get("content"), dict) else None
    bundle_pubkey = pk_blk.get("pinned") if isinstance(pk_blk.get("pinned"), str) else None
    tsr_b64 = an_blk.get("tsr_base64") if isinstance(an_blk.get("tsr_base64"), str) else None
    manifest = an_blk.get("manifest") if isinstance(an_blk.get("manifest"), dict) else None

    # ---- artifact presence -------------------------------------------------
    missing: list[str] = []
    if ledger_text is None or ledger_text == "":
        if led_blk.get("present", False):
            missing.append("ledger")
        else:
            missing.append("ledger")
    if not bundle_pubkey:
        missing.append("pubkey")
    if cp_blk.get("present") and checkpoint is None:
        missing.append("checkpoint")
    if an_blk.get("present") and not tsr_b64:
        missing.append("anchor_token")
    if an_blk.get("present") and checkpoint is None and "checkpoint" not in missing:
        missing.append("checkpoint")
    if missing:
        for m in missing:
            cid = {"ledger": "ledger_present", "pubkey": "pubkey_present", "checkpoint": "checkpoint_present", "anchor_token": "anchor_present"}[m]
            _check(checks, cid, "missing", f"required artifact missing from bundle: {m}", f"missing_{m}")
        result["missing"] = missing
        return finish("incomplete", f"missing_{missing[0]}", f"required artifact missing from bundle: {', '.join(missing)}")
    _check(checks, "ledger_present", "pass", f"{len(ledger_text.splitlines())} lines")
    _check(checks, "pubkey_present", "pass", bundle_pubkey)
    if checkpoint is not None:
        _check(checks, "checkpoint_present", "pass", cp_blk.get("path") or "checkpoint.json")
    else:
        _check(checks, "checkpoint_present", "absent", "no checkpoint supplied; tail truncation is not detectable", "no_checkpoint")

    # ---- out-of-band public key pin ---------------------------------------
    if bundle_pubkey != pin_pubkey:
        _check(
            checks,
            "pubkey_pin",
            "fail",
            f"bundle public key {bundle_pubkey} does not match out-of-band pin {pin_pubkey}",
            "pubkey_pin_mismatch",
        )
        return finish(
            "invalid",
            "pubkey_pin_mismatch",
            f"bundle public key {bundle_pubkey} does not match the out-of-band pinned key {pin_pubkey}",
        )
    _check(checks, "pubkey_pin", "pass", f"bundle key {pin_pubkey[:16]}… matches out-of-band pin")
    pinned_pubkey = pin_pubkey

    # ---- embedded artifact hash integrity ----------------------------------
    hash_problems: list[str] = []
    if isinstance(led_blk.get("sha256"), str):
        actual = sha256_hex(ledger_text.encode("utf-8"))
        if actual != led_blk["sha256"]:
            hash_problems.append(f"ledger sha256 {actual} != declared {led_blk['sha256']}")
    if checkpoint is not None and isinstance(cp_blk.get("content_sha256"), str):
        try:
            actual = sha256_hex(tcj(checkpoint).encode("utf-8"))
        except CanonicalError as exc:
            return finish("invalid", "checkpoint_invalid", f"checkpoint content is not TCJ-canonical: {exc}", "artifact_hashes")
        if actual != cp_blk["content_sha256"]:
            hash_problems.append(f"checkpoint content sha256 {actual} != declared {cp_blk['content_sha256']}")
    if isinstance(an_blk.get("tsr_sha256"), str) and tsr_b64:
        try:
            tsr_bytes = _b64decode_strict(tsr_b64)
        except AnchorFailure as exc:
            return finish("invalid", exc.code, exc.message, "anchor_parse")
        actual = sha256_hex(tsr_bytes)
        if actual != an_blk["tsr_sha256"]:
            hash_problems.append(f"anchor token sha256 {actual} != declared {an_blk['tsr_sha256']}")
    if hash_problems:
        return finish("invalid", "artifact_sha256_mismatch", "; ".join(hash_problems), "artifact_hashes")
    _check(checks, "artifact_hashes", "pass", "embedded ledger/anchor hashes match declared hashes")

    # ---- ledger + checkpoint ----------------------------------------------
    expected_case = None
    if isinstance(bundle.get("case"), dict) and isinstance(bundle["case"].get("id"), str):
        expected_case = bundle["case"]["id"]
    try:
        rep = verify_ledger_chain(ledger_text, pinned_pubkey, checkpoint, expected_case)
    except LedgerFailure as f:
        # Mark prior checks and the failing one.
        failed_id = f.check
        for cid in (
            "ledger_parse",
            "payload_canonical",
            "payload_hash",
            "entry_hash",
            "entry_key",
            "entry_signature",
            "ledger_chain",
            "checkpoint_schema",
            "checkpoint_hash",
            "checkpoint_signature",
            "checkpoint_tree",
            "tail_truncation",
            "merkle_root",
            "merkle_inclusion",
        ):
            if cid == failed_id:
                continue
            order = list(CHECK_LABELS.keys())
            if order.index(cid) < order.index(failed_id) and cid in (
                "ledger_parse",
                "payload_canonical",
                "payload_hash",
                "entry_hash",
                "entry_key",
                "entry_signature",
                "ledger_chain",
            ):
                if not any(c["id"] == cid for c in checks):
                    _check(checks, cid, "pass", "checked before first failure")
        loc = ""
        if f.line is not None:
            loc += f"line {f.line} "
        if f.seq is not None:
            loc += f"seq {f.seq} "
        return finish("invalid", f.code, (loc + "— " if loc else "") + f.message, failed_id)
    # success checks
    _check(checks, "ledger_parse", "pass", f"{rep['entries']} entries parsed; strict schema")
    _check(checks, "payload_canonical", "pass", "all payloads are TCJ v1 (no floats)")
    _check(checks, "payload_hash", "pass", "all payload hashes match")
    _check(checks, "entry_hash", "pass", "all entry body hashes match")
    _check(checks, "entry_key", "pass", f"all entries carry pinned key {pinned_pubkey[:16]}…")
    _check(checks, "entry_signature", "pass", f"{rep['entry_signatures_ok']}/{rep['entries']} Ed25519 signatures valid")
    _check(checks, "ledger_chain", "pass", f"seq 0..{rep['head_seq']} contiguous; prev chain intact; case {rep['case']}")
    result["entries"] = rep["entries"]
    result["case"] = rep["case"]
    result["head_hash"] = rep["head_hash"]
    result["head_seq"] = rep["head_seq"]
    result["merkle_root"] = rep["merkle_root"]
    result["pubkey"]["fingerprint"] = key_fingerprint(pinned_pubkey)
    result["pubkey"]["pinned"] = pinned_pubkey

    if checkpoint is not None:
        cp_meta = rep["checkpoint"]
        _check(checks, "checkpoint_schema", "pass", "v=1, strict schema")
        _check(checks, "checkpoint_hash", "pass", f"checkpoint_hash {cp_meta['checkpoint_hash'][:16]}… recomputed")
        _check(checks, "checkpoint_signature", "pass", "Ed25519 signature valid under pinned key")
        _check(
            checks,
            "checkpoint_tree",
            "pass",
            f"tree_size {cp_meta['tree_size']} == entries; head_seq {cp_meta['head_seq']}; head_hash matches; case matches",
        )
        _check(checks, "tail_truncation", "pass", f"all {cp_meta['tree_size']} entries covered by checkpoint (no missing/extra tail)")
        _check(checks, "merkle_root", "pass", f"root {cp_meta['root'][:16]}… recomputed from {cp_meta['tree_size']} leaves")
        _check(checks, "merkle_inclusion", "pass", f"RFC 6962 inclusion proofs verified for seq 0..{cp_meta['tree_size'] - 1}")
        result["checkpoint"] = {
            "present": True,
            "path": cp_blk.get("path"),
            "sha256": cp_blk.get("sha256"),
            "tree_size": cp_meta["tree_size"],
            "head_seq": cp_meta["head_seq"],
            "head_hash": cp_meta["head_hash"],
            "root": cp_meta["root"],
            "time": cp_meta["time"],
            "checkpoint_hash": cp_meta["checkpoint_hash"],
            "case": cp_meta["case"],
        }
    else:
        result["checkpoint"] = {"present": False, "path": cp_blk.get("path")}

    # ---- anchor ------------------------------------------------------------
    if not an_blk.get("present") or not tsr_b64:
        _check(checks, "anchor_present", "absent", "no RFC 3161 anchor in bundle", "anchor_absent")
        _check(checks, "anchor_signature", "absent", "no external anchor", "anchor_absent")
        result["anchor"]["state"] = "absent"
        result["anchor"]["reason_code"] = "anchor_absent"
        if checkpoint is None:
            return finish(
                "unanchored",
                "no_checkpoint",
                "ledger chain verifies, but no signed checkpoint and no external anchor are present: tail truncation and external time are unanchored",
            )
        return finish(
            "unanchored",
            "anchor_absent",
            "ledger chain, checkpoint signature and Merkle root verify, but no RFC 3161 external anchor is present (checkpoint is signed but not externally timestamped)",
        )

    try:
        tsr_bytes = _b64decode_strict(tsr_b64)
        parsed = parse_tsr(tsr_bytes)
    except AnchorFailure as exc:
        _check(checks, "anchor_present", "pass", an_blk.get("tsr_path") or "checkpoint.tsr")
        result["anchor"].update({"state": "invalid", "reason_code": exc.code})
        return finish("invalid", exc.code, exc.message, exc.check)
    _check(checks, "anchor_present", "pass", f"{parsed['token_bytes']} B token, sha256 {parsed['token_sha256'][:16]}…")
    _check(checks, "anchor_parse", "pass", f"RFC 3161 Granted; policy {parsed['policy_oid']}; genTime {parsed['gen_time']}")
    result["anchor"].update(
        {
            "state": "present",
            "gen_time": parsed["gen_time"],
            "gen_time_unix": parsed["gen_time_unix"],
            "policy_oid": parsed["policy_oid"],
            "imprint_alg": parsed["imprint_alg"],
            "imprint_hex": parsed["imprint_hex"],
            "serial": parsed["serial"],
            "token_bytes": parsed["token_bytes"],
            "token_sha256": parsed["token_sha256"],
            "tsr_sha256": parsed["token_sha256"],
        }
    )

    cp_hash = rep["checkpoint"]["checkpoint_hash"] if rep["checkpoint"] else None
    if parsed["imprint_alg"] != "sha256":
        result["anchor"].update({"state": "invalid", "reason_code": "anchor_message_imprint_mismatch"})
        return finish(
            "invalid",
            "anchor_message_imprint_mismatch",
            f"token messageImprint hash algorithm is {parsed['imprint_alg']}, expected sha256",
            "anchor_imprint",
        )
    expected_imprint = cp_hash.lower() if cp_hash else None
    if expected_imprint is None or parsed["imprint_hex"] != expected_imprint:
        result["anchor"].update({"state": "invalid", "reason_code": "anchor_message_imprint_mismatch"})
        return finish(
            "invalid",
            "anchor_message_imprint_mismatch",
            f"token messageImprint {parsed['imprint_hex']} != checkpoint_hash {expected_imprint}",
            "anchor_imprint",
        )
    _check(checks, "anchor_imprint", "pass", f"messageImprint == checkpoint_hash bytes == {expected_imprint[:16]}…")

    # Manifest cross-check (optional; required fields recomputed from the token).
    manifest_checked = False
    if manifest is not None:
        diffs: list[str] = []
        if manifest.get("v") != 1:
            diffs.append(f"v={manifest.get('v')!r} (expected 1)")
        if manifest.get("kind") != "rfc3161":
            diffs.append(f"kind={manifest.get('kind')!r}")
        if manifest.get("checkpoint_hash") != cp_hash:
            diffs.append("checkpoint_hash")
        if manifest.get("token_sha256") != parsed["token_sha256"]:
            diffs.append("token_sha256")
        if manifest.get("token_bytes") != parsed["token_bytes"]:
            diffs.append("token_bytes")
        if manifest.get("gen_time") != parsed["gen_time"]:
            diffs.append("gen_time")
        if manifest.get("gen_time_unix") != parsed["gen_time_unix"]:
            diffs.append("gen_time_unix")
        if manifest.get("policy_oid") != parsed["policy_oid"]:
            diffs.append("policy_oid")
        if manifest.get("hash_alg") != parsed["imprint_alg"]:
            diffs.append("hash_alg")
        if diffs:
            _check(checks, "anchor_manifest", "fail", "manifest disagrees with token on " + ", ".join(diffs), "anchor_manifest_mismatch")
            result["anchor"].update({"state": "invalid", "reason_code": "anchor_manifest_mismatch"})
            return finish("invalid", "anchor_manifest_mismatch", "anchor manifest disagrees with token on " + ", ".join(diffs))
        manifest_checked = True
        _check(checks, "anchor_manifest", "pass", "manifest fields match token (checkpoint_hash, token hash/bytes, genTime, policy, hash alg)")
    else:
        _check(checks, "anchor_manifest", "absent", "no anchor manifest in bundle (token fields verified directly)")

    # Out-of-band pinned TSA roots: only caller-supplied PEMs are trusted.
    # Bundle-embedded roots are untrusted provenance and never a trust store.
    try:
        pinned_roots = load_pinned_roots(pin_pems)
    except AnchorFailure as exc:
        _check(checks, "anchor_pinned_root", "fail", exc.message, exc.code)
        result["anchor"].update({"state": "invalid", "reason_code": exc.code})
        return finish("invalid", exc.code, exc.message)
    if not pinned_roots:
        _check(
            checks,
            "anchor_pinned_root",
            "unverified",
            "no out-of-band pinned TSA root supplied (--tsa-root); CMS signature cannot be verified offline",
            "anchor_signature_unverified",
        )
        _check(
            checks,
            "anchor_signature",
            "unverified",
            "TSA CMS signature NOT verified by this offline verifier; run: " + _anchor_openssl_command(cp_hash or "", parsed["gen_time_unix"]),
            "anchor_signature_unverified",
        )
        result["openssl_command"] = _anchor_openssl_command(cp_hash or "", parsed["gen_time_unix"])
        result["anchor"].update(
            {
                "state": "unanchored",
                "reason_code": "anchor_signature_unverified",
                "signature_verified": False,
                "manifest_checked": manifest_checked,
                "openssl_command": result["openssl_command"],
            }
        )
        return finish(
            "unanchored",
            "anchor_signature_unverified",
            "token messageImprint matches checkpoint_hash, but the TSA CMS signature was not verified (no out-of-band pinned TSA root supplied via --tsa-root): run "
            + result["openssl_command"],
        )

    allowed_fps = {r["sha256"] for r in pinned_roots}
    result["pins"]["tsa_roots"] = sorted(allowed_fps)
    try:
        validate_embedded_root_claims(an_blk, manifest, allowed_fps)
    except AnchorFailure as exc:
        _check(checks, "anchor_pinned_root", "fail", exc.message, exc.code)
        result["anchor"].update({"state": "invalid", "reason_code": exc.code})
        return finish("invalid", exc.code, exc.message)
    _check(checks, "anchor_pinned_root", "pass", f"{len(pinned_roots)} out-of-band pinned root(s): " + ", ".join(f"{r['sha256'][:12]}…" for r in pinned_roots))
    try:
        sig_info = verify_tsa_signature(parsed, pinned_roots)
    except AnchorFailure as exc:
        _check(checks, exc.check, "fail", exc.message, exc.code)
        result["anchor"].update({"state": "invalid", "reason_code": exc.code, "signature_verified": False})
        return finish("invalid", exc.code, exc.message)
    if manifest is not None and manifest.get("tsa_root_sha256") != sig_info["root_sha256"]:
        _check(
            checks,
            "anchor_manifest",
            "fail",
            f"manifest tsa_root_sha256 {manifest.get('tsa_root_sha256')} != matched root {sig_info['root_sha256']}",
            "anchor_manifest_mismatch",
        )
        result["anchor"].update({"state": "invalid", "reason_code": "anchor_manifest_mismatch"})
        return finish(
            "invalid",
            "anchor_manifest_mismatch",
            f"manifest tsa_root_sha256 does not match the root that validated the token ({sig_info['root_sha256']})",
        )
    if manifest is not None and isinstance(manifest.get("tsa_subject"), str) and sig_info["tsa_subject_cn"]:
        if sig_info["tsa_subject_cn"] not in manifest["tsa_subject"]:
            _check(checks, "anchor_manifest", "fail", "manifest tsa_subject does not name the token signer CN", "anchor_manifest_mismatch")
            result["anchor"].update({"state": "invalid", "reason_code": "anchor_manifest_mismatch"})
            return finish("invalid", "anchor_manifest_mismatch", "manifest tsa_subject does not match the token signer certificate CN")
    _check(checks, "anchor_time", "pass", f"genTime {parsed['gen_time']} within TSA signer/intermediate/root validity")
    _check(
        checks,
        "anchor_signature",
        "pass",
        f"CMS RSA signature + chain verified to pinned root {sig_info['root_sha256'][:16]}… (signer CN {sig_info['tsa_subject_cn']})",
    )
    _check(checks, "anchor_binding", "pass", "RFC 3161 token binds checkpoint_hash; TSA signature verified offline against pinned root")
    result["openssl_command"] = _anchor_openssl_command(cp_hash or "", parsed["gen_time_unix"])
    result["tsa_signature_verified"] = True
    result["anchor"].update(
        {
            "state": "valid",
            "reason_code": "ok",
            "signature_verified": True,
            "manifest_checked": manifest_checked,
            "tsa_root_sha256": sig_info["root_sha256"],
            "tsa_signer_cn": sig_info["tsa_subject_cn"],
            "tsa_signer_sha256": sig_info["signer_sha256"],
            "openssl_command": result["openssl_command"],
        }
    )
    return finish("valid", "ok", "ledger chain, checkpoint signature, Merkle root/inclusion and RFC 3161 anchor all verify offline", check_id=None)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _state_exit(state: str) -> int:
    return {"valid": 0, "invalid": 1, "unanchored": 3, "incomplete": 4, "unknown": 5}.get(state, 5)


def load_pubkey_pin(value: str) -> str:
    """Resolve an out-of-band Ed25519 public-key pin from hex or a file path."""
    s = (value or "").strip()
    if HEX64.match(s.lower()):
        return s.lower()
    try:
        with open(s, "r", encoding="utf-8") as fh:
            content = fh.read().strip().lower()
    except OSError as exc:
        raise ValueError(f"cannot read public-key pin file {value!r}: {exc}")
    if not HEX64.match(content):
        raise ValueError("public-key pin must be 64 hex characters or a file containing it (e.g. case.pub)")
    return content


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Independent offline verifier for Virtax Twin case bundles (case-bundle-v1)")
    ap.add_argument("bundle", help="path to <id>.bundle.json")
    ap.add_argument("--json", action="store_true", help="print the full JSON result")
    ap.add_argument(
        "--pubkey",
        required=True,
        metavar="HEX|FILE",
        help="out-of-band pinned Ed25519 public key: 64 hex characters or a path to a file containing it (e.g. case.pub)",
    )
    ap.add_argument(
        "--tsa-root",
        action="append",
        default=[],
        metavar="PEM",
        help="PEM file with out-of-band pinned TSA root certificate(s); replaces any roots embedded in the bundle (repeatable)",
    )
    ap.add_argument("--expect-state", choices=["valid", "invalid", "incomplete", "unanchored", "unknown"])
    args = ap.parse_args(argv)
    try:
        with open(args.bundle, "r", encoding="utf-8") as fh:
            bundle = json.load(fh)
    except OSError as exc:
        print(f"error: cannot read {args.bundle}: {exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"error: invalid JSON in {args.bundle}: {exc}", file=sys.stderr)
        return 2
    try:
        pubkey_pin = load_pubkey_pin(args.pubkey)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    tsa_root_pems: list[str] = []
    for path in args.tsa_root:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                tsa_root_pems.append(fh.read())
        except OSError as exc:
            print(f"error: cannot read --tsa-root {path}: {exc}", file=sys.stderr)
            return 2
    res = verify_bundle(bundle, pubkey=pubkey_pin, tsa_roots=tsa_root_pems)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"{STATE_LABEL[res['state']]} ({res['state']}) code={res['reason_code']} case={res.get('case')} entries={res.get('entries')}")
        print(f"reason: {res['reason']}")
        for c in res["checks"]:
            print(f"  [{c['status']:>10}] {c['id']}: {c.get('detail', '')}")
        if res.get("openssl_command"):
            print(f"independent openssl check: {res['openssl_command']}")
    if args.expect_state and res["state"] != args.expect_state:
        print(f"error: expected state {args.expect_state}, got {res['state']}", file=sys.stderr)
        return 6
    return _state_exit(res["state"])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

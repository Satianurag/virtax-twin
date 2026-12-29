#!/usr/bin/env python3
"""Independent reference verifier for the Virtax Twin evidence ledger.

Written from `docs/ledger.md` in a different language (Python 3, standard
library only, pure-Python Ed25519 verification per RFC 8032) so that the Rust
`twin verify` implementation can be cross-checked against a second
implementation instead of only against itself.

Exit codes match `twin verify`:
  0  verified (anchored with a checkpoint, or --allow-unanchored)
  1  verification failed (tamper, truncation, rewrite, bad signature)
  2  usage / I/O error
  3  chain intact but unanchored (no checkpoint supplied)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from typing import Any

# --------------------------------------------------------------------------
# Twin Canonical JSON (TCJ v1) — must match src/canonical.rs byte-for-byte
# --------------------------------------------------------------------------

MAX_SAFE_INTEGER = 2**53 - 1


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


# --------------------------------------------------------------------------
# Pure-Python Ed25519 verification (RFC 8032 reference algorithm)
# --------------------------------------------------------------------------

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


def _edwards(pt1: tuple[int, int], pt2: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = pt1
    x2, y2 = pt2
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + D * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - D * x1 * x2 * y1 * y2)
    return (x3 % P, y3 % P)


def _scalarmult(pt: tuple[int, int], e: int) -> tuple[int, int]:
    result = (0, 1)
    addend = pt
    while e > 0:
        if e & 1:
            result = _edwards(result, addend)
        addend = _edwards(addend, addend)
        e >>= 1
    return result


def _decodepoint(s: bytes) -> tuple[int, int]:
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = s[31] >> 7
    x = _xrecover(y)
    if x & 1 != sign:
        x = P - x
    if (-x * x + y * y - 1 - D * x * x * y * y) % P != 0:
        raise ValueError("point is not on the curve")
    return (x, y)


def ed25519_verify(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    try:
        r_pt = _decodepoint(signature[:32])
        a_pt = _decodepoint(pubkey)
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(
        hashlib.sha512(signature[:32] + pubkey + message).digest(), "little"
    ) % L
    lhs = _scalarmult(B, s)
    rhs = _edwards(r_pt, _scalarmult(a_pt, h))
    return lhs[0] % P == rhs[0] % P and lhs[1] % P == rhs[1] % P


# --------------------------------------------------------------------------
# Hashing domains — must match src/ledger.rs
# --------------------------------------------------------------------------

DOMAIN_PAYLOAD = b"virtax-twin:payload:v1\n"
DOMAIN_ENTRY = b"virtax-twin:entry:v1\n"
DOMAIN_SIG = b"virtax-twin:sig:v1\n"
DOMAIN_CHECKPOINT = b"virtax-twin:checkpoint:v1\n"
DOMAIN_CHECKPOINT_SIG = b"virtax-twin:checkpoint-sig:v1\n"

ZERO_HASH = "0" * 64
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
TIME = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$")


class Failure(Exception):
    def __init__(self, code: str, message: str, line: int | None = None, seq: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.line = line
        self.seq = seq


def valid_time(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    m = TIME.match(value)
    if not m:
        return False
    _, month, day, hour, minute, second = (int(x) for x in m.groups())
    return 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 60


def leaf_hash(entry_hash: bytes) -> bytes:
    return sha256(b"\x00" + entry_hash)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def merkle_root(entry_hashes: list[bytes]) -> bytes:
    n = len(entry_hashes)
    if n == 0:
        return sha256(b"")
    if n == 1:
        return leaf_hash(entry_hashes[0])
    k = 1
    while (k << 1) < n:
        k <<= 1
    return node_hash(merkle_root(entry_hashes[:k]), merkle_root(entry_hashes[k:]))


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


def verify(ledger_text: str, pubkey_hex: str, checkpoint: dict[str, Any] | None, expected_case: str | None) -> dict[str, Any]:
    if not HEX64.match(pubkey_hex):
        raise Failure("usage", "pinned pubkey must be 64 lowercase hex characters")
    pubkey = bytes.fromhex(pubkey_hex)
    lines = ledger_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise Failure("empty_ledger", "ledger has no entries")

    expected_prev = ZERO_HASH
    ledger_case: str | None = None
    entry_hashes: list[bytes] = []

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if line == "":
            raise Failure("empty_line", f"empty line at line {line_no}", line=line_no)
        try:
            entry = json.loads(
                line,
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"invalid constant {c}")),
            )
        except Exception as exc:  # noqa: BLE001
            raise Failure("invalid_json", f"invalid JSON at line {line_no}: {exc}", line=line_no)
        if not isinstance(entry, dict) or set(entry.keys()) != ENTRY_KEYS:
            raise Failure("invalid_json", f"schema mismatch at line {line_no}: missing or unknown fields", line=line_no)
        if type(entry["v"]) is not int or entry["v"] != 1:
            raise Failure("unsupported_version", f"unsupported entry version {entry['v']!r}", line=line_no)
        if type(entry["seq"]) is not int:
            raise Failure("invalid_json", f"seq is not an integer at line {line_no}", line=line_no)
        seq = entry["seq"]
        if seq != idx:
            raise Failure(
                "seq_mismatch",
                f"seq mismatch at line {line_no}: expected seq {idx}, found seq {seq} (entry reordered, removed, duplicated, or inserted)",
                line=line_no,
                seq=seq,
            )
        if entry["prev"] != expected_prev:
            raise Failure(
                "prev_mismatch",
                f"prev hash mismatch at line {line_no} seq {seq}: expected {expected_prev}, found {entry['prev']}",
                line=line_no,
                seq=seq,
            )
        try:
            payload_hash = compute_payload_hash(entry["payload"])
        except CanonicalError as exc:
            raise Failure("payload_not_canonical", f"payload cannot be canonicalized: {exc}", line=line_no, seq=seq)
        if payload_hash != entry["payload_hash"]:
            raise Failure(
                "payload_hash_mismatch",
                f"payload was modified after sealing (recomputed {payload_hash} != recorded {entry['payload_hash']})",
                line=line_no,
                seq=seq,
            )
        try:
            entry_hash = compute_entry_hash(entry)
        except CanonicalError as exc:
            raise Failure("entry_not_canonical", f"entry body cannot be canonicalized: {exc}", line=line_no, seq=seq)
        if entry_hash != entry["entry_hash"]:
            raise Failure(
                "entry_hash_mismatch",
                f"entry body was modified after sealing (recomputed {entry_hash} != recorded {entry['entry_hash']})",
                line=line_no,
                seq=seq,
            )
        if entry["key"] != pubkey_hex:
            raise Failure(
                "key_mismatch",
                f"entry is signed with key {entry['key']}, pinned key is {pubkey_hex}",
                line=line_no,
                seq=seq,
            )
        if not HEX128.match(entry["sig"]):
            raise Failure("signature_invalid", "signature encoding invalid", line=line_no, seq=seq)
        if not HEX64.match(entry["entry_hash"]):
            raise Failure("entry_hash_mismatch", "entry_hash encoding invalid", line=line_no, seq=seq)
        msg = DOMAIN_SIG + bytes.fromhex(entry["entry_hash"])
        if not ed25519_verify(pubkey, msg, bytes.fromhex(entry["sig"])):
            raise Failure(
                "signature_invalid",
                "Ed25519 signature invalid under pinned key",
                line=line_no,
                seq=seq,
            )
        if not valid_time(entry["time"]):
            raise Failure("invalid_time", f"invalid timestamp {entry['time']!r}", line=line_no, seq=seq)
        for field in ("kind", "actor", "case"):
            if not isinstance(entry[field], str) or entry[field] == "":
                raise Failure("invalid_field", f"{field} must be a non-empty string", line=line_no, seq=seq)
        if ledger_case is None:
            ledger_case = entry["case"]
            if expected_case is not None and ledger_case != expected_case:
                raise Failure(
                    "case_mismatch",
                    f"case mismatch: expected {expected_case!r}, found {ledger_case!r}",
                    line=line_no,
                    seq=seq,
                )
        elif entry["case"] != ledger_case:
            raise Failure(
                "case_mismatch",
                f"case changed mid-ledger: expected {ledger_case!r}, found {entry['case']!r}",
                line=line_no,
                seq=seq,
            )
        expected_prev = entry["entry_hash"]
        entry_hashes.append(bytes.fromhex(entry["entry_hash"]))

    root_hex = merkle_root(entry_hashes).hex()
    result = {
        "ok": True,
        "anchored": checkpoint is not None,
        "entries": len(entry_hashes),
        "case": ledger_case,
        "head_hash": entry_hashes[-1].hex(),
        "merkle_root": root_hex,
    }

    if checkpoint is not None:
        if not isinstance(checkpoint, dict) or set(checkpoint.keys()) != CHECKPOINT_KEYS:
            raise Failure("checkpoint_invalid", "checkpoint schema mismatch: missing or unknown fields")
        cp = checkpoint
        if type(cp["v"]) is not int or cp["v"] != 1:
            raise Failure("checkpoint_unsupported_version", f"unsupported checkpoint version {cp['v']!r}")
        body = {k: cp[k] for k in ("v", "case", "tree_size", "head_seq", "head_hash", "root", "time")}
        try:
            expected_cp_hash = sha256_hex(DOMAIN_CHECKPOINT + tcj(body).encode("utf-8"))
        except CanonicalError as exc:
            raise Failure("checkpoint_invalid", f"checkpoint body cannot be canonicalized: {exc}")
        if expected_cp_hash != cp["checkpoint_hash"]:
            raise Failure("checkpoint_hash_mismatch", "checkpoint body was modified after signing (checkpoint_hash mismatch)")
        if not HEX64.match(cp["checkpoint_hash"]) or not HEX128.match(cp["sig"]):
            raise Failure("checkpoint_invalid", "checkpoint hex encoding invalid")
        msg = DOMAIN_CHECKPOINT_SIG + bytes.fromhex(cp["checkpoint_hash"])
        if not ed25519_verify(pubkey, msg, bytes.fromhex(cp["sig"])):
            raise Failure("checkpoint_signature_invalid", "checkpoint signature invalid under pinned key")
        if type(cp["tree_size"]) is not int or cp["tree_size"] == 0:
            raise Failure("checkpoint_invalid", "checkpoint commits to 0 entries")
        if type(cp["head_seq"]) is not int or cp["head_seq"] != cp["tree_size"] - 1:
            raise Failure("checkpoint_invalid", "checkpoint head_seq != tree_size - 1")
        if not valid_time(cp["time"]):
            raise Failure("checkpoint_invalid", "checkpoint timestamp invalid")
        if not HEX64.match(cp["root"]) or not HEX64.match(cp["head_hash"]):
            raise Failure("checkpoint_invalid", "checkpoint root/head_hash encoding invalid")
        n = len(entry_hashes)
        t = cp["tree_size"]
        if n < t:
            last_seq = "none" if n == 0 else str(n - 1)
            raise Failure(
                "tail_truncation",
                f"tail truncation: ledger has {n} entries (last seq {last_seq}), checkpoint commits to {t} entries (missing seq {n}..{t - 1})",
                seq=n,
            )
        if n > t:
            raise Failure(
                "ledger_longer_than_checkpoint",
                f"ledger has {n} entries, checkpoint commits to {t} entries; entries seq {t}..{n - 1} are not covered by the checkpoint",
                seq=t,
            )
        if cp["case"] != ledger_case:
            raise Failure("checkpoint_case_mismatch", f"checkpoint is for case {cp['case']!r}, ledger is case {ledger_case!r}")
        actual_head = entry_hashes[t - 1].hex()
        if cp["head_hash"] != actual_head:
            raise Failure(
                "history_rewritten",
                f"checkpoint head_hash mismatch: checkpoint commits to head {cp['head_hash']} at seq {cp['head_seq']}, ledger head is {actual_head}",
                seq=cp["head_seq"],
            )
        recomputed_root = merkle_root(entry_hashes[:t]).hex()
        if recomputed_root != cp["root"]:
            raise Failure(
                "merkle_root_mismatch",
                f"checkpoint Merkle root mismatch: recomputed {recomputed_root} != checkpoint {cp['root']}",
                seq=cp["head_seq"],
            )
        result["merkle_root"] = recomputed_root
    return result


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Independent reference verifier for Virtax Twin ledgers")
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--pubkey", required=True, help="64-char hex pubkey, or @path to a file holding it")
    parser.add_argument("--checkpoint")
    parser.add_argument("--case")
    parser.add_argument("--allow-unanchored", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    pubkey = args.pubkey
    if pubkey.startswith("@"):
        with open(pubkey[1:], "r", encoding="utf-8") as fh:
            pubkey = fh.read()
    pubkey = pubkey.strip()
    if not HEX64.match(pubkey):
        print("error: pubkey must be 64 lowercase hex characters or @file", file=sys.stderr)
        return 2
    try:
        with open(args.ledger, "r", encoding="utf-8") as fh:
            ledger_text = fh.read()
    except OSError as exc:
        print(f"error: cannot read ledger: {exc}", file=sys.stderr)
        return 2
    checkpoint = None
    if args.checkpoint:
        try:
            with open(args.checkpoint, "r", encoding="utf-8") as fh:
                checkpoint = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"error: cannot read checkpoint: {exc}", file=sys.stderr)
            return 2

    try:
        result = verify(ledger_text, pubkey, checkpoint, args.case)
    except Failure as failure:
        exit_code = 1
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "failure": {
                            "code": failure.code,
                            "line": failure.line,
                            "seq": failure.seq,
                            "message": failure.message,
                        },
                        "exit_code": exit_code,
                    },
                    indent=2,
                )
            )
        else:
            loc = ""
            if failure.line is not None:
                loc += f"line={failure.line} "
            if failure.seq is not None:
                loc += f"seq={failure.seq} "
            print(f"REFERENCE-FAIL {loc}code={failure.code}: {failure.message}", file=sys.stderr)
        return exit_code

    anchored = result["anchored"]
    if not anchored and not args.allow_unanchored:
        exit_code = 3
        label = "REFERENCE-UNANCHORED"
    else:
        exit_code = 0
        label = "REFERENCE-VERIFIED" if anchored else "REFERENCE-OK (unanchored)"
    if args.json:
        result["exit_code"] = exit_code
        print(json.dumps(result, indent=2))
    else:
        print(
            f"{label} case={result['case']} entries={result['entries']} head={result['head_hash']} merkle_root={result['merkle_root']}"
        )
    return exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

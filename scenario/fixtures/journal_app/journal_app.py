#!/usr/bin/env python3
"""Benign synthetic journal service for Virtax Twin fixtures (Uchron/ForkProof-style contract).

Synthetic and offline: stdlib only, loopback by default, no network calls out.

Contract (see README.md):
  GET  /health                 -> 200 {"ok": true}
  POST /op {"id","key","op"}   -> executes op, appends one fsynced record
                                  {"seq","id","key","op","result","status"} to the
                                  append-only journal file (default
                                  /var/lib/journal/journal.log, override with
                                  JOURNAL_PATH or --journal), returns
                                  {"id","result","duplicate":false}
                                  Same key again -> same result with
                                  "duplicate":true and NO new journal record.
                                  Same id with no key -> executes again and appends
                                  a new record (blind retry duplicates).
  POST /hold {"id"}            -> computes the reply and queues it in RAM only
                                  (never written to disk), returns
                                  {"id","result","queued":true}
  GET  /held                   -> 200 {"held": [ids in queue order]}
  POST /flush                  -> writes held replies to the journal as records
                                  (op="hold", key=null), clears the RAM queue,
                                  returns {"flushed": n, "ids": [...]}
  GET  /journal                -> 200 {"records": [...]} (all records, seq order)

Patch mode (--dedupe-by-id or JOURNAL_DEDUPE_BY_ID=1) is off by default and is
used only for the Uchron-style patched branch: a blind retry (same id, no key)
returns the existing record's result with "duplicate":true and appends nothing.

The service is deliberately small and deterministic so a memory-warm fork and a
cold-restored fork can be compared on exact record IDs and responses.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_JOURNAL_PATH = "/var/lib/journal/journal.log"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
ENV_JOURNAL_PATH = "JOURNAL_PATH"
ENV_PORT = "JOURNAL_PORT"
ENV_HOST = "JOURNAL_HOST"


def compute_result(op_id: str, _key: str | None, op: str) -> dict:
    """Deterministic result for an operation (same id+op -> same result)."""
    receipt = hashlib.sha256(
        ("journal-v1|%s|%s" % (op_id, op)).encode("utf-8")
    ).hexdigest()[:16]
    verb, sep, arg = op.partition(":")
    if verb == "charge":
        try:
            amount = int(arg) if sep else 0
        except ValueError:
            amount = 0
        return {"kind": "charge", "amount": amount, "receipt": receipt}
    if verb == "reserve":
        try:
            qty = int(arg) if sep else 0
        except ValueError:
            qty = 0
        return {"kind": "reserve", "qty": qty, "receipt": receipt}
    if verb == "refund":
        try:
            amount = int(arg) if sep else 0
        except ValueError:
            amount = 0
        return {"kind": "refund", "amount": amount, "receipt": receipt}
    if verb == "note":
        return {"kind": "note", "text": arg if sep else "", "receipt": receipt}
    if verb == "fail":
        return {"kind": "fail", "reason": arg if sep else "", "receipt": receipt}
    return {"kind": "echo", "op": op, "receipt": receipt}


def compute_hold_result(op_id: str) -> dict:
    token = hashlib.sha256(("journal-v1-hold|%s" % op_id).encode("utf-8")).hexdigest()[:16]
    return {"kind": "hold", "token": token}


def op_status(op: str) -> str:
    return "rejected" if op.startswith("fail:") or op == "fail" else "ok"


class JournalStore:
    """Append-only, fsynced JSONL journal with an in-memory key index."""

    def __init__(self, path: str, dedupe_by_id: bool = False) -> None:
        self.path = os.path.abspath(path)
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.lock = threading.Lock()
        self.dedupe_by_id = dedupe_by_id
        self.records: list[dict] = []
        self.by_key: dict[str, dict] = {}
        self.by_id: dict[str, dict] = {}
        self.held: dict[str, dict] = {}
        self._needs_newline = False
        self._load_existing()
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)

    def _load_existing(self) -> None:
        if not os.path.exists(self.path):
            return
        with open(self.path, "rb") as fh:
            data = fh.read()
        self._needs_newline = bool(data) and not data.endswith(b"\n")
        for raw in data.split(b"\n"):
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if not isinstance(rec, dict) or "seq" not in rec:
                continue
            self.records.append(rec)
            key = rec.get("key")
            if isinstance(key, str) and key and key not in self.by_key:
                self.by_key[key] = rec
            rec_id = rec.get("id")
            if isinstance(rec_id, str) and rec_id and rec_id not in self.by_id:
                self.by_id[rec_id] = rec

    def next_seq(self) -> int:
        if not self.records:
            return 1
        return max(int(r.get("seq", 0)) for r in self.records) + 1

    def _append_locked(self, op_id: str, key: str | None, op: str, result: dict, status: str) -> dict:
        record = {
            "seq": self.next_seq(),
            "id": op_id,
            "key": key if key else None,
            "op": op,
            "result": result,
            "status": status,
        }
        payload = json.dumps(record, separators=(",", ":"), sort_keys=False).encode("utf-8")
        if self._needs_newline:
            payload = b"\n" + payload
            self._needs_newline = False
        os.write(self.fd, payload + b"\n")
        os.fsync(self.fd)
        self.records.append(record)
        if isinstance(key, str) and key and key not in self.by_key:
            self.by_key[key] = record
        if op_id and op_id not in self.by_id:
            self.by_id[op_id] = record
        return record

    def apply_op(self, op_id: str, key: str | None, op: str) -> tuple[dict, bool]:
        with self.lock:
            if isinstance(key, str) and key:
                existing = self.by_key.get(key)
                if existing is not None:
                    return {"id": op_id, "result": existing["result"], "duplicate": True}, True
            if self.dedupe_by_id:
                # Patch mode (Uchron-style patched branch): treat id as the
                # idempotency key for blind retries (no key given).
                existing = self.by_id.get(op_id)
                if existing is not None:
                    return {"id": op_id, "result": existing["result"], "duplicate": True}, True
            result = compute_result(op_id, key, op)
            self._append_locked(op_id, key, op, result, op_status(op))
            return {"id": op_id, "result": result, "duplicate": False}, False

    def hold(self, op_id: str) -> dict:
        with self.lock:
            if op_id not in self.held:
                self.held[op_id] = compute_hold_result(op_id)
            return self.held[op_id]

    def held_ids(self) -> list[str]:
        with self.lock:
            return list(self.held.keys())

    def flush(self) -> tuple[int, list[str]]:
        with self.lock:
            ids = list(self.held.keys())
            for op_id in ids:
                self._append_locked(op_id, None, "hold", self.held[op_id], "ok")
            self.held.clear()
            return len(ids), ids

    def snapshot(self) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.records]

    def close(self) -> None:
        try:
            os.fsync(self.fd)
        except OSError:
            pass
        try:
            os.close(self.fd)
        except OSError:
            pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "twin-journal-fixture/1"
    verbose = False

    def log_message(self, fmt: str, *args: object) -> None:  # noqa: A003
        if self.verbose:
            sys.stderr.write("[journal_app] " + (fmt % args) + "\n")
            sys.stderr.flush()

    def _send(self, status: int, body: dict) -> None:
        data = json.dumps(body, separators=(",", ":"), sort_keys=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict | None:
        length = self.headers.get("Content-Length")
        if length is None:
            return {}
        try:
            n = int(length)
        except ValueError:
            return None
        if n < 0 or n > 1024 * 1024:
            return None
        raw = self.rfile.read(n)
        if not raw:
            return {}
        try:
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return body if isinstance(body, dict) else None

    def _path(self) -> str:
        return self.path.split("?", 1)[0]

    def do_GET(self) -> None:  # noqa: N802
        store: JournalStore = self.server.store  # type: ignore[attr-defined]
        path = self._path()
        if path == "/health":
            self._send(200, {"ok": True})
        elif path == "/held":
            self._send(200, {"held": store.held_ids()})
        elif path == "/journal":
            self._send(200, {"records": store.snapshot()})
        else:
            self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        store: JournalStore = self.server.store  # type: ignore[attr-defined]
        path = self._path()
        body = self._read_json()
        if body is None:
            self._send(400, {"error": "invalid_json"})
            return
        if path == "/op":
            op_id = body.get("id")
            op = body.get("op")
            key = body.get("key")
            if not isinstance(op_id, str) or not op_id or not isinstance(op, str):
                self._send(400, {"error": "id_and_op_required"})
                return
            if key is not None and not isinstance(key, str):
                self._send(400, {"error": "key_must_be_string_or_null"})
                return
            response, _ = store.apply_op(op_id, key, op)
            self._send(200, response)
        elif path == "/hold":
            op_id = body.get("id")
            if not isinstance(op_id, str) or not op_id:
                self._send(400, {"error": "id_required"})
                return
            result = store.hold(op_id)
            self._send(200, {"id": op_id, "result": result, "queued": True})
        elif path == "/flush":
            count, ids = store.flush()
            self._send(200, {"flushed": count, "ids": ids})
        else:
            self._send(404, {"error": "not_found"})

    def do_PUT(self) -> None:  # noqa: N802
        self._send(405, {"error": "method_not_allowed"})

    def do_DELETE(self) -> None:  # noqa: N802
        self._send(405, {"error": "method_not_allowed"})


class JournalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], store: JournalStore, verbose: bool = False):
        super().__init__(address, Handler)
        self.store = store
        Handler.verbose = verbose


def make_server(host: str, port: int, journal_path: str, verbose: bool = False,
                dedupe_by_id: bool = False) -> JournalServer:
    store = JournalStore(journal_path, dedupe_by_id=dedupe_by_id)
    return JournalServer((host, port), store, verbose=verbose)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benign synthetic journal service (Virtax Twin fixture)")
    parser.add_argument("--host", default=os.environ.get(ENV_HOST, DEFAULT_HOST))
    parser.add_argument("--port", type=int, default=int(os.environ.get(ENV_PORT, str(DEFAULT_PORT))))
    parser.add_argument(
        "--journal",
        default=os.environ.get(ENV_JOURNAL_PATH, DEFAULT_JOURNAL_PATH),
        help="append-only journal file (default %s; env %s)" % (DEFAULT_JOURNAL_PATH, ENV_JOURNAL_PATH),
    )
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument(
        "--dedupe-by-id",
        action="store_true",
        default=os.environ.get("JOURNAL_DEDUPE_BY_ID", "").strip().lower() in ("1", "true", "yes"),
        help="patch mode for the Uchron-style patched branch: dedupe /op by id even without a key "
             "(default off; env JOURNAL_DEDUPE_BY_ID)",
    )
    args = parser.parse_args(argv)

    try:
        server = make_server(args.host, args.port, args.journal, verbose=args.verbose,
                             dedupe_by_id=args.dedupe_by_id)
    except OSError as exc:
        sys.stderr.write("journal_app: cannot bind %s:%s: %s\n" % (args.host, args.port, exc))
        return 1

    actual_host, actual_port = server.server_address[0], server.server_address[1]

    def _shutdown(signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(
        "JOURNAL_APP_READY host=%s port=%d journal=%s"
        % (actual_host, actual_port, os.path.abspath(args.journal)),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        server.store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

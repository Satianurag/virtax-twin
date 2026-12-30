#!/usr/bin/env python3
"""External witness relay for the 2-VM consistent-cut lab experiment (Virtax Twin).

Runs as a third guest VM (or a host process when reachable): listens for A and B,
forwards FIFO per direction, logs every message as JSONL with a monotonic
`witness_recv_step`, and exposes an HTTP control/status/log interface for the
host controller.

Message line (TCP, newline-delimited JSON):
  {"type":"hello","role":"A"|"B","run_id":"..."}
  {"type":"msg","from":"A","to":"B","seq":n,"nonce":"..."}
  {"type":"ack","from":"A","to":"B","seq":n,"witness_recv_step":k}
Log entry:
  {"from":"A","to":"B","seq":n,"nonce":"...","witness_recv_step":k,
   "forwarded":true,"witness_wall_ms":...,"run_id":"..."}
HTTP (default port 18801):
  GET /health | /status  -> counters, connections, pending_forward, log sha256
  GET /log               -> raw JSONL log
  POST /reset {"run_id": "..."} -> clear log/state and drop connections

Stdlib only; benign synthetic traffic.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCHEMA = "twin-efix7-witness-v1"


def now_ms() -> int:
    return int(time.time() * 1000)


class Witness:
    def __init__(self, log_path: str, run_id: str = ""):
        self.lock = threading.Lock()
        self.write_lock = threading.Lock()
        self.log_path = log_path
        os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
        self.run_id = run_id
        self.step = 0
        self.conns: dict[str, socket.socket] = {}
        self.pending: dict[str, deque] = {"A": deque(), "B": deque()}
        self.received = {"A": 0, "B": 0}
        self.forwarded = {"A": 0, "B": 0}
        self.log_fh = None
        self._open_log()

    def _open_log(self) -> None:
        if self.log_fh is not None:
            try:
                self.log_fh.close()
            except Exception:
                pass
        with open(self.log_path, "w", encoding="utf-8") as fh:
            fh.write("")
        self.log_fh = open(self.log_path, "a", encoding="utf-8")

    def _log_entry(self, entry: dict) -> None:
        self.log_fh.write(json.dumps(entry, separators=(",", ":"), sort_keys=False) + "\n")
        self.log_fh.flush()

    def _send_line(self, sock: socket.socket, obj_or_line) -> None:
        if isinstance(obj_or_line, str):
            line = obj_or_line if obj_or_line.endswith("\n") else obj_or_line + "\n"
        else:
            line = json.dumps(obj_or_line, separators=(",", ":")) + "\n"
        with self.write_lock:
            sock.sendall(line.encode("utf-8"))

    def log_bytes(self) -> bytes:
        try:
            with open(self.log_path, "rb") as fh:
                return fh.read()
        except OSError:
            return b""

    def status(self) -> dict:
        with self.lock:
            data = self.log_bytes()
            return {
                "ok": True,
                "schema": SCHEMA,
                "run_id": self.run_id,
                "pid": os.getpid(),
                "step": self.step,
                "connections": {"A": "A" in self.conns, "B": "B" in self.conns},
                "pending_forward": len(self.pending["A"]) + len(self.pending["B"]),
                "received_from": dict(self.received),
                "forwarded_to": dict(self.forwarded),
                "log_lines": data.count(b"\n"),
                "log_bytes": len(data),
                "log_sha256": hashlib.sha256(data).hexdigest(),
                "log_path": self.log_path,
                "wall_ms": now_ms(),
            }

    def reset(self, run_id: str) -> dict:
        with self.lock:
            old = list(self.conns.values())
            self.conns = {}
            self.step = 0
            self.pending = {"A": deque(), "B": deque()}
            self.received = {"A": 0, "B": 0}
            self.forwarded = {"A": 0, "B": 0}
            self.run_id = run_id or ""
            self._open_log()
        for sock in old:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        return self.status()

    def handle_hello(self, role: str, sock: socket.socket) -> None:
        with self.lock:
            old = self.conns.get(role)
            self.conns[role] = sock
        if old is not None and old is not sock:
            try:
                old.close()
            except Exception:
                pass
        try:
            self._send_line(sock, {"type": "hello_ack", "role": role, "run_id": self.run_id})
        except Exception:
            return
        while True:
            with self.lock:
                if not self.pending[role]:
                    break
                item = self.pending[role].popleft()
            try:
                self._send_line(sock, item["line"])
            except Exception:
                with self.lock:
                    self.pending[role].appendleft(item)
                break
            with self.lock:
                self._log_entry(item["entry"])
                self.forwarded[role] += 1
            try:
                self._send_line(item["sender"], {
                    "type": "ack",
                    "from": item["entry"]["from"],
                    "to": item["entry"]["to"],
                    "seq": item["entry"]["seq"],
                    "witness_recv_step": item["entry"]["witness_recv_step"],
                })
            except Exception:
                pass

    def handle_msg(self, role: str, sock: socket.socket, msg: dict) -> None:
        dst = "B" if role == "A" else "A"
        if msg.get("from") != role or msg.get("to") != dst:
            return
        try:
            seq = int(msg.get("seq"))
        except (TypeError, ValueError):
            return
        nonce = str(msg.get("nonce") or "")
        line = json.dumps(
            {"type": "msg", "from": role, "to": dst, "seq": seq, "nonce": nonce},
            separators=(",", ":"),
        ) + "\n"
        with self.lock:
            self.step += 1
            step = self.step
            self.received[role] += 1
            entry = {
                "from": role,
                "to": dst,
                "seq": seq,
                "nonce": nonce,
                "witness_recv_step": step,
                "forwarded": True,
                "witness_wall_ms": now_ms(),
                "run_id": self.run_id,
            }
            peer = self.conns.get(dst)
            if peer is None:
                self.pending[dst].append({"entry": entry, "line": line, "sender": sock})
                return
            try:
                self._send_line(peer, line)
            except Exception:
                self.conns.pop(dst, None)
                self.pending[dst].append({"entry": entry, "line": line, "sender": sock})
                return
            self._log_entry(entry)
            self.forwarded[dst] += 1
        try:
            self._send_line(sock, {
                "type": "ack",
                "from": role,
                "to": dst,
                "seq": seq,
                "witness_recv_step": step,
            })
        except Exception:
            pass

    def drop_conn(self, role: str, sock: socket.socket) -> None:
        with self.lock:
            if self.conns.get(role) is sock:
                self.conns.pop(role, None)


def serve_conn(witness: Witness, sock: socket.socket, addr) -> None:
    role = None
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        buf = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    msg = json.loads(raw.decode("utf-8"))
                except Exception:
                    continue
                mtype = msg.get("type")
                if mtype == "hello":
                    role = str(msg.get("role") or "")
                    if role in ("A", "B"):
                        witness.handle_hello(role, sock)
                elif mtype == "msg" and role in ("A", "B"):
                    witness.handle_msg(role, sock, msg)
    except Exception:
        pass
    finally:
        if role in ("A", "B"):
            witness.drop_conn(role, sock)
        try:
            sock.close()
        except Exception:
            pass


def make_handler(witness: Witness):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # noqa: A003
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/health", "/status"):
                self._send(200, (json.dumps(witness.status(), indent=2) + "\n").encode("utf-8"))
            elif path == "/log":
                self._send(200, witness.log_bytes(), "text/plain; charset=utf-8")
            else:
                self._send(404, b'{"error":"not_found"}\n')

        def do_POST(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                body = {}
            if path == "/reset":
                self._send(200, (json.dumps(witness.reset(str(body.get("run_id") or "")), indent=2) + "\n").encode("utf-8"))
            else:
                self._send(404, b'{"error":"not_found"}\n')

    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Consistent-cut lab witness relay")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=18800)
    ap.add_argument("--http-port", type=int, default=18801)
    ap.add_argument("--log", default="/var/lib/efix7/witness.jsonl")
    ap.add_argument("--run-id", default="")
    args = ap.parse_args(argv)
    witness = Witness(args.log, args.run_id)
    httpd = ThreadingHTTPServer((args.bind, args.http_port), make_handler(witness))
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.bind, args.port))
    srv.listen(16)
    print("WITNESS_READY port=%d http_port=%d log=%s pid=%d" % (
        args.port, args.http_port, args.log, os.getpid()), flush=True)
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=serve_conn, args=(witness, conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Benign sequenced-message app for the 2-VM consistent-cut lab (Virtax Twin).

Runs inside guest VM A or B (stdlib Python 3). Connects to the external witness
relay, exchanges sequenced messages (`A->B:<seq>:<nonce>` / `B->A:<seq>:<nonce>`),
keeps in-memory counters (`sent_to_peer`, `recv_from_peer`, last sequence numbers)
and appends every send/receive event to a fsynced local disk journal.

Counters advance only when the witness acknowledges a sent message (witness
logged and forwarded it), so a fork of a captured point on an isolated network
cannot advance its counters (its stale witness connection cannot be acked and the
witness is unreachable from the fork network).

HTTP control interface (default 0.0.0.0:8790):
  GET  /health   -> {"ok":true,...}
  GET  /status   -> counters, in_flight, paused/paused_ack, seqs, boot_id, pid
  POST /pause    -> stop initiating new sends, drain in-flight receives, ack
  POST /resume   -> resume traffic
  GET  /journal  -> parsed journal events + raw sha256
  POST /shutdown -> stop process (used by the controller between runs)

Role A sends one A->B message every --interval-ms. Role B replies B->A after
receiving each A->B message.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import select
import signal
import socket
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCHEMA = "twin-efix7-app-status-v1"


def now_ms() -> int:
    return int(time.time() * 1000)


def read_text(path: str, default: str = "") -> str:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return default


def boot_id() -> str:
    return read_text("/proc/sys/kernel/random/boot_id", "none")


def uptime_s() -> float | None:
    raw = read_text("/proc/uptime", "")
    if not raw:
        return None
    try:
        return float(raw.split()[0])
    except (ValueError, IndexError):
        return None


def make_nonce(seed: str, role: str, seq: int) -> str:
    digest = hashlib.sha256(("%s:%s:%d" % (seed, role, seq)).encode("utf-8")).hexdigest()
    return "EFIX7_%s_%s" % (role, digest[:16])


class App:
    def __init__(self, args):
        self.args = args
        self.role = args.role
        self.peer = "B" if self.role == "A" else "A"
        self.run_id = args.run_id
        self.seed = str(args.seed)
        self.journal_path = args.journal
        os.makedirs(os.path.dirname(self.journal_path) or ".", exist_ok=True)
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.sent_to_peer = 0
        self.recv_from_peer = 0
        self.last_sent_seq = 0
        self.last_recv_seq = 0
        self.paused = False
        self.pause_requested = False
        self.paused_ack = False
        self.pending_send = None
        self.pending_since_ms = 0
        self.pending_payload = None
        self.pending_meta = None
        self.reply_queue: deque = deque()
        self.connected = False
        self.last_error = ""
        self.last_recv_ms = 0
        self.last_event_ms = now_ms()
        self.journal_events = 0
        self.stop = False
        self.journal_fh = open(self.journal_path, "a", encoding="utf-8")
        self._journal({"event": "start", "role": self.role, "run_id": self.run_id,
                       "seed": self.seed, "pid": os.getpid(), "boot_id": boot_id(),
                       "witness": "%s:%d" % (args.witness_host, args.witness_port),
                       "wall_ms": now_ms()})

    def _journal(self, event: dict) -> None:
        self.journal_fh.write(json.dumps(event, separators=(",", ":"), sort_keys=False) + "\n")
        self.journal_fh.flush()
        os.fsync(self.journal_fh.fileno())
        self.journal_events += 1

    def in_flight_locked(self) -> int:
        if self.role == "A":
            return self.sent_to_peer - self.recv_from_peer
        return self.recv_from_peer - self.sent_to_peer

    def status(self) -> dict:
        with self.lock:
            inflight = self.in_flight_locked()
            return {
                "ok": True,
                "schema": SCHEMA,
                "role": self.role,
                "run_id": self.run_id,
                "seed": self.seed,
                "pid": os.getpid(),
                "boot_id": boot_id(),
                "uptime_s": uptime_s(),
                "witness": "%s:%d" % (self.args.witness_host, self.args.witness_port),
                "connected": self.connected,
                "paused": self.paused,
                "pause_requested": self.pause_requested,
                "paused_ack": self.paused_ack,
                "sent_to_peer": self.sent_to_peer,
                "recv_from_peer": self.recv_from_peer,
                "last_sent_seq": self.last_sent_seq,
                "last_recv_seq": self.last_recv_seq,
                "pending_send_seq": self.pending_send,
                "reply_queue_len": len(self.reply_queue),
                "in_flight": inflight,
                "journal_events": self.journal_events,
                "journal_path": self.journal_path,
                "last_error": self.last_error,
                "wall_ms": now_ms(),
            }

    def request_pause(self, timeout_s: float = 10.0) -> dict:
        deadline = time.time() + timeout_s
        with self.cond:
            self.paused = True
            self.pause_requested = True
            self.paused_ack = False
            self.cond.notify_all()
            while not self.paused_ack and not self.stop:
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                self.cond.wait(timeout=min(remaining, 0.2))
        return self.status()

    def resume(self) -> dict:
        with self.cond:
            self.paused = False
            self.pause_requested = False
            self.paused_ack = False
            self.last_event_ms = now_ms()
            self.cond.notify_all()
        return self.status()

    def request_shutdown(self) -> dict:
        with self.cond:
            self.stop = True
            self.cond.notify_all()
        return self.status()

    def _send_line(self, sock: socket.socket, obj: dict) -> None:
        sock.sendall((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))

    def _handle_ack(self, seq: int, sock: socket.socket, next_send_ref: list) -> None:
        now = now_ms()
        with self.cond:
            if self.pending_send != seq:
                return
            self.pending_send = None
            self.pending_payload = None
            self.pending_meta = None
            self.sent_to_peer += 1
            self.last_sent_seq = seq
            self.last_event_ms = now
            self._journal({"event": "send_to_peer", "role": self.role, "seq": seq,
                           "nonce": make_nonce(self.seed, self.role, seq), "to": self.peer,
                           "run_id": self.run_id, "wall_ms": now})
            if self.role == "A":
                next_send_ref[0] = now + self.args.interval_ms
            self.cond.notify_all()

    def _handle_msg(self, msg: dict, sock: socket.socket) -> None:
        now = now_ms()
        try:
            seq = int(msg.get("seq"))
        except (TypeError, ValueError):
            return
        nonce = str(msg.get("nonce") or "")
        with self.cond:
            self.recv_from_peer += 1
            self.last_recv_seq = seq
            self.last_recv_ms = now
            self.last_event_ms = now
            self._journal({"event": "recv_from_peer", "role": self.role, "seq": seq,
                           "nonce": nonce, "from": self.peer, "run_id": self.run_id,
                           "wall_ms": now})
            if self.role == "B":
                self.reply_queue.append((seq, nonce))
            self.cond.notify_all()

    def _start_send(self, sock: socket.socket, next_send_ref: list) -> None:
        now = now_ms()
        with self.cond:
            if self.pending_send is not None or not self.connected:
                return
            if self.role == "A":
                if self.paused or self.pause_requested or now < next_send_ref[0]:
                    return
                seq = self.sent_to_peer + 1
                nonce = make_nonce(self.seed, self.role, seq)
                payload = {"type": "msg", "from": self.role, "to": self.peer, "seq": seq, "nonce": nonce}
                meta = None
            else:
                if not self.reply_queue:
                    return
                peer_seq, peer_nonce = self.reply_queue[0]
                seq = self.sent_to_peer + 1
                nonce = make_nonce(self.seed, self.role, seq)
                payload = {"type": "msg", "from": self.role, "to": self.peer, "seq": seq, "nonce": nonce}
                meta = {"peer_seq": peer_seq, "peer_nonce": peer_nonce}
            self.pending_send = seq
            self.pending_payload = payload
            self.pending_meta = meta
            self.pending_since_ms = now
        try:
            self._send_line(sock, payload)
            if self.role == "B":
                with self.cond:
                    if self.reply_queue and self.reply_queue[0][0] == peer_seq:
                        self.reply_queue.popleft()
        except Exception as exc:  # noqa: BLE001
            with self.cond:
                self.pending_send = None
                self.pending_payload = None
                self.pending_meta = None
                self.last_error = "send_failed:%s" % exc
            raise

    def _check_pause_ack(self) -> None:
        now = now_ms()
        with self.cond:
            if not self.pause_requested or self.paused_ack:
                return
            quiet_ok = (now - max(self.last_recv_ms, self.last_event_ms)) >= self.args.quiet_ms
            if self.pending_send is None and self.in_flight_locked() == 0 and quiet_ok:
                self.paused_ack = True
                self.cond.notify_all()

    def _timeout_pending(self, sock: socket.socket, next_send_ref: list) -> None:
        now = now_ms()
        timed_out = False
        with self.cond:
            if self.pending_send is not None and (now - self.pending_since_ms) > self.args.ack_timeout_ms:
                timed_out = True
                meta = self.pending_meta
                self.pending_send = None
                self.pending_payload = None
                self.pending_meta = None
                self.last_error = "ack_timeout"
                if self.role == "B" and meta is not None:
                    self.reply_queue.appendleft((meta["peer_seq"], meta["peer_nonce"]))
        if timed_out:
            try:
                sock.close()
            except Exception:
                pass

    def _consume_lines(self, buf: bytes, sock: socket.socket, next_send_ref: list) -> bytes:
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
            if mtype == "ack":
                try:
                    self._handle_ack(int(msg.get("seq")), sock, next_send_ref)
                except Exception:
                    pass
            elif mtype == "msg":
                if msg.get("from") == self.peer and msg.get("to") == self.role:
                    self._handle_msg(msg, sock)
        return buf

    def run(self) -> int:
        sock = None
        buf = b""
        next_send_ref = [now_ms()]
        while True:
            with self.lock:
                if self.stop:
                    break
            if sock is None:
                try:
                    s = socket.create_connection((self.args.witness_host, self.args.witness_port), timeout=1.0)
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    s.settimeout(None)
                    self._send_line(s, {"type": "hello", "role": self.role, "run_id": self.run_id,
                                        "seed": self.seed, "pid": os.getpid()})
                    s.settimeout(2.0)
                    hello_buf = b""
                    while b"\n" not in hello_buf:
                        chunk = s.recv(4096)
                        if not chunk:
                            raise ConnectionError("witness closed before hello_ack")
                        hello_buf += chunk
                    line, rest = hello_buf.split(b"\n", 1)
                    ack = json.loads(line.decode("utf-8"))
                    if ack.get("type") != "hello_ack":
                        raise ConnectionError("unexpected witness greeting")
                    buf = rest
                    s.settimeout(None)
                    sock = s
                    with self.cond:
                        self.connected = True
                        self.last_error = ""
                        next_send_ref[0] = now_ms()
                        self.cond.notify_all()
                    buf = self._consume_lines(buf, sock, next_send_ref)
                except Exception as exc:  # noqa: BLE001
                    with self.cond:
                        self.connected = False
                        self.last_error = "connect_failed:%s" % exc
                    try:
                        if 's' in locals() and s is not None:
                            s.close()
                    except Exception:
                        pass
                    time.sleep(0.15)
                    continue
            # connected: select for readability with short timeout
            try:
                rlist, _w, _x = select.select([sock], [], [], 0.02)
            except Exception:
                rlist = []
            if rlist:
                try:
                    chunk = sock.recv(65536)
                except Exception:
                    chunk = b""
                if not chunk:
                    with self.cond:
                        self.connected = False
                        self.last_error = "witness_disconnected"
                    try:
                        sock.close()
                    except Exception:
                        pass
                    sock = None
                    buf = b""
                    time.sleep(0.1)
                    continue
                buf += chunk
                buf = self._consume_lines(buf, sock, next_send_ref)
            try:
                self._start_send(sock, next_send_ref)
            except Exception:
                with self.cond:
                    self.connected = False
                try:
                    sock.close()
                except Exception:
                    pass
                sock = None
                buf = b""
                time.sleep(0.1)
                continue
            self._timeout_pending(sock, next_send_ref)
            with self.lock:
                if not self.connected:
                    sock = None
            self._check_pause_ack()
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass
        return 0


def make_handler(app: App):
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

        def _json(self, code: int, obj) -> None:
            self._send(code, (json.dumps(obj, indent=2) + "\n").encode("utf-8"))

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/health":
                st = app.status()
                self._json(200, {"ok": True, "role": st["role"], "run_id": st["run_id"], "pid": st["pid"]})
            elif path == "/status":
                self._json(200, app.status())
            elif path == "/journal":
                try:
                    raw = open(app.journal_path, "rb").read()
                except OSError:
                    raw = b""
                events = []
                for line in raw.decode("utf-8", "replace").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        events.append(json.loads(line))
                    except Exception:
                        events.append({"raw": line})
                self._json(200, {
                    "ok": True,
                    "role": app.role,
                    "run_id": app.run_id,
                    "path": app.journal_path,
                    "raw_sha256": hashlib.sha256(raw).hexdigest(),
                    "raw_bytes": len(raw),
                    "events": events,
                })
            else:
                self._json(404, {"error": "not_found"})

        def do_POST(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                body = {}
            if path == "/pause":
                timeout = float(body.get("timeout_s") or 10.0)
                st = app.request_pause(timeout)
                st["pause_ack"] = st.get("paused_ack") is True
                self._json(200, st)
            elif path == "/resume":
                self._json(200, app.resume())
            elif path == "/shutdown":
                st = app.request_shutdown()
                self._json(200, {"ok": True, "shutting_down": True, "role": st["role"], "run_id": st["run_id"]})
            else:
                self._json(404, {"error": "not_found"})

    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Consistent-cut lab sequence app (role A or B)")
    ap.add_argument("--role", choices=["A", "B"], required=True)
    ap.add_argument("--run-id", default="efix7")
    ap.add_argument("--seed", default="1")
    ap.add_argument("--witness-host", required=True)
    ap.add_argument("--witness-port", type=int, default=18800)
    ap.add_argument("--http-host", default="0.0.0.0")
    ap.add_argument("--http-port", type=int, default=8790)
    ap.add_argument("--interval-ms", type=int, default=200)
    ap.add_argument("--quiet-ms", type=int, default=150)
    ap.add_argument("--ack-timeout-ms", type=int, default=2000)
    ap.add_argument("--journal", default="/var/lib/efix7/journal.jsonl")
    args = ap.parse_args(argv)
    app = App(args)
    httpd = ThreadingHTTPServer((args.http_host, args.http_port), make_handler(app))
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def handle_signal(_signum, _frame):
        with app.cond:
            app.stop = True
            app.cond.notify_all()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    print("APP_READY role=%s run_id=%s http_port=%d journal=%s pid=%d" % (
        args.role, args.run_id, args.http_port, args.journal, os.getpid()), flush=True)
    try:
        app.run()
    finally:
        try:
            httpd.shutdown()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

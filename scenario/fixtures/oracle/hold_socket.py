#!/usr/bin/env python3
"""Hold-open TCP connection fixture for deterministic socket-state truth (Virtax Twin).

Alternative to SIGSTOP-freezing the beacon mid-connect: a benign client opens a
TCP connection to a benign listener that accepts and never replies, then sleeps
holding the socket ESTABLISHED. The oracle then expects an ESTABLISHED socket
for the client pid toward <listener ip>:<port> in linux.sockstat.

Benign and loopback/lab-only: one text line, no protocol, no replies, no shell.
stdlib only.

  # on the mock-C2 / listener machine (or loopback for tests)
  python3 hold_socket.py listen --host 0.0.0.0 --port 4444 [--log /var/log/hold_listener.jsonl]

  # on the victim (or in the fixture harness)
  python3 hold_socket.py connect --host 10.64.0.2 --port 4444 --nonce TWIN_HOLD_abc123 --ttl 3600
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import signal
import socket
import sys
import threading
import time


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_line(path: str | None, record: dict) -> None:
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    except OSError:
        pass


def cmd_listen(args) -> int:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(16)
    host, port = srv.getsockname()[0], srv.getsockname()[1]
    stop = threading.Event()

    def _stop(_signum, _frame):
        stop.set()
        try:
            srv.close()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    def handle(conn: socket.socket, peer) -> None:
        try:
            conn.settimeout(None)
            buf = b""
            while len(buf) < 4096:
                chunk = conn.recv(4096 - len(buf))
                if not chunk:
                    break
                buf += chunk
                if b"\n" in buf:
                    break
            line = buf.decode("utf-8", "replace").strip()
            log_line(
                args.log,
                {
                    "time_utc": now_utc(),
                    "event": "accepted_holding",
                    "peer": "%s:%s" % peer,
                    "line": line,
                },
            )
            # Hold the connection open without replying until the peer closes.
            while not stop.is_set():
                time.sleep(0.25)
                try:
                    conn.settimeout(0.01)
                    data = conn.recv(1)
                    if data == b"":
                        break
                except socket.timeout:
                    continue
                except OSError:
                    break
        finally:
            try:
                conn.close()
            except OSError:
                pass

    print("HOLD_LISTENER_READY host=%s port=%d log=%s" % (host, port, args.log or ""), flush=True)
    try:
        while not stop.is_set():
            try:
                conn, peer = srv.accept()
            except OSError:
                break
            threading.Thread(target=handle, args=(conn, peer), daemon=True).start()
    finally:
        try:
            srv.close()
        except OSError:
            pass
    return 0


def cmd_connect(args) -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10.0)
    try:
        sock.connect((args.host, args.port))
    except OSError as exc:
        sys.stderr.write("hold_socket: connect failed: %s\n" % exc)
        return 1
    local = "%s:%d" % sock.getsockname()[:2]
    remote = "%s:%d" % sock.getpeername()[:2]
    line = "TWIN-HOLD-CONNECTION v1 nonce=%s pid=%d\n" % (args.nonce, os.getpid())
    sock.sendall(line.encode("utf-8"))
    stop = threading.Event()

    def _stop(_signum, _frame):
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    log_line(
        args.log,
        {
            "time_utc": now_utc(),
            "event": "connected_holding",
            "pid": os.getpid(),
            "local": local,
            "remote": remote,
            "nonce": args.nonce,
        },
    )
    print(
        "HOLD_CONNECT_READY pid=%d local=%s remote=%s nonce=%s ttl=%d"
        % (os.getpid(), local, remote, args.nonce, args.ttl),
        flush=True,
    )
    deadline = time.time() + max(1, args.ttl)
    try:
        while not stop.is_set() and time.time() < deadline:
            time.sleep(0.1)
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benign hold-open TCP connection fixture")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_l = sub.add_parser("listen")
    p_l.add_argument("--host", default="127.0.0.1")
    p_l.add_argument("--port", type=int, default=4444)
    p_l.add_argument("--log", default=None)
    p_c = sub.add_parser("connect")
    p_c.add_argument("--host", default="127.0.0.1")
    p_c.add_argument("--port", type=int, default=4444)
    p_c.add_argument("--nonce", default="TWIN_HOLD_DEFAULT")
    p_c.add_argument("--ttl", type=int, default=3600)
    p_c.add_argument("--log", default=None)
    args = parser.parse_args(argv)
    if args.cmd == "listen":
        return cmd_listen(args)
    return cmd_connect(args)


if __name__ == "__main__":
    raise SystemExit(main())

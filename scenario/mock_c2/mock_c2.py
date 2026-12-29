#!/usr/bin/env python3
"""Mock C2 listener for the Virtax Twin controlled scenario — BENIGN.

Listens on TCP, appends every received line to a JSONL log, and replies
"ACK TWIN-BENIGN-C2". No real command-and-control, no stage-2 payload, no
code execution. Used to measure the branching-replay differential: the
isolated twin cannot reach this listener; the negative-control twin on the
same network can.
"""

from __future__ import annotations

import argparse
import datetime
import json
import socketserver
import threading


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        peer = "%s:%s" % self.client_address
        line = self.rfile.readline(4096).decode("utf-8", "replace").strip()
        record = {
            "time_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "peer": peer,
            "line": line,
            "action": "ack",
        }
        log_path = getattr(self.server, "log_path", "")
        lock = getattr(self.server, "lock", None)
        if log_path:
            if lock is not None:
                with lock:
                    with open(log_path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(record, sort_keys=True) + "\n")
            else:
                with open(log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True) + "\n")
        self.wfile.write(b"ACK TWIN-BENIGN-C2\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    parser = argparse.ArgumentParser(description="Benign mock C2 listener")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=4444)
    parser.add_argument("--log", default="/tmp/mock_c2.jsonl")
    args = parser.parse_args()

    server = Server((args.host, args.port), Handler)
    server.log_path = args.log  # type: ignore[attr-defined]
    server.lock = threading.Lock()  # type: ignore[attr-defined]
    print(
        "mock C2 (benign) listening on %s:%d log=%s" % (args.host, args.port, args.log),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

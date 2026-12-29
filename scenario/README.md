# Controlled scenario fixtures

Everything in this folder is a **benign, controlled lab scenario** for the Virtax Twin demo and tests.
It contains **no real malware, no exploit payloads, and no real C2**. The "beacon" is a small C program
that opens a TCP connection to a mock listener you run yourself and prints a marker string.

- Design and ground-truth tables: [`../docs/scenario.md`](../docs/scenario.md)
- `beacon/` — compiled benign beacon source, Makefile, Dockerfile (Linux build)
- `mock_c2/` — Python mock C2 listener (logs connections to JSONL, replies `ACK TWIN-BENIGN-C2`)
- `persistence/` — benign cron fixture and installer used to give Volatility/bash-history ground truth
- `rules/` — YARA rule matching the beacon marker and protocol string
- `harness/` — controlled compromise script run inside the victim OCI machine
- `vuln_app/` — vulnerable OSS app choice and pinning procedure (image digest pinned at Gate F)
- `ground_truth.json` — expected findings and `TODO(evidence)` placeholders for measured values

Never run these against a machine you do not own or are not authorized to test. Never commit memory
dumps or real incident data to this repository.

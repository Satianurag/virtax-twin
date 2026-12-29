#!/usr/bin/env bash
# Controlled-scenario persistence installer — BENIGN, runs inside the victim
# OCI machine only. Installs the benign beacon binary + cron fixture so the
# memory/disk analysis has a persistence artifact to find.
set -euo pipefail

BEACON_SRC="${BEACON_SRC:-/tmp/beacon}"
CRON_SRC="${CRON_SRC:-/tmp/twin-beacon.cron}"

mkdir -p /opt/beacon
install -m 0755 "$BEACON_SRC" /opt/beacon/beacon
install -m 0644 "$CRON_SRC" /etc/cron.d/twin-beacon
echo "installed benign beacon at /opt/beacon/beacon and cron fixture at /etc/cron.d/twin-beacon"

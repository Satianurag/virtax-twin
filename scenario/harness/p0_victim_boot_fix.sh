#!/usr/bin/env bash
# DVWA image expects /var/lock/apache2; the vx OCI guest has /var/lock -> /run/lock
# missing, so the image's own `service apache2 start` fails its configtest silently.
# Create the lock dir and start apache (benign; scenario setup only).
set -euo pipefail
mkdir -p /run/lock/apache2 /run/apache2
chown -R www-data:www-data /run/lock/apache2 /run/apache2
chmod 755 /run/lock /run/lock/apache2
if ! pgrep -x apache2 >/dev/null 2>&1; then
  service apache2 start
fi
sleep 1

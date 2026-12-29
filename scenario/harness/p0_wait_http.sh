#!/usr/bin/env bash
# Wait for the victim web app to answer HTTP 200 on 127.0.0.1:80/login.php.
set -u
for i in $(seq 1 60); do
  code=$(timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/80; printf "GET /login.php HTTP/1.0\r\n\r\n" >&3; head -1 <&3' 2>/dev/null | tr -d '\r')
  case "$code" in
    *200*) echo "APP_OK $code"; exit 0 ;;
  esac
  sleep 2
done
echo "APP_FAIL"
exit 1

#!/bin/sh
# Cloud volumes are often mounted as root. Hand /data to the app user, then drop privileges.
set -e
if [ "$(id -u)" = "0" ]; then
  chown -R 10001:10001 /data
  exec setpriv --reuid=10001 --regid=10001 --clear-groups -- "$@"
fi
exec "$@"

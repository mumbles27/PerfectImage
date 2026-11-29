#!/bin/sh
# Removes the PerfectImage service and binary. The data directory
# (/var/lib/perfectimage) and /etc/perfectimage/config.yaml are kept.
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" -ne 0 ]; then
  exec sudo "$0" "$@"
fi
exec ./perfectimage setup --uninstall "$@"

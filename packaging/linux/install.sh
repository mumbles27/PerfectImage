#!/bin/sh
# Installs or upgrades PerfectImage as a systemd service.
# Run: sudo ./install.sh            (asks a few questions)
#      sudo ./install.sh --yes      (accepts the defaults)
# All options: ./perfectimage setup --help
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" -ne 0 ]; then
  exec sudo "$0" "$@"
fi
exec ./perfectimage setup "$@"

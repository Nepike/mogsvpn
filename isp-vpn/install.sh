#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo 'Python 3 is required; use a standard Ubuntu 24.04 cloud image.' >&2
  exit 1
fi
exec python3 ./isp_vpn.py install "$@"

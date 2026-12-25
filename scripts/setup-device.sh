#!/bin/sh
set -eu
kit=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
command -v python3.13 >/dev/null || { echo 'FAIL: install Python 3.13.9 from python.org.' >&2; exit 1; }
exec python3.13 -I "$kit/setup-device.py"

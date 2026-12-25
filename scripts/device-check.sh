#!/bin/sh
set -eu
kit=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
python="$kit/AnchorGate-device/.venv/bin/python"
test -x "$python" || { echo 'FAIL: run setup-device.sh first.' >&2; exit 1; }
"$python" -I "$kit/AnchorGate-device/scripts/device-check.py"
echo 'OK local emulator/logger imports; this check does not contact the gateway.'

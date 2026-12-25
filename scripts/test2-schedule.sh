#!/bin/sh
# One-time systemd --user timer for the Test 2 run: install, show, list, cancel, logs.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ ! -x "$root/.venv/bin/python" ]; then
    echo 'Test 2 needs .venv/bin/python in this checkout. See docs/TEST2.md.' >&2
    exit 1
fi
exec "$root/.venv/bin/python" "$root/scripts/test2_schedule.py" "$@"

#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
for arg do
    if [ "$arg" = --plan ] && [ ! -x "$root/.venv/bin/python" ]; then
        exec python3 "$root/scripts/test2_device.py" "$@"
    fi
done
if [ ! -x "$root/.venv/bin/python" ]; then
    echo 'Test 2 needs .venv/bin/python in this checkout. See docs/TEST2.md.' >&2
    exit 1
fi
exec "$root/.venv/bin/python" "$root/scripts/test2_device.py" "$@"

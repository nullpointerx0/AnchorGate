#!/bin/sh
set -eu
bundle=${1:?Usage: sh scripts/setup-device.sh /absolute/path/p5-demo.bundle}
case "$bundle" in /*) ;; *) echo 'Use an absolute bundle path.' >&2; exit 2;; esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
if [ -n "$(git status --porcelain)" ]; then echo 'Checkout has uncommitted changes; stop.' >&2; exit 1; fi
git fetch "$bundle" refs/heads/main
git checkout --detach FETCH_HEAD
python3 -m venv .venv
.venv/bin/python -m pip install -e .
echo 'Setup complete. Configure OpenCode as described in docs/DEVICE_SETUP.md.'

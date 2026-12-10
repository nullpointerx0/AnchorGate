#!/bin/sh
set -eu
kit=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bundle="$kit/p5-demo.bundle"
test -f "$bundle" || { echo 'FAIL: put p5-demo.bundle beside this script.' >&2; exit 1; }
command -v python3.13 >/dev/null || { echo 'FAIL: install Python 3.13.9 from python.org.' >&2; exit 1; }
python3.13 -c 'import sys; assert sys.version_info[:3] == (3,13,9), "Python 3.13.9 is required"' || exit 1
target="$kit/AnchorGate-device"
test ! -e "$target" || { echo 'FAIL: AnchorGate-device exists; use a fresh kit folder.' >&2; exit 1; }
mkdir "$target"
git -C "$target" init
git -C "$target" fetch "$bundle" refs/heads/main
git -C "$target" checkout --detach FETCH_HEAD
python3.13 -m venv "$target/.venv"
deps=$("$target/.venv/bin/python" -c 'import sys,tomllib; print(" ".join(tomllib.load(open(sys.argv[1],"rb"))["project"]["optional-dependencies"]["device"]))' "$target/pyproject.toml")
# Intentional splitting: dependency specifiers are fixed space-free pyproject values.
"$target/.venv/bin/python" -m pip install $deps
"$target/.venv/bin/python" -m pip install --no-deps -e "$target"
echo 'OK: setup complete. Run device-check.sh with Wi-Fi off.'

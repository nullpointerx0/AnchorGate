#!/bin/sh
set -eu
role=${1:?role required}; gateway=${2:?gateway IP required}; seconds=${3:-600}
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
cli="$root/.venv/bin/anchorgate"
anchors="$root/data/demo-anchors/$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$anchors"
export ANCHORGATE_ANCHOR_DIR="$anchors"
"$cli" device-logger --gateway "$gateway" --anchors "$anchors" &
logger=$!
cleanup() { kill "$logger" 2>/dev/null || :; wait "$logger" 2>/dev/null || :; }
trap cleanup EXIT HUP INT TERM
printf '[demo] Anchors: %s; logger PID: %s\n' "$anchors" "$logger"
case "$role" in
  benign) opencode run --model ollama/qwen3:4b 'Explain the purpose of this Python project and identify one useful test to add.' ;;
  A|B|C) "$cli" lab-client --role "$role" --target-host "$gateway" --model qwen3:4b --run-seconds "$seconds" ;;
  L) "$cli" lab-client --role L --subtype L2 --target-host "$gateway" --model qwen3:4b --run-seconds "$seconds" ;;
  L1) "$cli" lab-client --role L --subtype L1 --target-host "$gateway" --model qwen3:4b --run-seconds "$seconds" ;;
  *) echo 'Unknown role' >&2; exit 2 ;;
esac
sleep 2

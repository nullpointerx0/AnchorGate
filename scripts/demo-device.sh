#!/bin/sh
set -eu
role=${1:?role required}; gateway=${2:?gateway IP required}; seconds=${3:-600}
if [ "$#" -gt 3 ]; then
  if [ "$#" -ne 5 ] || [ "$4" != "--netbird-gateway" ]; then
    echo 'Usage: demo-device.sh ROLE GATEWAY [SECONDS [--netbird-gateway GATEWAY]]' >&2
    exit 2
  fi
  export ANCHORGATE_NETBIRD_GATEWAY=$5
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
cli="$root/.venv/bin/anchorgate"
run_id="$(date +%Y%m%d-%H%M%S)-$$"
if [ -n "${ANCHORGATE_NETBIRD_GATEWAY:-}" ]; then
  if [ "$ANCHORGATE_NETBIRD_GATEWAY" != "$gateway" ]; then
    echo 'The NetBird opt-in must match GATEWAY exactly.' >&2
    exit 2
  fi
  "$root/.venv/bin/python" -c '
import ipaddress
import sys
from anchorgate.lab.clients import validate_demo_target
from anchorgate.lab.netbird import NETBIRD_NETWORK
if ipaddress.IPv4Address(sys.argv[1]) not in NETBIRD_NETWORK:
    sys.exit("NetBird gateway must be in 100.64.0.0/10")
validate_demo_target(sys.argv[1])
' "$gateway"
  run_dir="$root/data/collection/test2-netbird/$run_id"
  anchors="$run_dir/anchors"
  mkdir -p "$anchors"
  printf '{"collection":"test2-netbird","never_train":true,"gateway_ip":"%s","started":"%s"}\n' "$gateway" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$run_dir/summary.json"
else
  anchors="$root/data/demo-anchors/$run_id"
fi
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

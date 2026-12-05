#!/usr/bin/env bash
# Docker smoke test: run the lab for N minutes, then extract -> label -> train -> serve.
#   ./scripts/docker_smoke.sh 8        # 8 minutes of traffic (default 6)
# Numbers produced here only show the pipeline works on mock traffic. They are NOT results.
set -euo pipefail
cd "$(dirname "$0")/.."

MINUTES="${1:-6}"
WINDOW="${WINDOW:-20}"
export TIME_SCALE="${TIME_SCALE:-0.15}"
# NO_BUILD=1 reuses an existing anchorgate:dev image instead of building.
if [ -n "${NO_BUILD:-}" ]; then BUILD_FLAG="--no-build"; else BUILD_FLAG="--build"; fi
run() { echo "+ $*"; "$@"; }

echo "[smoke] cleaning previous lab data"
docker compose down --remove-orphans >/dev/null 2>&1 || true
rm -rf data/pcap data/anchors data/certs data/models data/*.csv data/*.db data/metrics.json

run docker compose up -d "$BUILD_FLAG"
echo "[smoke] generating traffic for ${MINUTES} min (TIME_SCALE=${TIME_SCALE})"
sleep $(( MINUTES * 60 ))
# Stop clients and the gateway so the last pcap is closed and renamed.
run docker compose stop agent-research agent-coding emulator-a emulator-b emulator-c gateway

T="docker compose run --rm tools anchorgate"
run $T extract --pcap-dir /data/pcap --out /data/sessions.csv --flows-out /data/flows.csv --window "$WINDOW"
run $T label --sessions /data/sessions.csv --anchors /data/anchors --out /data/labeled.csv
run $T train --labeled /data/labeled.csv --model-out /data/models/baseline.joblib --metrics-out /data/metrics.json

run docker compose --profile detect up -d --no-build api
N_PCAPS=$(ls data/pcap/*.pcap | wc -l | tr -d ' ')
echo "[smoke] waiting for the API to process all ${N_PCAPS} pcaps"
for _ in $(seq 1 60); do
  if curl -fsS localhost:8080/api/v1/status 2>/dev/null | grep -q "\"pcaps_processed\":${N_PCAPS},"; then break; fi
  sleep 2
done
run curl -fsS localhost:8080/api/v1/status; echo
run curl -fsS "localhost:8080/api/v1/alerts?limit=3"; echo
echo "[smoke] PASS. Stop everything with: docker compose --profile detect down"
echo "[smoke] Reminder: mock traffic only. These numbers are not research results."

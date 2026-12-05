"""External REST API (FastAPI). Spec: docs/API.md, section "External REST API".

Runs on the gateway. A background thread watches the pcap directory and runs
detection on every completed pcap file.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import PlainTextResponse

from anchorgate import __version__
from anchorgate.detect import Detector
from anchorgate.schemas import Alert, DetectRequest, DetectResponse, Health, SessionPrediction, Status
from anchorgate.store import Store


def create_app(db_path: str, model_path: str | None, pcap_dir: str, watch: bool = True, poll_s: float = 5.0) -> FastAPI:
    app = FastAPI(title="AnchorGate API", version=__version__)
    store = Store(db_path)
    state: dict = {"detector": None}

    def _load_model() -> None:
        if state["detector"] is None and model_path and Path(model_path).exists():
            state["detector"] = Detector(model_path, store)

    _load_model()

    def _watch() -> None:
        while True:
            try:
                _load_model()
                if state["detector"] is not None:
                    state["detector"].process_new(pcap_dir)
            except Exception as e:  # noqa: BLE001 - keep the watcher alive, log and continue
                print(f"[api] watcher error: {e}", flush=True)
            time.sleep(poll_s)

    if watch:
        threading.Thread(target=_watch, daemon=True).start()

    @app.get("/api/v1/health", response_model=Health)
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/v1/status", response_model=Status)
    def status():
        d = state["detector"]
        return {"model_loaded": d is not None, "model_version": d.version if d else None, "pcap_dir": pcap_dir, **store.counts()}

    @app.get("/api/v1/alerts", response_model=list[Alert])
    def alerts(
        since: float | None = Query(None, description="Unix time; only alerts created at or after it"),
        decision: str | None = Query(None, description="A, B, C or unknown"),
        limit: int = Query(100, ge=1, le=1000),
    ):
        return store.alerts(since, decision, limit)

    @app.get("/api/v1/alerts/export.jsonl", response_class=PlainTextResponse)
    def export(since: float | None = None, limit: int = Query(1000, ge=1, le=10000)):
        """Newline-delimited JSON for SIEM ingestion."""
        return "\n".join(json.dumps(a) for a in store.alerts(since, None, limit)) + "\n"

    @app.get("/api/v1/alerts/{alert_id}", response_model=Alert)
    def alert(alert_id: int):
        a = store.alert(alert_id)
        if not a:
            raise HTTPException(404, "alert not found")
        return a

    @app.get("/api/v1/sessions", response_model=list[SessionPrediction])
    def sessions(client_ip: str | None = None, limit: int = Query(100, ge=1, le=1000)):
        return store.sessions(client_ip, limit)

    @app.post("/api/v1/detect", response_model=DetectResponse)
    def detect(req: DetectRequest):
        """Run detection on one pcap file already on the gateway's disk (lab use)."""
        d = state["detector"]
        if d is None:
            raise HTTPException(503, "no model loaded")
        p = Path(req.pcap_path).resolve()
        if Path(pcap_dir).resolve() not in p.parents:
            raise HTTPException(400, "pcap_path must be inside the configured pcap directory")
        if not p.exists():
            raise HTTPException(404, "pcap not found")
        return d.process_file(p)

    return app

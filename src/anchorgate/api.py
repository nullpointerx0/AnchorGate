"""External REST API (FastAPI). Spec: docs/API.md, section "External REST API".

Runs on the gateway. A background thread watches the pcap directory and runs
detection on every completed pcap file.
"""

from __future__ import annotations

import json
import platform
import socket
from ipaddress import ip_address
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, HTMLResponse

from anchorgate import __version__
from anchorgate.detect import Detector
from anchorgate.schemas import Alert, DetectRequest, DetectResponse, Health, SessionPrediction, Status, Metrics, DeviceBatch, DeviceInfo
from anchorgate.store import Store


def create_app(db_path: str, model_path: str | None, pcap_dir: str, watch: bool = True, poll_s: float = 5.0, proclog: str | None = None, session_key: str = "ip", runs_log: str = "data/runs.jsonl", only_new: bool = False, demo_mode: bool = False) -> FastAPI:
    app = FastAPI(title="AnchorGate API", version=__version__)
    excluded_pcaps = {p.resolve() for p in Path(pcap_dir).glob("*.pcap")} if only_new else set()
    store = Store(db_path)
    state: dict = {"detector": None}

    def _load_model() -> None:
        if state["detector"] is None and model_path and Path(model_path).exists():
            from anchorgate.config import Settings
            settings = Settings(); settings.session_key = session_key
            state["detector"] = Detector(model_path, store, settings, proclog, demo_mode)

    _load_model()

    @app.get('/api/v1/time')
    def gateway_time():
        return {'unix_time': time.time()}

    @app.post('/api/v1/devices/{device_id}/proclog')
    def ingest_device(device_id: str, batch: DeviceBatch, request: Request):
        if not device_id or len(device_id) > 255 or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._' for c in device_id):
            raise HTTPException(status_code=422, detail='invalid device id')
        if any(record.laddr != batch.device_ip for record in batch.records):
            raise HTTPException(status_code=422, detail='connection source does not match device IP')
        if request.client:
            try:
                sender = str(ip_address(request.client.host))
            except ValueError:
                raise HTTPException(status_code=403, detail='invalid sender IP')
            if sender != batch.device_ip:
                raise HTTPException(status_code=403, detail='device IP does not match sender')
        store.add_device_batch(device_id, batch)
        return {'accepted': len(batch.records)}

    @app.get('/api/v1/devices', response_model=list[DeviceInfo])
    def list_devices():
        gateway_ip = store.latest_gateway_ip()
        gateway = {'device_id': socket.gethostname(), 'os': platform.system(), 'ip': gateway_ip,
                   'last_seen': time.time(), 'clock_offset': 0.0, 'gateway': True}
        return [gateway] + [dict(device, gateway=False) for device in store.devices()]

    def _watch() -> None:
        while True:
            try:
                _load_model()
                if state["detector"] is not None:
                    state["detector"].process_new(pcap_dir, excluded_pcaps)
            except Exception as e:  # noqa: BLE001 - keep the watcher alive, log and continue
                print(f"[api] watcher error: {e}", flush=True)
            time.sleep(poll_s)

    if watch:
        threading.Thread(target=_watch, daemon=True).start()

    def _runs():
        runs = {}
        path = Path(runs_log)
        if path.exists():
            with path.open(encoding="utf-8") as fh:
                for line in fh:
                    try:
                        row = json.loads(line)
                        if row.get("type") == "redteam" and row.get("run_id"):
                            runs[row["run_id"]] = row
                    except (ValueError, KeyError):
                        continue
        return list(runs.values())

    def _expected(alert, runs):
        return any(alert["window_start"] <= r.get("end", r["start"] + r.get("planned_seconds", 0)) and alert["window_end"] >= r["start"] for r in runs)

    @app.get("/api/v1/metrics", response_model=Metrics)
    def metrics():
        runs = _runs()
        alerts = [dict(r) for r in store.conn.execute("SELECT alerts.*, sessions.pid AS process_pid FROM alerts LEFT JOIN sessions ON alerts.session_id = sessions.session_id").fetchall()]
        expected = sum(_expected(a, runs) for a in alerts)
        detected = sum(any(_expected(a, [run]) and a.get("process_pid") == run.get("pid") and a.get("decision") in ("A", "B", "C") for a in alerts) for run in runs)
        counts = {r[0]: r[1] for r in store.conn.execute("SELECT decision, COUNT(*) FROM sessions GROUP BY decision")}
        total = sum(counts.values())
        elapsed = store.conn.execute("SELECT AVG(duration_s) FROM processed_files").fetchone()[0]
        timings = [dict(path=r[0], duration_s=r[1] or 0) for r in store.conn.execute("SELECT path, duration_s FROM processed_files ORDER BY processed_at DESC LIMIT 1000")]
        return dict(pcap_timings=timings, decisions=counts, alerts_expected=expected, alerts_unexpected=len(alerts)-expected,
                    redteam_detected=detected, redteam_total=len(runs), abstain_rate=counts.get("undecided", 0)/total if total else 0,
                    mean_processing_s=elapsed or 0)

    @app.get("/", response_class=HTMLResponse)
    def dashboard():
        return """<!doctype html><html><head><meta charset="utf-8"><title>AnchorGate</title></head><body>
<h1>AnchorGate</h1><h2>Status</h2><pre id="status"></pre><h2>Last hour decisions</h2><pre id="decisions"></pre>
<h2>Latest per process</h2><pre id="processes"></pre><h2>Alerts (expected marked)</h2><pre id="alerts"></pre>
<h2>Metrics and processing time per pcap</h2><pre id="metrics"></pre><script>
async function refresh(){let [st,ss,aa,mm]=await Promise.all(['/api/v1/status','/api/v1/sessions?limit=1000','/api/v1/alerts?limit=1000','/api/v1/metrics'].map(x=>fetch(x).then(r=>r.json())));let d={},p={};ss.filter(x=>x.window_start>Date.now()/1000-3600).forEach(x=>{d[x.decision]=(d[x.decision]||0)+1;if(!p[x.process_name])p[x.process_name]=x});for(let [id,v] of Object.entries({status:st,decisions:d,processes:p,alerts:aa,metrics:mm}))document.getElementById(id).textContent=JSON.stringify(v,null,2)}refresh();setInterval(refresh,5000)</script></body></html>"""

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
        return [dict(a, expected=_expected(a, _runs())) for a in store.alerts(since, decision, limit)]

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
        if p in excluded_pcaps:
            raise HTTPException(400, "pcap existed when --only-new started")
        if not p.exists():
            raise HTTPException(404, "pcap not found")
        return d.process_file(p)

    return app

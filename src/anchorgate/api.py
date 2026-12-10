"""Expose the gateway detector and stored session details to the dashboard.

The live watcher processes new pcaps through flows, sessions and model
decisions. Replay reads stored results without running the watcher.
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
from fastapi.responses import PlainTextResponse, HTMLResponse, FileResponse

from anchorgate import __version__
from anchorgate.detect import Detector
from anchorgate.schemas import Alert, DetectRequest, DetectResponse, Health, SessionPrediction, Status, Metrics, DeviceBatch, DeviceInfo
from anchorgate.store import Store


def create_app(db_path: str, model_path: str | None, pcap_dir: str, watch: bool = True, poll_s: float = 5.0, proclog: str | None = None, session_key: str = "ip", runs_log: str = "data/runs.jsonl", only_new: bool = False, demo_mode: bool = False, replay: bool = False, gateway_ip: str | None = None) -> FastAPI:
    app = FastAPI(title="AnchorGate API", version=__version__)
    excluded_pcaps = {p.resolve() for p in Path(pcap_dir).glob("*.pcap")} if only_new else set()
    store = Store(db_path, readonly=replay)
    state: dict = {"detector": None}

    def _load_model() -> None:
        if state["detector"] is None and model_path and Path(model_path).exists():
            from anchorgate.config import Settings
            settings = Settings(); settings.session_key = session_key
            state["detector"] = Detector(model_path, store, settings, proclog, demo_mode)

    if not replay:
        _load_model()

    @app.get('/api/v1/time')
    def gateway_time():
        return {'unix_time': time.time()}

    @app.post('/api/v1/devices/{device_id}/proclog')
    def ingest_device(device_id: str, batch: DeviceBatch, request: Request):
        if replay:
            raise HTTPException(403, 'Replay is read-only')
        if not device_id or len(device_id) > 255 or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._' for c in device_id):
            raise HTTPException(status_code=422, detail='invalid device id')
        if any(record.laddr != batch.device_ip for record in batch.records):
            raise HTTPException(status_code=422, detail='connection source does not match device IP')
        if any(run.end < run.start for run in batch.runs):
            raise HTTPException(status_code=422, detail='run ends before it starts')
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
        display_ip = gateway_ip if gateway_ip and not replay else 'local'
        gateway = {'device_id': socket.gethostname(), 'os': platform.system(), 'ip': display_ip,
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

    if watch and not replay:
        threading.Thread(target=_watch, daemon=True).start()

    def _runs():
        runs = {}
        path = Path(runs_log)
        if not replay and path.exists():
            with path.open(encoding="utf-8") as fh:
                for line in fh:
                    try:
                        row = json.loads(line)
                        if row.get("type") == "redteam" and row.get("run_id"):
                            runs[row["run_id"]] = row
                    except (ValueError, KeyError):
                        continue
        return list(runs.values()) + store.device_runs()

    def _expected(alert, runs):
        return any(alert["window_start"] <= r.get("end", r["start"] + r.get("planned_seconds", 0)) and alert["window_end"] >= r["start"]
                   and (not r.get('device_id') or (r['device_id']==alert.get('device_id') and r.get('pid')==alert.get('pid'))) for r in runs)

    @app.get("/api/v1/metrics", response_model=Metrics)
    def metrics():
        runs = _runs()
        alerts = [dict(r) for r in store.conn.execute("SELECT alerts.*, sessions.pid AS process_pid, sessions.pid AS pid, sessions.device_id AS device_id FROM alerts LEFT JOIN sessions ON alerts.session_id = sessions.session_id").fetchall()]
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
        return (Path(__file__).parent / 'static' / 'dashboard.html').read_text(encoding='utf-8')

    @app.get('/static/fonts/{name}')
    def dashboard_font(name: str):
        if name not in ('Geist.ttf','GeistMono.ttf'):
            raise HTTPException(404, 'font not found')
        return FileResponse(Path(__file__).parent / 'static' / 'fonts' / name, media_type='font/ttf')

    @app.get("/api/v1/health", response_model=Health)
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/v1/status", response_model=Status)
    def status():
        d = state["detector"]
        return {"model_loaded": d is not None, "model_version": d.version if d else None, "pcap_dir": pcap_dir, "replay": replay, **store.counts()}

    @app.get("/api/v1/alerts", response_model=list[Alert])
    def alerts(
        since: float | None = Query(None, description="Unix time; only alerts created at or after it"),
        decision: str | None = Query(None, description="A, B, C or unknown"),
        limit: int = Query(100, ge=1, le=2147483647),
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
    def sessions(client_ip: str | None = None, limit: int = Query(100, ge=1, le=2147483647)):
        runs = _runs()
        alert_by_session = {a['session_id']: a for a in store.alerts(limit=limit)}
        return [dict(row, expected=_expected(alert_by_session[row['session_id']], runs) if row['session_id'] in alert_by_session else False) for row in store.sessions(client_ip, limit)]

    @app.post("/api/v1/detect", response_model=DetectResponse)
    def detect(req: DetectRequest):
        """Run detection on one pcap file already on the gateway's disk (lab use)."""
        if replay:
            raise HTTPException(403, 'Replay is read-only')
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

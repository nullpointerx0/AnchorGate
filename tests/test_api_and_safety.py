import pytest
from fastapi.testclient import TestClient

from anchorgate.api import create_app
from anchorgate.store import Store


def test_api_endpoints(tmp_path):
    db = tmp_path / "a.db"
    store = Store(db)
    rec = {
        "session_id": "10.0.0.5@60", "client_ip": "10.0.0.5", "window_start": 60.0, "window_end": 120.0,
        "decision": "A", "top_label": "A", "probabilities": {"A": 0.9, "benign": 0.1}, "prediction_set": ["A"],
        "outlier_score": -0.4, "model_version": "test",
    }
    store.upsert_session(rec)
    store.add_alert(rec, "high", "class A")
    app = create_app(str(db), None, str(tmp_path), watch=False)
    c = TestClient(app)
    assert c.get("/api/v1/health").json()["status"] == "ok"
    st = c.get("/api/v1/status").json()
    assert st["model_loaded"] is False and st["alerts_total"] == 1
    alerts = c.get("/api/v1/alerts?decision=A").json()
    assert alerts[0]["client_ip"] == "10.0.0.5" and alerts[0]["severity"] == "high"
    assert c.get(f"/api/v1/alerts/{alerts[0]['id']}").status_code == 200
    assert c.get("/api/v1/alerts/999").status_code == 404
    assert c.get("/api/v1/sessions").json()[0]["prediction_set"] == ["A"]
    assert c.get("/api/v1/alerts/export.jsonl").text.strip().startswith("{")
    assert c.post("/api/v1/detect", json={"pcap_path": "/etc/passwd"}).status_code == 503  # no model loaded


def test_emulators_refuse_real_hosts(monkeypatch):
    from anchorgate.lab.clients import Lab

    monkeypatch.setenv("LLM_HOST", "api.openai.com")
    for role in ("A", "B", "C"):
        with pytest.raises(SystemExit, match="refusing"):
            Lab(role)
    monkeypatch.delenv("ANCHORGATE_ALLOW_REAL_ENDPOINTS", raising=False)
    with pytest.raises(SystemExit, match="ALLOW_REAL_ENDPOINTS"):
        Lab("benign")

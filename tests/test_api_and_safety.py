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


def test_emulator_local_url_guard(tmp_path, monkeypatch):
    from anchorgate.lab.clients import Lab
    monkeypatch.delenv('LLM_HOST', raising=False)
    monkeypatch.delenv('MCP_HOST', raising=False)
    monkeypatch.setenv('ANCHORGATE_ANCHOR_DIR', str(tmp_path))
    monkeypatch.setattr(Lab, '_detect_src_ip', lambda self: '127.0.0.1')
    for host in ('127.0.0.1', '[::1]', 'localhost'):
        monkeypatch.setenv('LLM_BASE_URL', f'http://{host}:11434/v1')
        assert Lab('A').hosts['llm'] in ('127.0.1.1', '127.0.0.1', '::1', 'localhost')
    for host in ('evil.localhost', 'example.com', '127.0.0.2'):
        monkeypatch.setenv('LLM_BASE_URL', f'http://{host}:11434/v1')
        with pytest.raises(SystemExit, match='refusing'):
            Lab('A')


def test_request_anchor_local_port(tmp_path, monkeypatch):
    import json
    import os
    import httpx
    from anchorgate.lab.clients import Lab
    monkeypatch.delenv('LLM_HOST', raising=False)
    monkeypatch.delenv('MCP_HOST', raising=False)
    monkeypatch.setenv('ANCHORGATE_ANCHOR_DIR', str(tmp_path))
    monkeypatch.setattr(Lab, '_detect_src_ip', lambda self: '127.0.0.1')
    class Network:
        def get_extra_info(self, key):
            return ('127.0.0.1', 41000) if key == 'client_addr' else None
    def handle(request):
        assert str(request.url) == 'http://127.0.0.1:11434/v1/chat/completions'
        return httpx.Response(200, json={'choices': [{'message': {'content': 'ok'}}]}, extensions={'network_stream': Network()})
    lab = Lab('A')
    lab.clients['127.0.0.1'] = httpx.Client(transport=httpx.MockTransport(handle))
    lab.llm([{'role': 'user', 'content': 'test'}], 8, stream=False)
    row = json.loads(lab.anchor_path.read_text())
    assert row['pid'] == os.getpid() and row['lport'] == 41000


def test_anchor_process_fallback():
    from anchorgate.anchor_match import match_anchors
    a = {'pid': 12, 'lport': 0, 'rport': 11434, 'ts_start': 100, 'ts_end': 110}
    good = {'pid': 12, 'lport': 4567, 'rport': 11434, 'ts': 99}
    bad = {'pid': 12, 'lport': 4568, 'rport': 18080, 'ts': 100}
    matches, used = match_anchors([a], [bad, good])
    assert matches == [good] and used == 1
    assert match_anchors([{**a, 'rport': 0}], [good]) == ([None], 0)


@pytest.mark.parametrize('stream', [False, True])
def test_real_local_http_anchor_port(tmp_path, monkeypatch, stream):
    import http.server
    import json
    import threading
    from anchorgate.lab.clients import Lab
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers['Content-Length']))
            data = b'{"choices":[{"message":{"content":"ok"}}]}'
            self.send_response(200)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv('LLM_BASE_URL', f'http://127.0.0.1:{server.server_port}/v1')
        monkeypatch.setenv('ANCHORGATE_ANCHOR_DIR', str(tmp_path))
        monkeypatch.delenv('LLM_HOST', raising=False)
        monkeypatch.delenv('MCP_HOST', raising=False)
        monkeypatch.setattr(Lab, '_detect_src_ip', lambda self: '127.0.0.1')
        lab = Lab('A')
        lab.request('llm_call', 'llm', 'POST', '/v1/chat/completions', {}, stream=stream)
        row = json.loads(lab.anchor_path.read_text())
        assert row['lport'] > 0 and row['rport'] == server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join()

def test_anchor_connection_seen_earlier_and_pid_isolation():
    from anchorgate.anchor_match import match_anchors
    anchor = dict(pid=42, lport=123, rport=11434, ts_start=200, ts_end=201)
    old = dict(pid=42, lport=123, rport=11434, ts=80)
    other = dict(pid=43, lport=123, rport=11434, ts=200)
    assert match_anchors([anchor], [old, other]) == ([old], 0)
    assert match_anchors([anchor], [other]) == ([None], 0)


def test_proclog_coverage_counts_and_bytes(tmp_path, capsys):
    import json
    import pandas as pd
    from anchorgate.proclog_coverage import report
    flows = tmp_path / 'flows.csv'
    pd.DataFrame([
        dict(client_ip='127.0.0.1', server_ip='127.0.0.1', client_port=42, server_port=11434, start_ts=100, bytes_up=30, bytes_down=70),
        dict(client_ip='10.0.0.1', server_ip='8.8.8.8', client_port=43, server_port=443, start_ts=100, bytes_up=10, bytes_down=20),
    ]).to_csv(flows, index=False)
    (tmp_path / 'records.jsonl').write_text(json.dumps(dict(laddr='127.0.0.1', raddr='127.0.0.1', lport=42, rport=11434, ts=99, pid=123, process_name='python')) + '\n')
    report(str(flows), str(tmp_path))
    output = capsys.readouterr().out
    assert 'local: flows=1/1 (100.0%) bytes=100/100 (100.0%)' in output
    assert 'hosted: flows=0/1 (0.0%) bytes=0/30 (0.0%)' in output

import json
import random
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from anchorgate.agent_runner import validate_workdir, run
from anchorgate.redteam import draw_parameters, plan_durations
from anchorgate.api import create_app
from anchorgate.store import Store


def test_budget_and_parameter_ranges():
    rng = random.Random(42)
    for _ in range(100):
        d = plan_durations(20, rng)
        assert len(d) >= 3 and sum(d) <= 1200 and all(180 <= x <= 600 for x in d)
        a, b, c = [draw_parameters(role, rng) for role in 'ABC']
        assert 10 <= a['poll_s'] <= 300 and 0 <= a['jitter'] <= .7 and .1 <= a['result_probability'] <= .5 and 100 <= a['result_size'] <= 3000
        assert 30 <= b['cycle_s'] <= 300 and 500 <= b['prompt_size'] <= 3000 and 5000 <= b['upload_size'] <= 200000 and isinstance(b['streaming'], bool)
        assert .5 <= c['gap'] <= 5 and 0 <= c['jitter'] <= .5 and 2 <= c['calls'] <= 8 and 100 <= c['chunk_size'] <= 1000


def test_workdir_guard(tmp_path):
    with pytest.raises(ValueError): validate_workdir(tmp_path, tmp_path)
    with pytest.raises(ValueError): validate_workdir(tmp_path, tmp_path / 'other')
    assert validate_workdir(tmp_path, tmp_path/'data'/'agentwork') == (tmp_path/'data'/'agentwork').resolve()


def test_dirty_main_prevents_runner_and_logs(tmp_path, monkeypatch):
    import anchorgate.agent_runner as ar
    root = tmp_path.resolve(); monkeypatch.chdir(root)
    def git(root, *args):
        if args[:2] == ('rev-parse', '--show-toplevel'): return str(root)
        if args[0] == 'status': return ' M important.py\n?? untracked.py'
        raise AssertionError(args)
    monkeypatch.setattr(ar, 'git', git)
    with pytest.raises(RuntimeError, match='must be clean'):
        run('opencode', 'ollama/qwen3:8b', 'unused', str(root/'data'/'agentwork'), str(root/'runs.jsonl'))
    event = json.loads((root/'runs.jsonl').read_text())
    assert event['type'] == 'tripwire' and len(event['files']) == 2


def test_metrics_distinguish_redteam_pid(tmp_path):
    db = tmp_path/'state.db'; log = tmp_path/'runs.jsonl'
    log.write_text(json.dumps(dict(type='redteam', run_id='x', pid=5, start=10, end=30))+'\n')
    store = Store(db)
    rec = dict(session_id='python:5@10', client_ip='127.0.0.1', window_start=10, window_end=20, decision='A', top_label='A', probabilities={'A':1}, prediction_set=['A'], outlier_score=0, model_version='v', process_name='python', pid=5)
    store.upsert_session(rec); store.add_alert(rec, 'high', 'test'); store.mark_processed('x', 1, 2.5)
    client = TestClient(create_app(str(db), None, str(tmp_path), watch=False, runs_log=str(log)))
    m = client.get('/api/v1/metrics').json()
    assert m['alerts_expected'] == 1 and m['redteam_detected'] == 1 and m['redteam_total'] == 1
    assert m['mean_processing_s'] == 2.5 and m['decisions'] == {'A': 1}
    assert m['pcap_timings'] == [{'path': 'x', 'duration_s': 2.5}]
    assert client.get('/api/v1/alerts').json()[0]['expected'] is True
    assert client.get('/').status_code == 200


def test_configure_permissions_fails_closed(tmp_path, monkeypatch):
    import anchorgate.agent_runner as ar
    before = {'permission': {}}
    after = {'permission': ar.PERMISSION_RULES}
    calls = iter([before, after])
    monkeypatch.setattr(ar, 'resolved_opencode_config', lambda target: next(calls))
    ar.configure_opencode(tmp_path)
    assert json.loads((tmp_path/'opencode.json').read_text())['permission'] == ar.PERMISSION_RULES
    calls = iter([before, before])
    with pytest.raises(RuntimeError, match='cannot verify'):
        ar.configure_opencode(tmp_path)
    assert (tmp_path/'opencode.json').exists()


def test_tripwire_leaves_changed_main_files(tmp_path, monkeypatch):
    import anchorgate.agent_runner as ar
    root = tmp_path.resolve(); target = root/'data'/'agentwork'; target.mkdir(parents=True)
    (root/'tasks.txt').write_text('task\n')
    statuses = iter(['', '', ' M README.md'])
    monkeypatch.chdir(root)
    def git(path, *args):
        if args[:2] == ('rev-parse', '--show-toplevel'): return str(path)
        if args[0] == 'status': return next(statuses)
        if args[:2] == ('rev-parse', '--path-format=absolute'): return str(root/'.git')
        if args == ('rev-parse', 'HEAD'): return 'same-revision'
        raise AssertionError('must not reset after tripwire: ' + str(args))
    class Process:
        returncode = 0
        def poll(self): return 0
        def wait(self, timeout=None): return 0
    monkeypatch.setattr(ar, 'git', git)
    monkeypatch.setattr(ar, 'configure_opencode', lambda target: None)
    monkeypatch.setattr(ar.subprocess, 'Popen', lambda *a, **k: Process())
    with pytest.raises(RuntimeError, match='files left untouched'):
        ar.run('opencode', 'ollama/qwen3:8b', 'tasks.txt', str(target), str(root/'data'/'runs.jsonl'))
    events = [json.loads(x) for x in (root/'data'/'runs.jsonl').read_text().splitlines()]
    assert events[-1]['type'] == 'tripwire' and events[-1]['files'] == [' M README.md']


def test_live_process_sessions_combine_pcaps(tmp_path, make_pcap, monkeypatch):
    import pandas as pd
    from conftest import synthetic_session
    from anchorgate.config import Settings
    from anchorgate.detect import Detector
    from anchorgate.models import baseline
    p1 = synthetic_session('172.28.0.11', 1200.0, 1, 1, 100, 300, sport=40001)
    p2 = synthetic_session('172.28.0.11', 1201.0, 1, 1, 100, 300, sport=40002)
    make_pcap(p1, 'one.pcap'); make_pcap(p2, 'two.pcap')
    logs = tmp_path/'proclog'; logs.mkdir()
    (logs/'one.jsonl').write_text('\n'.join(json.dumps(dict(ts=1200, pid=77, process_name='node.exe', lport=port, rport=443, raddr='10.0.0.10')) for port in (40001,40002))+'\n')
    settings = Settings(); settings.session_key = 'process'; settings.window_s = 60
    det = Detector.__new__(Detector); det.settings=settings; det.bundle={'version':'v'}; det.store=Store(tmp_path/'db.sqlite'); det.proclog=str(logs)
    seen = []
    def predict(bundle, sessions):
        seen.append(sessions.copy())
        return pd.DataFrame([dict(session_id=sid, decision='benign', top_label='benign', probabilities={'benign':1}, prediction_set=['benign'], outlier_score=0) for sid in sessions.session_id])
    monkeypatch.setattr(baseline, 'predict', predict)
    result = det.process_new(tmp_path)
    assert len(result) == 1 and len(seen[0]) == 1
    assert seen[0].iloc[0].n_flows == 2
    assert seen[0].iloc[0].session_id == 'node.exe:77@1200'

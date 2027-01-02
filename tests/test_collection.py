import json
import random
import sqlite3
from contextlib import closing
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
        pid = 1234
        def poll(self): return 0
        def wait(self, timeout=None): return 0
    monkeypatch.setattr(ar, 'git', git)
    monkeypatch.setattr(ar, 'configure_opencode', lambda target: None)
    monkeypatch.setattr(ar.subprocess, 'Popen', lambda *a, **k: Process())
    with pytest.raises(RuntimeError, match='files left untouched'):
        ar.run('opencode', 'ollama/qwen3:8b', 'tasks.txt', str(target), str(root/'data'/'runs.jsonl'))
    events = [json.loads(x) for x in (root/'data'/'runs.jsonl').read_text().splitlines()]
    assert events[-1]['type'] == 'tripwire' and events[-1]['files'] == [' M README.md']
    assert events[-2]['type'] == 'agent_task' and events[-2]['pid'] == 1234 and events[-2]['model'] in ar.AGENT_MODELS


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


@pytest.fixture
def live_process_detector(tmp_path, monkeypatch):
    from anchorgate.config import Settings
    from anchorgate.detect import Detector
    from anchorgate.models import baseline

    def predict(bundle, sessions):
        result = sessions[["session_id"]].copy()
        result["decision"] = ["A" if name == "unknown" else "benign" for name in sessions.get("process_name", [])]
        result["top_label"] = result["decision"]
        result["probabilities"] = [{"A": 1.0} if d == "A" else {"benign": 1.0} for d in result["decision"]]
        result["prediction_set"] = [[d] for d in result["decision"]]
        result["outlier_score"] = 0.0
        return result

    monkeypatch.setattr(baseline, "load", lambda path: {"version": "test", "window_s": 60.0})
    monkeypatch.setattr(baseline, "predict", predict)
    monkeypatch.setenv("ANCHORGATE_AI_ENDPOINTS", "172.30.0.2:11434,172.30.0.3:11434")
    monkeypatch.setenv("ANCHORGATE_ATTRIBUTION", "legacy")
    model = tmp_path / "model.joblib"
    model.touch()
    proc_dir = tmp_path / "proclog"
    proc_dir.mkdir()
    store = Store(tmp_path / "state.sqlite", wal=True)
    with closing(store.conn):
        detector = Detector(model, store, Settings(session_key="process"), str(proc_dir), demo_mode=True)
        detector.gateway_id = "gateway"
        yield detector


def _watch_frames(start=1259.2, port=40001, endpoint="172.30.0.2", client="172.30.0.11"):
    from conftest import _frame

    return [
        (start, _frame(client, endpoint, port, 11434, b"req")),
        (start + 0.1, _frame(endpoint, client, 11434, port, b"resp")),
    ]


def _watch_owner(detector, port=40001, pid=77, endpoint="172.30.0.2"):
    from anchorgate.schemas import DeviceBatch

    record = dict(ts=1260.1, pid=pid, process_name="node", laddr="172.30.0.11",
                  lport=port, raddr=endpoint, rport=11434)
    if detector.settings.attribution == "lifetime":
        record.update(seen_until=1260.4, observer="lifetime")
    if detector.demo_mode:
        batch = DeviceBatch(os="Linux", device_ip=record["laddr"], clock_offset=0, records=[record])
        detector.store.add_device_batch("client", batch)
    else:
        with (Path(detector.proclog) / "owners.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps(record) + "\n")


@pytest.mark.parametrize("demo_mode,attribution", [(True, "legacy"), (False, "legacy"), (True, "lifetime")])
def test_live_rebuild_replaces_late_owner_and_alert(live_process_detector, make_pcap, tmp_path, demo_mode, attribution):
    detector = live_process_detector
    detector.demo_mode = demo_mode
    detector.settings.attribution = attribution
    make_pcap(_watch_frames(), "01.pcap")
    detector.process_new(tmp_path)
    stale_id = ("gateway:" if demo_mode else "") + "unknown:172.30.0.2:11434@1200"
    old, = detector.store.sessions()
    assert old["session_id"] == stale_id
    assert detector.store.alerts()[0]["session_id"] == stale_id

    _watch_owner(detector)
    make_pcap(_watch_frames(start=1259.7), "02.pcap")
    detector.process_new(tmp_path)
    replacement, = detector.store.sessions()
    assert replacement["session_id"] == ("client:" if demo_mode else "") + "node:77@1200"
    assert len(replacement["packet_timeline"]) == 4
    assert detector.store.alerts() == []


def test_live_rebuild_keeps_unknown_alongside_two_named_pids(live_process_detector, make_pcap, tmp_path):
    detector = live_process_detector
    _watch_owner(detector)
    _watch_owner(detector, port=40002, pid=78)
    make_pcap(_watch_frames(port=40003), "01.pcap")
    detector.process_new(tmp_path)
    unknown, = detector.store.sessions()
    make_pcap(_watch_frames() + _watch_frames(port=40002), "02.pcap")
    detector.process_new(tmp_path)
    assert {row["session_id"] for row in detector.store.sessions()} == {
        unknown["session_id"], "client:node:77@1200", "client:node:78@1200",
    }
    assert [alert["session_id"] for alert in detector.store.alerts()] == [unknown["session_id"]]


@pytest.mark.parametrize("endpoint,client,start", [
    ("172.30.0.3", "172.30.0.11", 1259.7),
    ("172.30.0.2", "172.30.0.12", 1259.7),
    ("172.30.0.2", "172.30.0.11", 1260.2),
])
def test_live_rebuild_keeps_unknown_without_matching_packets(
    live_process_detector, make_pcap, tmp_path, endpoint, client, start,
):
    detector = live_process_detector
    detector.demo_mode = False
    missing = make_pcap(_watch_frames(), "01.pcap")
    detector.process_new(tmp_path)
    unknown, = detector.store.sessions()
    missing.unlink()
    _watch_owner(detector, port=40002, endpoint=endpoint)
    make_pcap(_watch_frames(start=start, port=40002, endpoint=endpoint, client=client), "02.pcap")
    detector.process_new(tmp_path)
    rows = {row["session_id"]: row for row in detector.store.sessions()}
    assert rows[unknown["session_id"]] == unknown
    assert len(rows) == 2
    assert [alert["session_id"] for alert in detector.store.alerts()] == [unknown["session_id"]]


def test_single_pcap_api_detection_leaves_unknown_and_alert(live_process_detector, make_pcap, tmp_path):
    detector = live_process_detector
    detector.demo_mode = False
    pcap = make_pcap(_watch_frames(), "01.pcap")
    detector.process_new(tmp_path)
    unknown, = detector.store.sessions()
    _watch_owner(detector)
    with TestClient(create_app(
        str(tmp_path / "state.sqlite"), str(tmp_path / "model.joblib"), str(tmp_path),
        watch=False, proclog=detector.proclog, session_key="process",
    )) as api:
        response = api.post("/api/v1/detect", json={"pcap_path": str(pcap)})
    assert response.status_code == 200
    assert {row["session_id"] for row in detector.store.sessions()} == {unknown["session_id"], "node:77@1200"}
    assert [alert["session_id"] for alert in detector.store.alerts()] == [unknown["session_id"]]


def test_live_rebuild_reader_and_retry_see_complete_replacement(
    live_process_detector, make_pcap, tmp_path, monkeypatch,
):
    detector = live_process_detector
    make_pcap(_watch_frames(), "01.pcap")
    detector.process_new(tmp_path)
    _watch_owner(detector)
    pcap = make_pcap(_watch_frames(start=1259.7), "02.pcap")
    old, = detector.store.sessions()
    upsert = detector.store._upsert_session
    with closing(sqlite3.connect(tmp_path / "state.sqlite")) as reader:
        def ids(table):
            return reader.execute(f"SELECT session_id FROM {table}").fetchall()

        def fail_after_insert(record):
            upsert(record)
            assert ids("sessions") == ids("alerts") == [(old["session_id"],)]
            raise sqlite3.OperationalError("simulated write failure")

        with monkeypatch.context() as patch:
            patch.setattr(detector.store, "_upsert_session", fail_after_insert)
            with pytest.raises(sqlite3.OperationalError, match="simulated write failure"):
                detector.process_new(tmp_path)
        assert ids("sessions") == ids("alerts") == [(old["session_id"],)]
        assert not detector.store.is_processed(str(pcap))

        detector.process_new(tmp_path)
        assert ids("sessions") == [("client:node:77@1200",)]
        assert ids("alerts") == []


def test_role_weights_and_overnight_budget():
    from anchorgate.redteam import parse_role_weights
    assert parse_role_weights('A=0.4,B=0.4,C=0.2') == {'A': .4, 'B': .4, 'C': .2}
    for bad in ('A=1,B=0', 'A=-1,B=1,C=1', 'A=nan,B=1,C=1', 'A=0,B=0,C=0', 'A=1e308,B=1e308,C=1', 'A=1,B=1,C=1,A=2'):
        with pytest.raises(ValueError): parse_role_weights(bad)
    for seed in range(30):
        durations = plan_durations(45, random.Random(seed))
        assert sum(durations) <= 2700 and all(180 <= n <= 600 for n in durations)


def test_agent_runner_randomizes_model_per_task(tmp_path, monkeypatch):
    import anchorgate.agent_runner as ar
    root = tmp_path.resolve(); target = root/'data'/'agentwork'; target.mkdir(parents=True)
    (root/'tasks.txt').write_text('first\nsecond\n')
    monkeypatch.chdir(root)
    def git(path, *args):
        if args[:2] == ('rev-parse', '--show-toplevel'): return str(path)
        if args[0] == 'status': return ''
        if args[:2] == ('rev-parse', '--path-format=absolute'): return str(root/'.git')
        if args == ('rev-parse', 'HEAD'): return 'same-revision'
        if args in (('checkout', '--', '.'), ('clean', '-fd')):
            assert path == target
            return ''
        raise AssertionError(args)
    class Process:
        returncode = 0
        pid = 1234
        def poll(self): return 0
        def wait(self, timeout=None): return 0
    models = iter(['ollama/qwen3:4b', 'ollama/qwen3:8b']); commands = []
    monkeypatch.setattr(ar, 'git', git)
    monkeypatch.setattr(ar, 'configure_opencode', lambda target: None)
    monkeypatch.setattr(ar.random, 'choice', lambda choices: next(models))
    monkeypatch.setattr(ar.random, 'uniform', lambda a, b: 0)
    monkeypatch.setattr(ar.subprocess, 'Popen', lambda cmd, **kw: commands.append(cmd) or Process())
    ar.run('opencode', 'ollama/qwen3:8b', 'tasks.txt', str(target), str(root/'data'/'runs.jsonl'))
    events = [json.loads(line) for line in (root/'data'/'runs.jsonl').read_text().splitlines()]
    assert [event['model'] for event in events] == ['ollama/qwen3:4b', 'ollama/qwen3:8b']
    assert [command[command.index('--model') + 1] for command in commands] == [event['model'] for event in events]


def test_tasks_are_python_project_files():
    import re
    root = Path(__file__).resolve().parents[1]
    lines = (root/'tasks'/'agent_tasks.txt').read_text(encoding='utf-8-sig').splitlines()
    assert len(lines) == 40
    for line in lines:
        assert line.startswith('This is a Python project.')
        paths = re.findall(r'(?:src/anchorgate|tests|docs)/[a-zA-Z0-9_./-]+\.(?:py|md)', line)
        assert paths and all((root/path).is_file() for path in paths)


def test_powershell_supervisor_retry_cap_and_exit_evidence(tmp_path):
    import shutil
    import subprocess
    executable = shutil.which('powershell') or shutil.which('pwsh')
    if not executable:
        pytest.skip('PowerShell not installed')
    root = Path(__file__).resolve().parents[1]
    script = tmp_path/'test_supervisor.ps1'
    script.write_text(r'''
param($Supervisor, $OutDir)
$ErrorActionPreference='Stop'
. $Supervisor
$normal = Resolve-CollectionRedteam $false $null ''
$overnight = Resolve-CollectionRedteam $true $null ''
$custom = Resolve-CollectionRedteam $true 50 'A=0.6,B=0.3,C=0.1'
$oneOverride = Resolve-CollectionRedteam $true 50 ''
$lookalike = Resolve-CollectionRedteam $false 50 'A=0.55,B=0.3,C=0.05,L=0.1'
$onlyL = Resolve-CollectionRedteam $false 20 'L=1'
if ($lookalike.weights -ne 'A=0.55,B=0.3,C=0.05,L=0.1' -or $onlyL.weights -ne 'L=1') { throw 'L weights failed' }
if ($normal.minutes -ne 20 -or $normal.weights -ne '') { throw 'normal defaults changed' }
if ($overnight.minutes -ne 45 -or $overnight.weights -ne 'A=0.4,B=0.4,C=0.2') { throw 'overnight defaults changed' }
if ($custom.minutes -ne 50 -or $custom.weights -ne 'A=0.6,B=0.3,C=0.1') { throw 'custom settings failed' }
if ($oneOverride.minutes -ne 50 -or $oneOverride.weights -ne 'A=0.4,B=0.4,C=0.2') { throw 'individual override failed' }
try { $null = Resolve-CollectionRedteam $false 0 ''; throw 'invalid budget accepted' } catch { if ($_.Exception.Message -eq 'invalid budget accepted') { throw } }
try { $null = Resolve-CollectionRedteam $false 20 'A=0,B=0,C=0'; throw 'invalid weights accepted' } catch { if ($_.Exception.Message -eq 'invalid weights accepted') { throw } }
$components=[ordered]@{}
$control=$OutDir
$eventLog=Join-Path $OutDir 'events.jsonl'
function Start-Process { throw 'simulated launch failure' }
Add-Component 'agent' 'fake.exe' @('test')
Start-Component 'agent' $false
for ($i=0; $i -lt 5; $i++) {
    if (-not (Test-ComponentRestartAllowed 'agent' $components.agent.restarts)) { throw 'restart blocked early' }
    Start-Component 'agent' $true
}
if (Test-ComponentRestartAllowed 'agent' $components.agent.restarts) { throw 'agent exceeded cap' }
if (-not (Test-ComponentRestartAllowed 'sink' 100)) { throw 'sink unexpectedly capped' }
if (Test-ComponentRestartAllowed 'capture' 0) { throw 'capture must not restart' }
if ($components.agent.launch_errors.Count -ne 6 -or $components.agent.restart_events.Count -ne 5) { throw 'missing failure or restart evidence' }
Add-Component 'proclog' 'fake.exe' @('test')
$fake = [pscustomobject]@{HasExited=$true; ExitCode=42}
$fake | Add-Member -MemberType ScriptMethod -Name Refresh -Value {}
$components.proclog.process=$fake
Record-Exit 'proclog' $false
if ($components.proclog.exit_codes[0] -ne 42 -or $components.proclog.pending_reason -notmatch 'code 42') { throw 'missing exit evidence' }
$testSummary = @{components=@{agent=@{restarts=$components.agent.restarts; restart_events=@($components.agent.restart_events); launch_errors=@($components.agent.launch_errors)}; proclog=@{exit_codes=@($components.proclog.exit_codes)}}} | ConvertTo-Json -Depth 8 | ConvertFrom-Json
if ($testSummary.components.agent.restarts -ne 5 -or $testSummary.components.agent.restart_events.Count -ne 5 -or $testSummary.components.proclog.exit_codes[0] -ne 42) { throw 'summary serialization failed' }
Write-Output 'supervisor policy passed'
''', encoding='utf-8')
    result = subprocess.run([executable, '-NoProfile', '-NonInteractive', '-File', str(script), str(root/'scripts'/'win'/'supervision.ps1'), str(tmp_path)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'supervisor policy passed' in result.stdout


def test_weighted_and_default_role_selection():
    from collections import Counter
    from anchorgate.redteam import parse_role_weights, select_role
    rng = random.Random(41)
    weights = parse_role_weights('A=0.4,B=0.4,C=0.2')
    counts = Counter(select_role(weights, [], rng) for _ in range(10000))
    assert 3800 <= counts['A'] <= 4200
    assert 3800 <= counts['B'] <= 4200
    assert 1800 <= counts['C'] <= 2200
    cycle = []
    assert {select_role(None, cycle, rng) for _ in range(3)} == {'A', 'B', 'C'}


def test_only_new_excludes_startup_pcaps_from_combined_sessions(tmp_path):
    from anchorgate.config import Settings
    from anchorgate.detect import Detector
    old = tmp_path/'old.pcap'; old.touch()
    excluded = {old.resolve()}
    new = tmp_path/'new.pcap'; new.touch()
    det = Detector.__new__(Detector)
    det.settings = Settings(); det.settings.session_key = 'process'
    det.store = Store(tmp_path/'state.db')
    calls = []
    det._process_files = lambda paths, fresh, *, full_rebuild: calls.append((paths, fresh, full_rebuild)) or {'ok': True}
    assert det.process_new(tmp_path, excluded) == [{'ok': True}]
    assert calls == [([new], [new], True)]


def test_only_new_snapshot_blocks_existing_manual_detection(tmp_path, monkeypatch):
    import anchorgate.api as api
    old = tmp_path/'old.pcap'; old.touch()
    model = tmp_path/'model.joblib'; model.touch()
    class FakeDetector:
        version = 'v'
        def __init__(self, *args): pass
        def process_file(self, path): return {'pcap_path': str(path), 'sessions': 0, 'alerts': 0, 'decisions': {}}
    monkeypatch.setattr(api, 'Detector', FakeDetector)
    client = TestClient(api.create_app(str(tmp_path/'db.sqlite'), str(model), str(tmp_path), watch=False, only_new=True))
    new = tmp_path/'new.pcap'; new.touch()
    assert client.post('/api/v1/detect', json={'pcap_path': str(old)}).status_code == 400
    assert client.post('/api/v1/detect', json={'pcap_path': str(new)}).status_code == 200


def test_serve_cli_only_new_option():
    from anchorgate.cli import build_parser
    args = build_parser().parse_args(['serve', '--db', 'x', '--pcap-dir', 'data/pcap', '--only-new'])
    assert args.only_new is True


def test_capture_auto_selects_wifi_when_it_has_best_eligible_route(tmp_path):
    import shutil, subprocess
    executable=shutil.which('powershell') or shutil.which('pwsh')
    if not executable: pytest.skip('PowerShell unavailable')
    root=Path(__file__).resolve().parents[1]
    collect=(root/'scripts'/'win'/'collect.ps1').read_text(encoding='utf8')
    assert "'-NetworkInterface', 'auto'" in collect
    script=tmp_path/'adapter_test.ps1'
    script.write_text(r'''
param($Capture)
$ErrorActionPreference='Stop'
function Get-NetRoute { [CmdletBinding()]param($AddressFamily,$DestinationPrefix) @([pscustomobject]@{InterfaceIndex=1;RouteMetric=1},[pscustomobject]@{InterfaceIndex=2;RouteMetric=2}) }
function Get-NetAdapter { [CmdletBinding()]param($InterfaceIndex) if ($InterfaceIndex -eq 1) { [pscustomobject]@{Name='Wi-Fi';Status='Up';InterfaceDescription='Intel Wi-Fi'} } else { [pscustomobject]@{Name='Ethernet';Status='Up';InterfaceDescription='Realtek'} } }
function Get-NetIPInterface { [CmdletBinding()]param($InterfaceIndex,$AddressFamily) if ($InterfaceIndex -eq 1) { [pscustomobject]@{InterfaceMetric=5} } else { [pscustomobject]@{InterfaceMetric=10} } }
function Get-NetIPAddress { [CmdletBinding()]param($InterfaceIndex,$AddressFamily) [pscustomobject]@{IPAddress='192.0.2.1'} }
$NetworkInterface='auto'
$text=Get-Content -LiteralPath $Capture -Raw
$start=$text.IndexOf('$routes =')
$end=$text.IndexOf('# Never capture unless', $start)
if ($start -lt 0 -or $end -lt 0) { throw 'selection block missing' }
Invoke-Expression $text.Substring($start,$end-$start)
if ($NetworkInterface -ne 'Wi-Fi') { throw "unexpected adapter $NetworkInterface" }
''',encoding='utf8')
    result=subprocess.run([executable,'-NoProfile','-NonInteractive','-File',str(script),str(root/'scripts'/'win'/'capture.ps1')],capture_output=True,text=True,timeout=30)
    assert result.returncode == 0, result.stdout+result.stderr


def test_emulator_timeout_log_has_identity(monkeypatch, capsys):
    import os
    import httpx
    from datetime import datetime
    from anchorgate.lab import clients

    class FakeLab:
        actor = 'lab-A'
        role = 'A'
        run_id = 'run-test-123'
        clients = {}
        def __init__(self, *args, **kwargs): self.calls = 0
        def alive(self):
            self.calls += 1
            return self.calls == 1

    def timeout(*args, **kwargs):
        raise httpx.ReadTimeout('timed out')

    monkeypatch.setattr(clients, 'Lab', FakeLab)
    monkeypatch.setattr(clients, 'run_emulator_a', timeout)
    monkeypatch.setattr(clients.time, 'sleep', lambda _: None)
    clients.main('A')
    line = capsys.readouterr().out.splitlines()[0]
    fields = dict(part.split('=', 1) for part in line.split() if '=' in part)
    assert datetime.fromisoformat(fields['timestamp']).utcoffset().total_seconds() == 0
    assert fields['role'] == 'A' and fields['run_id'] == 'run-test-123'
    assert fields['pid'] == str(os.getpid()) and 'ReadTimeout' in line

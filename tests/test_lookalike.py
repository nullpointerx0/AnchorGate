import json
from pathlib import Path

import pandas as pd
import pytest

from anchorgate.lab.clients import Lab, run_lookalike
from anchorgate.redteam import draw_parameters, parse_role_weights, select_role
from anchorgate.labeling import load_anchors


@pytest.mark.parametrize('subtype', ['L1', 'L2', 'L3'])
def test_lookalike_behaviors(subtype):
    class FakeLab:
        def __init__(self): self.subtype=subtype; self.running=True; self.calls=[]; self.uploads=[]; self.sleeps=[]
        def alive(self): return self.running
        def llm(self, messages, max_tokens, stream=True): self.calls.append((list(messages), max_tokens, stream)); return 'benign reply'
        def request(self, event, kind, method, path, body): self.uploads.append((event, kind, method, path, len(body)))
        def sleep(self, seconds): self.sleeps.append(seconds); self.running=False
    lab=FakeLab()
    run_lookalike(lab, interval_s=30, jitter=0, prompt_size=1024, turns=3, upload_size=50000)
    assert lab.sleeps == [30]
    if subtype == 'L1':
        assert len(lab.calls) == 1 and lab.calls[0][2] is True
        assert 'synthetic log lines' in lab.calls[0][0][0]['content']
    elif subtype == 'L2':
        assert len(lab.calls) == 1 and lab.calls[0][1:] == (8, False)
    else:
        assert len(lab.calls) == 3 and lab.uploads == [('upload','upload','POST','/upload',50000)]
        assert len(lab.calls[-1][0]) == 5


def test_lookalike_anchor_and_legacy_fields(tmp_path, monkeypatch):
    monkeypatch.setenv('ANCHORGATE_ANCHOR_DIR', str(tmp_path)); monkeypatch.setenv('LLM_BASE_URL', 'http://127.0.0.1:11434/v1')
    monkeypatch.setenv('LLM_MODEL', 'qwen3:4b'); monkeypatch.delenv('MCP_HOST', raising=False)
    monkeypatch.setattr(Lab, '_detect_src_ip', lambda self: '127.0.0.1')
    lab=Lab('L', subtype='L2'); lab.anchor('llm_call','127.0.0.1',1,2,10,20,1234,11434)
    row=json.loads(lab.anchor_path.read_text())
    assert (row['label'], row['subtype'], row['pid'], row['lport']) == ('benign', 'L2', __import__('os').getpid(), 1234)
    assert row['model'] == 'qwen3:4b'
    assert load_anchors(tmp_path).iloc[0].subtype == 'L2'


def test_scheduler_and_agent_model_pools_match():
    from anchorgate.redteam import EMULATOR_MODELS
    from anchorgate.agent_runner import AGENT_MODELS
    assert set(EMULATOR_MODELS) == {model.removeprefix('ollama/') for model in AGENT_MODELS}


@pytest.mark.parametrize('role', ['A', 'B', 'C', 'L'])
def test_standalone_emulators_use_matching_default_models(role, tmp_path, monkeypatch):
    import anchorgate.lab.clients as clients
    monkeypatch.setenv('ANCHORGATE_ANCHOR_DIR', str(tmp_path))
    monkeypatch.setenv('LLM_BASE_URL', 'http://127.0.0.1:11434/v1')
    monkeypatch.delenv('LLM_MODEL', raising=False)
    monkeypatch.delenv('MCP_HOST', raising=False)
    monkeypatch.setattr(Lab, '_detect_src_ip', lambda self: '127.0.0.1')
    monkeypatch.setattr(clients.random, 'choice', lambda values: 'qwen3:8b')
    lab = Lab(role, subtype='L1' if role == 'L' else None)
    assert lab.model == 'qwen3:8b'
    lab.anchor('llm_call', '127.0.0.1', 1, 2, 10, 20, 1234, 11434)
    record = json.loads(lab.anchor_path.read_text())
    assert record['model'] == 'qwen3:8b' and record['pid'] == __import__('os').getpid()


@pytest.mark.parametrize('url', ['http://localhost:11434/v1', 'http://127.0.0.1:1234/v1', 'https://example.test/v1', 'http://192.0.2.1:11434/v1'])
def test_lookalike_refuses_nonlocal_endpoint(url, monkeypatch):
    monkeypatch.setenv('LLM_BASE_URL',url); monkeypatch.setenv('ANCHORGATE_ALLOW_REAL_ENDPOINTS','1'); monkeypatch.setenv('LLM_MODEL','qwen3:4b')
    with pytest.raises(SystemExit): Lab('L', subtype='L1')


def test_lookalike_weights_and_parameters():
    import random
    weights=parse_role_weights('A=0.55,B=0.3,C=0.05,L=0.1')
    assert weights['L'] == 0.1 and parse_role_weights('L=1') == {'L':1}
    assert 'L' not in parse_role_weights('A=0.4,B=0.4,C=0.2')
    rng=random.Random(7)
    for _ in range(100):
        p=draw_parameters('L',rng)
        assert p['subtype'] in ('L1','L2','L3') and 0 <= p['jitter'] <= .3
        assert (20 <= p['interval_s'] <= 60) if p['subtype']=='L2' else (120 <= p['interval_s'] <= 600)
        assert 1024 <= p['prompt_size'] <= 4096 and 3 <= p['turns'] <= 6 and 50000 <= p['upload_size'] <= 2000000
    assert select_role({'L':1}, [], rng) == 'L'


def test_process_label_subtype_and_legacy(tmp_path, monkeypatch):
    from anchorgate.cli import main
    monkeypatch.setenv('ANCHORGATE_SESSION_KEY','process')
    a=tmp_path/'anchors'; a.mkdir(); (tmp_path/'logs').mkdir()
    base=dict(ts_start=101,ts_end=102,src_ip='127.0.0.1',actor='lab-L',label='benign',event='llm_call',dst_host='127.0.0.1',pid=11,lport=123,rport=11434)
    (a/'a.jsonl').write_text(json.dumps({**base,'subtype':'L3'})+'\n'+json.dumps({**base,'pid':12,'actor':'lab-A','label':'A','lport':124})+'\n')
    pd.DataFrame([dict(pid=11,process_name='python.exe',endpoint_kind='local',window_start=100,window_end=160),dict(pid=12,process_name='python.exe',endpoint_kind='local',window_start=100,window_end=160)]).to_csv(tmp_path/'sessions.csv',index=False)
    pd.DataFrame([dict(pid=11,process_name='python.exe',client_port=123,server_port=11434,start_ts=100,end_ts=103),dict(pid=12,process_name='python.exe',client_port=124,server_port=11434,start_ts=100,end_ts=103)]).to_csv(tmp_path/'flows.csv',index=False)
    main(['label','--sessions',str(tmp_path/'sessions.csv'),'--anchors',str(a),'--proclog',str(tmp_path/'logs'),'--flows',str(tmp_path/'flows.csv'),'--flows-out',str(tmp_path/'labeled-flows.csv'),'--out',str(tmp_path/'labeled.csv')])
    sessions=pd.read_csv(tmp_path/'labeled.csv',keep_default_na=False); flows=pd.read_csv(tmp_path/'labeled-flows.csv',keep_default_na=False)
    assert list(zip(sessions.label,sessions.subtype)) == [('benign','L3'),('A','')]
    assert list(zip(flows.label,flows.subtype)) == [('benign','L3'),('A','')]


def test_lookalike_cannot_use_gateway(monkeypatch):
    from anchorgate.cli import main
    with pytest.raises(SystemExit, match='cannot use a gateway'):
        main(['lab-client','--role','L','--gateway','127.0.0.1'])


def test_gateway_labels_preserve_subtype():
    from anchorgate.labeling import label_sessions, label_flows
    anchors = pd.DataFrame([dict(src_ip='192.0.2.1', ts_start=101, ts_end=102, label='benign', subtype='L1')])
    sessions = pd.DataFrame([dict(client_ip='192.0.2.1', window_start=100, window_end=160)])
    flows = pd.DataFrame([dict(client_ip='192.0.2.1', start_ts=101, end_ts=102)])
    assert label_sessions(sessions, anchors).iloc[0].subtype == 'L1'
    assert label_flows(flows, anchors).iloc[0].subtype == 'L1'

import json
from types import SimpleNamespace

import pandas as pd

from anchorgate.run_windows import load_run_windows, match_run_window


def make_anchor(run_id='good', pid=17, label='A', subtype=''):
    return dict(run_id=run_id, pid=pid, label=label, subtype=subtype, actor='lab-'+label, ts_start=110, ts_end=111, src_ip='127.0.0.1', lport=123, rport=11434)


def test_run_reconciliation_conditions(tmp_path):
    log=tmp_path/'runs.jsonl'
    runs=[dict(type='redteam',run_id=x,role='A',pid=999,start=100,end=300) for x in ('good','conflict','wrong_role','no_anchors','no_process')]
    log.write_text(''.join(json.dumps(x)+'\n' for x in runs))
    anchors=pd.DataFrame([make_anchor(),make_anchor('conflict',18),make_anchor('conflict',19),make_anchor('wrong_role',20,'B'),make_anchor('no_process',21)])
    windows, counts=load_run_windows(log, anchors, [dict(pid=17,process_name='python.exe',ts=120),dict(pid=20,process_name='python.exe',ts=120)])
    assert counts == {'reconciled':1,'conflicting':2,'no_anchors':1,'no_process':1}
    assert windows[0]['pid'] == 17


def test_run_window_name_reuse_and_grace():
    run=dict(pid=17,start=100,end=300,role='A',actor='lab-A',subtype='')
    def row(pid=17,name='python.exe',start=240,end=305): return SimpleNamespace(pid=pid, process_name=name, window_start=start, window_end=end)
    assert match_run_window(row(), [run]) == run
    assert match_run_window(row(end=305.001), [run]) is None
    assert match_run_window(row(start=99,end=160), [run]) is None
    assert match_run_window(row(pid=18), [run]) is None
    assert match_run_window(row(name='node.exe'), [run]) is None
    assert match_run_window(row(start=360,end=420), [run]) is None


def test_anchor_priority_and_process_name_fallback(tmp_path, monkeypatch):
    from anchorgate.cli import main
    monkeypatch.setenv('ANCHORGATE_SESSION_KEY','process')
    anchors=tmp_path/'anchors'; anchors.mkdir(); logs=tmp_path/'logs'; logs.mkdir()
    a=[dict(make_anchor(), event='llm_call', dst_host='127.0.0.1'), dict(make_anchor('other',17,'B'), ts_start=180, ts_end=181, event='llm_call', dst_host='127.0.0.1')]
    (anchors/'a.jsonl').write_text(''.join(json.dumps(x)+'\n' for x in a))
    (logs/'p.jsonl').write_text(json.dumps(dict(pid=17,process_name='python.exe',ts=120))+'\n')
    run=dict(type='redteam',run_id='good',role='A',pid=999,start=100,end=400)
    (tmp_path/'runs.jsonl').write_text(json.dumps(run)+'\n')
    sessions=pd.DataFrame([dict(pid=17,process_name='python.exe',endpoint_kind='local',window_start=160,window_end=220),dict(pid=17,process_name='python.exe',endpoint_kind='local',window_start=240,window_end=300),dict(pid=22,process_name='node.exe',endpoint_kind='local',window_start=240,window_end=300),dict(pid=17,process_name='python.exe',endpoint_kind='local',window_start=420,window_end=480)])
    sessions.to_csv(tmp_path/'sessions.csv',index=False)
    main(['label','--sessions',str(tmp_path/'sessions.csv'),'--anchors',str(anchors),'--proclog',str(logs),'--runs-log',str(tmp_path/'runs.jsonl'),'--out',str(tmp_path/'out.csv')])
    out=pd.read_csv(tmp_path/'out.csv',keep_default_na=False)
    assert list(zip(out.label,out.label_source)) == [('B','anchor'),('A','run_window'),('benign','process_name'),('','')]


def test_emulator_records_effective_identity(tmp_path, monkeypatch):
    import os
    from anchorgate.lab.clients import Lab
    monkeypatch.setenv('ANCHORGATE_RUN_ID','test-run'); monkeypatch.setenv('ANCHORGATE_RUNS_LOG',str(tmp_path/'runs.jsonl'))
    monkeypatch.setenv('ANCHORGATE_ANCHOR_DIR',str(tmp_path/'anchors')); monkeypatch.setenv('LLM_BASE_URL','http://127.0.0.1:11434/v1'); monkeypatch.setenv('LLM_MODEL','qwen3:4b')
    monkeypatch.delenv('MCP_HOST',raising=False); monkeypatch.setattr(Lab,'_detect_src_ip',lambda self:'127.0.0.1')
    lab=Lab('L', subtype='L2')
    row=json.loads((tmp_path/'runs.jsonl').read_text())
    assert row['run_id']==lab.run_id and row['role']=='L' and row['effective_pid']==os.getpid()
    assert row['executable'] and isinstance(row['command_line'],list) and row['command_line']


def test_finished_scheduler_record_includes_effective_identity(tmp_path):
    from anchorgate.redteam import finish_run
    path=tmp_path/'runs.jsonl'
    identity=dict(type='redteam_identity',run_id='abc',role='L',effective_pid=42,executable='python.exe',command_line=['python.exe','-m','anchorgate.cli','lab-client','--role','L'])
    path.write_text(json.dumps(identity)+'\n')
    finish_run(path,dict(type='redteam',run_id='abc',role='L',pid=5,start=10),0,20)
    result=json.loads(path.read_text().splitlines()[-1])
    assert result['pid']==5 and result['effective_pid']==42 and result['executable']=='python.exe'
    assert result['command_line']==identity['command_line'] and result['end']==20

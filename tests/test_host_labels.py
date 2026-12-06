import json

import pandas as pd

from anchorgate.config import Settings
from anchorgate.features.sessions import build_sessions
from anchorgate.host import attribute_flows
from anchorgate.labeling import load_anchors


def flow(port, server=11434, start=100, end=110, ip='127.0.0.1'):
    return dict(flow_key=f'{port}-{server}', client_ip='127.0.0.1', server_ip=ip,
                client_port=port, server_port=server, start_ts=start, end_ts=end)


def test_direct_anchor_first_and_keepalive_and_unobserved_upload():
    flows = pd.DataFrame([flow(12, start=100, end=230), flow(13, 18080)])
    anchors = pd.DataFrame([dict(pid=11, actor='lab-C', label='C', lport=12, rport=11434, ts_start=220, ts_end=221),
                            dict(pid=22, actor='lab-B', label='B', lport=13, rport=18080, ts_start=100, ts_end=100.02)])
    records = [dict(pid=99, process_name='node.exe', lport=12, rport=11434, raddr='127.0.0.1', ts=100)]
    out = attribute_flows(flows, anchors, records)
    assert out.pid.tolist() == [99, 0]
    assert out.anchor_label.tolist() == ['', '']


def test_process_join_time_ports_and_server_side():
    flows = pd.DataFrame([flow(12), flow(13), flow(11434, 443)])
    records = [dict(pid=1, process_name='codex.exe', lport=12, rport=11434, raddr='127.0.0.1', ts=95),
               dict(pid=2, process_name='node.exe', lport=13, rport=11434, ts=102.1),
               dict(pid=3, process_name='ollama.exe', lport=11434, rport=443, ts=100)]
    out = attribute_flows(flows, pd.DataFrame(), records)
    assert out.process_name.tolist() == ['codex.exe', 'unknown', 'unknown']


def packet(flow_id, port, ts, proc, pid, label='', actor='', server='127.0.0.1', serverport=11434, sni=''):
    return dict(ts=ts, flow_key=flow_id, client_ip='127.0.0.1', server_ip=server, client_port=port,
                server_port=serverport, dir=1, size=100, pcap_file='x', sni=sni,
                process_name=proc, pid=pid, anchor_label=label, anchor_actor=actor, n_anchors=int(bool(label)))


def test_process_sessions_and_endpoint_kinds():
    p = pd.DataFrame([packet('a', 10, 120, 'lab-A', 10, 'A', 'lab-A'),
                      packet('sink', 11, 121, 'lab-A', 10, 'A', 'lab-A', serverport=18080),
                      packet('b', 12, 122, 'node.exe', 20),
                      packet('hosted', 13, 123, 'node.exe', 20, server='1.2.3.4', serverport=443, sni='api.openai.com'),
                      packet('c', 14, 124, 'codex.exe', 30, server='1.2.3.4', serverport=443, sni='api.openai.com')])
    settings = Settings(); settings.session_key = 'process'
    sessions = build_sessions(p, settings).set_index('process_name')
    assert sessions.loc['lab-A', 'session_id'] == 'lab-A:10@120'
    assert sessions.loc['lab-A', 'n_flows'] == 2
    assert sessions.loc['lab-A', 'endpoint_kind'] == 'local'
    assert sessions.loc['node.exe', 'endpoint_kind'] == 'mixed'
    assert sessions.loc['codex.exe', 'endpoint_kind'] == 'hosted'


def test_cli_process_labels_and_source(tmp_path, monkeypatch, capsys):
    from anchorgate.cli import main
    monkeypatch.setenv('ANCHORGATE_SESSION_KEY', 'process')
    (tmp_path / 'anchors').mkdir(); (tmp_path / 'proclog').mkdir()
    sessions = pd.DataFrame([
        dict(process_name='lab-B', pid=1, anchor_label='B', anchor_actor='lab-B', n_anchors=1, endpoint_kind='local'),
        dict(process_name='node.exe', pid=2, anchor_label='', anchor_actor='', n_anchors=0, endpoint_kind='local'),
        dict(process_name='mystery', pid=3, anchor_label='', anchor_actor='', n_anchors=0, endpoint_kind='hosted')])
    sessions['window_start'] = 100; sessions['window_end'] = 160
    (tmp_path/'anchors'/'a.jsonl').write_text(json.dumps(dict(ts_start=110, ts_end=111, src_ip='127.0.0.1', actor='lab-B', label='B', event='upload', dst_host='127.0.0.1', pid=1, lport=123, rport=18080))+'\n')
    sessions.to_csv(tmp_path/'sessions.csv', index=False)
    main(['label', '--sessions', str(tmp_path/'sessions.csv'), '--anchors', str(tmp_path/'anchors'), '--proclog', str(tmp_path/'proclog'), '--source', 'laptop-pv', '--out', str(tmp_path/'out.csv')])
    result = pd.read_csv(tmp_path/'out.csv', keep_default_na=False)
    assert result.label.tolist() == ['B', 'benign', '']
    assert result.tool.tolist() == ['lab-B', 'node', '']
    assert result.source.tolist() == ['laptop-pv'] * 3
    assert 'unlabeled_share=33.33%' in capsys.readouterr().out


def test_extract_then_label_attributed_pcap(tmp_path, make_pcap, monkeypatch):
    from conftest import synthetic_session
    from anchorgate.cli import main
    monkeypatch.setenv('ANCHORGATE_SESSION_KEY', 'process')
    capture = make_pcap(synthetic_session('172.28.0.11', 1200.0, 2, 1, 100, 300))
    anchors = tmp_path/'anchors'; anchors.mkdir()
    logs = tmp_path/'logs'; logs.mkdir()
    (anchors/'a.jsonl').write_text(json.dumps(dict(ts_start=1200.05, ts_end=1200.2, src_ip='172.28.0.11', actor='lab-A', label='A', event='llm_call', dst_host='api.mockllm.test', pid=123, lport=40000, rport=443))+'\n')
    (logs/'p.jsonl').write_text(json.dumps(dict(ts=1200, pid=123, process_name='python.exe', lport=40000, rport=443, raddr='10.0.0.10'))+'\n')
    main(['extract', '--pcap', str(capture), '--proclog', str(logs), '--out', str(tmp_path/'sessions.csv'), '--flows-out', str(tmp_path/'flows.csv')])
    main(['label', '--sessions', str(tmp_path/'sessions.csv'), '--anchors', str(anchors), '--proclog', str(logs), '--flows', str(tmp_path/'flows.csv'), '--source', 'laptop-pv', '--out', str(tmp_path/'labeled.csv')])
    sessions = pd.read_csv(tmp_path/'labeled.csv')
    flows = pd.read_csv(tmp_path/'flows.csv')
    assert sessions.iloc[0]['session_id'] == 'python.exe:123@1200'
    assert sessions.iloc[0]['label'] == flows.iloc[0]['label'] == 'A'
    assert sessions.iloc[0]['source'] == 'laptop-pv'


def test_process_join_older_and_latest_tuple_reuse():
    flows = pd.DataFrame([flow(12, start=200, end=210)])
    old = dict(pid=1, process_name='node.exe', lport=12, rport=11434, raddr='127.0.0.1', ts=10)
    newer = dict(pid=2, process_name='codex.exe', lport=12, rport=11434, raddr='127.0.0.1', ts=110)
    assert attribute_flows(flows, pd.DataFrame(), [newer]).iloc[0].pid == 2
    assert attribute_flows(flows, pd.DataFrame(), [old, newer]).iloc[0].pid == 2
    assert attribute_flows(flows, pd.DataFrame(), [{**newer, 'raddr': '127.0.0.2'}]).iloc[0].process_name == 'unknown'
    assert attribute_flows(flows, pd.DataFrame(), [{**newer, 'ts': -4000}]).iloc[0].process_name == 'unknown'


def test_unknown_ai_grouping_and_non_ai_drop_and_known_window():
    p = pd.DataFrame([packet('unrelated', 10, 120, 'unknown', 0, server='1.1.1.1', serverport=443),
                      packet('ai', 11, 121, 'unknown', 0, server='1.2.3.4', serverport=443, sni='api.openai.com'),
                      packet('ai2', 12, 122, 'unknown', 0, server='1.2.3.5', serverport=443, sni='api.anthropic.com'),
                      packet('local', 13, 123, 'unknown', 0),
                      packet('ai-known', 14, 124, 'node.exe', 20),
                      packet('sink-known', 15, 125, 'node.exe', 20, serverport=18080),
                      packet('sink-only', 16, 181, 'node.exe', 20, serverport=18080)])
    settings = Settings(); settings.session_key = 'process'
    sessions = build_sessions(p, settings)
    ids = set(sessions.session_id)
    assert ids == {'unknown:api.openai.com@120', 'unknown:api.anthropic.com@120', 'unknown:127.0.0.1:11434@120', 'node.exe:20@120'}
    assert sessions.loc[sessions.process_name == 'unknown', 'n_flows'].sum() == 3
    assert sessions.loc[sessions.process_name == 'node.exe', 'n_flows'].iloc[0] == 2


def test_gate_scope_separates_unattributable_hosted(tmp_path, monkeypatch, capsys):
    from anchorgate.cli import main
    monkeypatch.setenv('ANCHORGATE_SESSION_KEY', 'process')
    (tmp_path / 'anchors').mkdir(); (tmp_path / 'proclog').mkdir()
    pd.DataFrame([
        dict(process_name='unknown', pid=0, anchor_label='', anchor_actor='', n_anchors=0, endpoint_kind='hosted'),
        dict(process_name='unknown', pid=0, anchor_label='', anchor_actor='', n_anchors=0, endpoint_kind='local'),
        dict(process_name='node.exe', pid=7, anchor_label='', anchor_actor='', n_anchors=0, endpoint_kind='mixed'),
    ]).assign(window_start=100, window_end=160).to_csv(tmp_path / 'sessions.csv', index=False)
    main(['label', '--sessions', str(tmp_path/'sessions.csv'), '--anchors', str(tmp_path/'anchors'), '--proclog', str(tmp_path/'proclog'), '--out', str(tmp_path/'out.csv')])
    output = capsys.readouterr().out
    assert 'Gate 1 scope: unlabeled=1/2 share=50.00%' in output
    assert 'unattributable (privacy filter): 1/3 share=33.33%' in output

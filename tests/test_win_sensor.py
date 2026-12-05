from __future__ import annotations

import socket
import struct
import dpkt
import pytest
from anchorgate.features.flows import read_packets, attach_sni
from anchorgate.features.sessions import build_sessions
from anchorgate.winpcap import sanitize_directory, verify
from conftest import _frame, client_hello


def write_records(path, linktype, records):
    with path.open('wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype))
        for i, (frame, orig) in enumerate(records):
            f.write(struct.pack('<IIII', i + 1, 0, len(frame), orig))
            f.write(frame)


@pytest.mark.parametrize('version', [4, 6])
def test_truncated_loopback(tmp_path, version):
    tcp = bytes(dpkt.tcp.TCP(sport=40000, dport=11434, data=b'hello world'))
    if version == 4:
        ip = dpkt.ip.IP(src=socket.inet_pton(socket.AF_INET, '127.0.0.1'), dst=socket.inet_pton(socket.AF_INET, '127.0.0.1'), p=6, data=tcp)
        ip.len = len(ip)
        raw = bytes(ip)
        limit = 38
    else:
        ip = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, '::1'), dst=socket.inet_pton(socket.AF_INET6, '::1'), nxt=6, plen=len(tcp), data=tcp)
        raw = bytes(ip)
        limit = 58
    frame = struct.pack('<I', 2 if version == 4 else 24) + raw
    path = tmp_path / 'loopback-test.pcap'
    write_records(path, 0, [(frame[:limit], len(frame))])
    packets, sni = read_packets(path, [11434])
    assert packets.iloc[0]['size'] == 11
    assert packets.iloc[0]['client_port'] == 40000
    assert packets.iloc[0]['server_port'] == 11434
    assert packets.iloc[0]['dir'] == 1
    assert len(build_sessions(attach_sni(packets, sni))) == 1
    assert verify(tmp_path) == (1, 1, 0)
    write_records(path, 0, [(frame, len(frame))])
    assert verify(tmp_path)[2] == 1


def test_sanitize_closed_and_preserve_origlen(tmp_path):
    raw = tmp_path / 'raw'
    raw.mkdir()
    hello = _frame('10.0.0.1', '10.0.0.2', 40000, 443, client_hello('api.openai.com'))
    app = _frame('10.0.0.1', '10.0.0.2', 40000, 443, b'\x17\x03\x03' + b'x' * 100)
    old = raw / 'old.pcap'
    newest = raw / 'new.pcap'
    write_records(old, 1, [(hello, len(hello)), (app, len(app))])
    write_records(newest, 1, [(app, len(app))])
    import os
    os.utime(old, (1, 1))
    assert sanitize_directory(raw, tmp_path / 'out') == 1
    assert not old.exists() and newest.exists()
    output = tmp_path / 'out' / 'old.pcap'
    packets, sni = read_packets(output, [443])
    assert 'api.openai.com' in sni.values()
    assert len(packets) == 2
    with output.open('rb') as f:
        f.read(24)
        first = struct.unpack('<IIII', f.read(16))
        f.read(first[2])
        second = struct.unpack('<IIII', f.read(16))
    assert first[2] == len(hello)
    assert second[2] == 54 and second[3] == len(app)


def test_proclog_filters_connections(tmp_path, monkeypatch):
    import json
    from collections import namedtuple
    from types import SimpleNamespace
    from anchorgate import proclog
    Addr = namedtuple('Addr', 'ip port')
    def conn(pid, lp, rp):
        return SimpleNamespace(pid=pid, laddr=Addr('127.0.0.1', lp), raddr=Addr('127.0.0.1', rp), status='ESTABLISHED')
    connections = [conn(1, 3000, 11434), conn(2, 11434, 3001), conn(3, 3002, 443), conn(4, 3003, 443), conn(5, 3004, 8080), conn(6, 3005, 9000)]
    names = {1: 'anything', 2: '', 3: 'CoDeX.ExE', 4: 'browser.exe', 5: 'codex.exe', 6: 'anything'}
    monkeypatch.setenv('ANCHORGATE_AI_ENDPOINTS', '127.0.0.1:9000')
    monkeypatch.setattr(proclog.psutil, 'net_connections', lambda kind: connections)
    monkeypatch.setattr(proclog.psutil, 'Process', lambda pid: SimpleNamespace(name=lambda: names[pid]))
    current = proclog.poll(tmp_path, set())
    rows = [json.loads(line) for line in next(tmp_path.glob('*.jsonl')).read_text().splitlines()]
    assert {row['pid'] for row in rows} == {1, 2, 3, 6}
    proclog.poll(tmp_path, current)
    assert len(next(tmp_path.glob('*.jsonl')).read_text().splitlines()) == 4


def test_sanitize_final_file_and_extract(tmp_path):
    from anchorgate.cli import main
    raw = tmp_path / 'raw'
    raw.mkdir()
    frame = _frame('10.0.0.1', '10.0.0.2', 40000, 443, client_hello('api.openai.com'))
    write_records(raw / 'wifi_00001.pcap', 1, [(frame, len(frame))])
    write_records(raw / 'wifi_00002.pcap', 1, [(frame, len(frame))])
    assert sanitize_directory(raw, tmp_path) == 1
    assert sanitize_directory(raw, tmp_path, include_newest=True) == 1
    assert not list(raw.glob('*.pcap'))
    main(['extract', '--pcap-dir', str(tmp_path), '--out', str(tmp_path / 'sessions.csv'), '--flows-out', str(tmp_path / 'flows.csv')])
    import pandas as pd
    assert len(pd.read_csv(tmp_path / 'flows.csv')) == 1
    assert pd.read_csv(tmp_path / 'sessions.csv').shape[0] == 1

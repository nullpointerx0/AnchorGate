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
    import psutil
    from anchorgate import proclog
    Addr = namedtuple('Addr', 'ip port')
    def conn(pid, lp, rp):
        return SimpleNamespace(pid=pid, laddr=Addr('127.0.0.1', lp), raddr=Addr('127.0.0.1', rp), status='ESTABLISHED')
    connections = [conn(1, 3000, 11434), conn(2, 11434, 3001), conn(3, 3002, 443), conn(4, 3003, 443), conn(5, 3004, 8080), conn(6, 3005, 9000)]
    names = {1: 'anything', 2: '', 3: 'CoDeX.ExE', 4: 'browser.exe', 5: 'codex.exe', 6: 'anything'}
    monkeypatch.setenv('ANCHORGATE_AI_ENDPOINTS', '127.0.0.1:9000')
    monkeypatch.setattr(psutil, 'net_connections', lambda kind: connections)
    monkeypatch.setattr(psutil, 'Process', lambda pid: SimpleNamespace(name=lambda: names[pid]))
    poller = proclog.Poller(system='Linux')
    assert poller.delay() == 0.1
    poller.poll(tmp_path)
    assert poller.delay() == 0.05
    rows = [json.loads(line) for line in next(tmp_path.glob('*.jsonl')).read_text().splitlines()]
    assert {row['pid'] for row in rows} == {1, 3, 6}
    poller.poll(tmp_path)
    assert len(next(tmp_path.glob('*.jsonl')).read_text().splitlines()) == 3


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


def test_verify_network_payload_policy(tmp_path):
    from anchorgate.winpcap import verify_details
    src, dst = '10.0.0.1', '10.0.0.2'
    hello = client_hello('api.openai.com')
    header = _frame(src, dst, 40000, 443, b'')
    valid = _frame(src, dst, 40000, 443, hello)
    app_data = b'\x17\x03\x03\x00\x04data'
    app = _frame(src, dst, 40000, 443, app_data)
    other = _frame(src, dst, 40000, 443, b'not a TLS handshake')
    mixed = _frame(src, dst, 40000, 443, hello + app_data)
    frames = [header, valid, other, app, mixed]
    write_records(tmp_path/'net-test.pcap', 1, [(f,len(f)) for f in frames])
    result = verify_details(tmp_path)
    assert result['network_files'] == 1 and result['network_frames'] == 5
    assert result['failures'] == 3
    assert result['failure_types'] == {'non_handshake_payload':1, 'tls_application_data':1, 'trailing_after_clienthello':1}
    assert [row['frame'] for row in result['examples']] == [3,4,5]


def test_sanitizer_clienthello_only_and_offload(tmp_path):
    from anchorgate.winpcap import sanitize_file, verify_details, _pcap_records
    src, dst = '10.0.0.1', '10.0.0.2'
    hello = client_hello('api.openai.com')
    app = b'\x17\x03\x03\x00\x04data'
    server = b'\x16\x03\x03\x00\x04\x02abc' + app
    frames = [_frame(dst, src, 443, 40000, server),
              _frame(src, dst, 40000, 443, hello + app),
              _frame(src, dst, 40000, 443, app)]
    offload = bytearray(_frame(src, dst, 40000, 443, hello + app))
    offload[16:18] = b'\x00\x00'
    frames.append(bytes(offload))
    offload_app = bytearray(_frame(src, dst, 40000, 443, app))
    offload_app[16:18] = b'\x00\x00'
    frames.append(bytes(offload_app))
    large_total = bytearray(_frame(src, dst, 40000, 443, hello + app))
    large_total[16:18] = (len(large_total) + 1).to_bytes(2, 'big')
    frames.append(bytes(large_total))
    raw = tmp_path / 'raw.pcap'
    out = tmp_path / 'out' / 'network.pcap'
    write_records(raw, 1, [(f, len(f)) for f in frames])
    sanitize_file(raw, out, remove_source=False)
    assert raw.exists()
    with out.open('rb') as fh:
        _, records = _pcap_records(fh)
        records = list(records)
    assert [len(f) for f, _ in records] == [54, 54 + len(hello), 54, 54 + len(hello), 54, 54 + len(hello)]
    assert [n for _, n in records] == list(map(len, frames))
    assert verify_details(out.parent)['failures'] == 0
    write_records(raw, 1, [(frames[3], len(frames[3]))])
    assert verify_details(tmp_path)['failure_types'] == {'trailing_after_clienthello': 1}


def test_verifier_rejects_serverhello_and_accepts_partial_clienthello(tmp_path):
    from anchorgate.winpcap import verify_details
    records = [b'\x16\x03\x03\x00\x04\x02abc', b'\x16\x03\x03\x00\x64\x01abc']
    frames = [_frame('10.0.0.1', '10.0.0.2', 40000, 443, payload) for payload in records]
    write_records(tmp_path / 'net-test.pcap', 1, [(f, len(f)) for f in frames])
    assert verify_details(tmp_path)['failure_types'] == {'non_clienthello_handshake': 1}

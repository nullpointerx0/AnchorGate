"""Regressions for asserted TCP ownership and independent device delivery."""
from __future__ import annotations

import json
import os
import socket
from functools import partial

import httpx
import pandas as pd
import pytest

from anchorgate.device_logger import DeviceReporter, PendingObservations
from anchorgate import host
from anchorgate.linux_tcp import LinuxTcpOwners, matching_sockets
from anchorgate.schemas import DeviceBatch
from anchorgate.store import Store
from anchorgate.tcp_observation import ConnectionHistory, WindowsTcpTable

# These cover the lifetime join; the default join is the legacy one.
attribute_flows = partial(host.attribute_flows, attribution="lifetime")
attribute_device_packets = partial(host.attribute_device_packets, attribution="lifetime")


def observation(ts, pid=10, name='client', **extra):
    return dict(ts=ts, pid=pid, process_name=name, laddr='127.0.0.1', lport=52000,
                raddr='127.0.0.1', rport=18080, **extra)


def flow(start, end, ip='127.0.0.1'):
    return dict(client_ip=ip, client_port=52000, server_ip='127.0.0.1', server_port=18080,
                start_ts=start, end_ts=end)


def device_pids(records, timestamps):
    packets = pd.DataFrame([dict(flow(timestamps[0], timestamps[-1]), pid=0, process_name='unknown',
                                 flow_key='same-tuple', ts=ts) for ts in timestamps])
    device_records = [dict(record, device_id='client') for record in records]
    devices = [dict(ip='127.0.0.1', device_id='client')]
    return attribute_device_packets(packets, device_records, devices, 'gateway').pid.tolist()


@pytest.mark.parametrize('skew', [-3, -1.5, -.5, -.05, -.02, .02, .05, .5, 1.5, 3])
def test_lifetime_matches_bounded_clock_skew(skew):
    records = [observation(100 + skew, seen_until=100.03 + skew)]
    expected = 10 if abs(skew) <= 2 else 0
    result = attribute_flows(pd.DataFrame([flow(100, 100.05)]), pd.DataFrame(), records)
    assert result.pid.tolist() == [expected]
    assert device_pids(records, [100 + i / 100 for i in range(6)]) == [expected] * 6


def test_exact_overlap_beats_nearby_owner_even_with_newer_start():
    records = [observation(96, seen_until=100.001),
               observation(100.051, 20, seen_until=100.1)]
    result = attribute_flows(pd.DataFrame([flow(100, 100.05)]), pd.DataFrame(), records)
    assert result.pid.tolist() == [10]
    assert device_pids(records, [100, 100.025, 100.05]) == [10, 10, 10]


def test_two_nearby_distinct_owners_remain_unattributed_with_legacy_evidence():
    records = [observation(99, seen_until=99.03), observation(101, 20, seen_until=101.03),
               observation(99.96, 30)]
    result = attribute_flows(pd.DataFrame([flow(100, 100.05)]), pd.DataFrame(), records)
    assert result.pid.tolist() == [0]
    assert device_pids(records, [100, 100.025, 100.05]) == [0, 0, 0]


def test_legacy_lookup_ends_at_bounded_rollout_for_the_sensor():
    records = [observation(50), dict(observation(100, seen_until=101), lport=52100)]
    result = attribute_flows(pd.DataFrame([flow(60, 61), flow(110, 111)]), pd.DataFrame(), records)
    assert result.pid.tolist() == [10, 0]
    assert device_pids(records, [60, 61]) == [10, 10]
    assert device_pids(records, [110, 111]) == [0, 0]


def test_reused_tuple_applies_overlap_and_tolerance_per_packet():
    records = [observation(100, seen_until=100.03), observation(102.24, 20, seen_until=102.28)]
    assert device_pids(records, [100.02, 100.055, 101.3, 102.23, 102.26]) == [10, 10, 0, 20, 20]


def test_closed_owner_remains_matchable_without_claiming_reused_port():
    history = ConnectionHistory()
    first = history.update([observation(100)])
    assert history.update([observation(100.05)]) == []
    final = history.update([])
    assert final == [observation(100, seen_until=100.05)]
    replacement = history.update([observation(130, 20)])
    unnamed = [observation(100.001, 0, 'System Idle Process'), observation(130, None, ''),
               observation(130.001, 77, '')]
    results = attribute_flows(pd.DataFrame([flow(99.99, 100.03), flow(110, 111),
                                             flow(129.9, 130), flow(99, 131),
                                             flow(100, 100.1, '127.0.0.2')]), pd.DataFrame(),
                              first + final + replacement + unnamed)
    assert results.pid.tolist() == [10, 0, 20, 0, 0]


def test_legacy_pid_zero_and_unnamed_never_beat_a_named_record():
    records = [observation(100), observation(101, 0, 'System Idle Process'), observation(102, 45, '')]
    result = attribute_flows(pd.DataFrame([flow(100, 101)]), pd.DataFrame(), records)
    assert result.pid.tolist() == [10]


def test_remote_flow_gets_its_observed_owner_after_post_and_port_reuse():
    records = [observation(100.01, device_id='client', seen_until=100.02),
               observation(400.01, 20, device_id='client', seen_until=400.02)]
    devices = [dict(ip='127.0.0.1', device_id='client')]
    packets = pd.DataFrame([dict(flow(start, end), pid=0, process_name='unknown', flow_key=key, ts=ts)
                            for key, start, end in [('a', 100, 100.03), ('b', 200, 200.03), ('c', 400, 400.03)]
                            for ts in (start, end)])
    result = attribute_device_packets(packets, records, devices, 'gateway')
    assert result.pid.tolist() == [10, 10, 0, 0, 20, 20]


def test_windows_table_decodes_network_address_port_and_owner(monkeypatch):
    table = WindowsTcpTable.__new__(WindowsTcpTable)
    row4 = (5, socket.inet_aton('127.0.0.1'), socket.htons(52000), socket.inet_aton('127.0.0.1'),
            socket.htons(18080), 10)
    addr6 = socket.inet_pton(socket.AF_INET6, '::1')
    row6 = (addr6, 0, socket.htons(52001), addr6, 0, socket.htons(18080), 5, 20)
    monkeypatch.setattr(table, '_rows', lambda family, _: [row4, (*row4[:-1], 0)]
                        if family == socket.AF_INET else [row6])
    result = table.connections({18080})
    assert [(c.pid, c.laddr, c.raddr) for c in result] == [
        (10, ('127.0.0.1', 52000), ('127.0.0.1', 18080)),
        (20, ('::1', 52001), ('::1', 18080))]


def test_linux_reads_matched_inodes_once_and_drops_closed_owners(tmp_path, monkeypatch):
    header = 'sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n'
    row = ' 0: 0100007F:CB20 0100007F:46A0 01 00:00 00:00 00 1000 0 101\n'
    unrelated = row.replace('46A0', '46A1').replace('101', '102')
    wait = row.replace(' 01 ', ' 06 ').replace('101', '103')
    ipv6 = row.replace('0100007F', '00000000000000000000000001000000')
    assert len(matching_sockets(header + ipv6, 6, '::1', {18080})) == 1
    mapped = row.replace('0100007F', '0000000000000000FFFF00000100007F')
    assert len(matching_sockets(header + mapped, 6, '127.0.0.1', {18080})) == 1
    net = tmp_path / 'net'
    net.mkdir()
    tcp = net / 'tcp'
    tcp.write_text(header + row + unrelated + wait, encoding='ascii')
    table = LinuxTcpOwners('127.0.0.1', {18080}, proc=tmp_path)
    calls = []

    def find(inodes):
        calls.append(inodes)
        return {101: {os.getpid()}}

    monkeypatch.setattr(table, '_find_owners', find)
    assert [c.pid for c, _ in table.connections()] == [os.getpid()]
    assert [c.pid for c, _ in table.connections()] == [os.getpid()]
    assert calls == [{101}]
    tcp.write_text(header + unrelated, encoding='ascii')
    assert list(table.connections()) == []
    assert not table.cached


def test_linux_retries_new_inode_owners_with_bounded_backoff(tmp_path, monkeypatch):
    import anchorgate.linux_tcp as linux

    net = tmp_path / 'net'
    net.mkdir()
    tcp = net / 'tcp'
    header = 'sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n'
    row = ' 0: 0100007F:CB20 0100007F:46A0 01 00:00 00:00 00 1000 0 101\n'
    hidden = row.replace('CB20', 'CB21').replace('101', '102')
    tcp.write_text(header + row + hidden, encoding='ascii')
    table = LinuxTcpOwners('127.0.0.1', {18080}, proc=tmp_path)
    now = 0.0
    calls = []

    def find(inodes):
        calls.append(inodes)
        return {101: {os.getpid()}} if now >= .03 and 101 in inodes else {}

    monkeypatch.setattr(linux.time, 'monotonic', lambda: now)
    monkeypatch.setattr(table, '_find_owners', find)
    assert list(table.connections()) == []
    now = .01
    assert list(table.connections()) == []
    for now in (.03, .07, .14, .30, .40, 10.0):
        assert [conn.pid for conn, _ in table.connections()] == [os.getpid()]
    assert calls == [{101, 102}, {101, 102}, {102}, {102}]
    tcp.write_text(header, encoding='ascii')
    assert list(table.connections()) == []
    assert not table.cached and not table.retries


def test_retry_keeps_failed_batches_and_updates_arriving_during_post(monkeypatch):
    import anchorgate.device_logger as logger

    pending = PendingObservations()
    rows = [observation(100, seen_until=100.1), observation(200, seen_until=200.1)]
    updated = observation(100, seen_until=100.2)
    pending.add(rows)
    reporter = DeviceReporter('127.0.0.1', 8080, 'client', 'Windows', None)
    monkeypatch.setattr(logger, 'POST_CHUNK', 1)
    seen = []

    def handle(request):
        if request.method == 'GET':
            return httpx.Response(200, json={'unix_time': logger.time.time()})
        seen.append(json.loads(request.content)['records'][0])
        if len(seen) == 1:
            pending.add([updated])
        return httpx.Response(503 if len(seen) == 2 else 200)

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            reporter.send(client, pending)
        assert [row for _, row in pending.snapshot()['127.0.0.1']] == [updated, rows[1]]
        reporter.send(client, pending)
    assert seen == [rows[0], rows[1], updated, rows[1]]
    assert not pending.snapshot()


def test_device_evidence_offsets_both_times_and_retries_idempotently(tmp_path):
    store = Store(tmp_path / 'live.sqlite')
    batch = DeviceBatch(os='Windows', device_ip='127.0.0.1', clock_offset=10,
                        records=[observation(100, seen_until=100.125)])
    store.add_device_batch('client', batch)
    store.add_device_batch('client', batch)
    assert [(r['ts'], r['seen_until']) for r in store.device_records()] == [(110, 110.125)]
    store.conn.close()

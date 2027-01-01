"""Stage M3: the unattended Test 2 runners. No network, capture, Ollama or systemd."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
import csv
from datetime import datetime, timedelta, timezone
import inspect
import json
import math
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import time
from types import SimpleNamespace

import psutil
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))

import test2_common as common  # noqa: E402
import test2_device as device  # noqa: E402
import test2_gateway as gateway  # noqa: E402
import test2_recording as recording  # noqa: E402
import test2_schedule as schedule  # noqa: E402

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))
PEER, GATEWAY = '100.115.68.150', '100.115.172.237'
T0 = datetime(2026, 12, 26, 18, 0, tzinfo=UTC)
windows_only = pytest.mark.skipif(sys.platform != 'win32', reason='the gateway supervisor is Windows-only')


# --- time ---------------------------------------------------------------------
def test_start_time_parsing_and_rollover():
    assert common.parse_start('2026-12-26T23:30:00+05:30') == datetime(2026, 12, 26, 18, 0, tzinfo=UTC)
    assert common.parse_start('2026-12-26T18:00Z') == T0
    evening = datetime(2026, 12, 26, 22, 0, tzinfo=IST)
    assert common.parse_start('23:30', evening, local_time=True) == datetime(2026, 12, 26, 23, 30, tzinfo=IST)
    assert common.parse_start('01:00', evening, local_time=True) == datetime(2026, 12, 27, 1, 0, tzinfo=IST)
    assert common.parse_start('22:00', evening, local_time=True) == datetime(2026, 12, 27, 22, 0, tzinfo=IST)
    year_end = datetime(2026, 12, 31, 23, 50, tzinfo=IST)
    assert common.parse_start('00:10', year_end, local_time=True) == datetime(2027, 1, 1, 0, 10, tzinfo=IST)
    for bad in ('23:30', '2026-12-26T23:30:00', 'tonight'):
        with pytest.raises(ValueError):
            common.parse_start(bad)


def test_window_lead_and_tail():
    long = common.Window.create(T0, 4)
    assert (long.device_start - long.start, long.end - long.device_end) == (timedelta(seconds=240), timedelta(seconds=180))
    short = common.Window.create(T0, 0.17)
    assert (short.device_start - short.start, short.end - short.device_end) == (timedelta(seconds=90), timedelta(seconds=20))
    for bad in (0.1, 25, float('nan')):
        with pytest.raises(ValueError):
            common.Window.create(T0, bad)


def test_status_file_survives_a_reader_holding_it_open(tmp_path, monkeypatch):
    real, failures = os.replace, []

    def busy(source, target):
        if len(failures) < 3:
            failures.append(1)
            raise PermissionError('open in a viewer')
        real(source, target)

    monkeypatch.setattr(common.os, 'replace', busy)
    monkeypatch.setattr(common.time, 'sleep', lambda _: None)
    common.atomic_write(tmp_path / 'STATUS.md', 'ok')
    assert (tmp_path / 'STATUS.md').read_text() == 'ok'


@pytest.mark.parametrize('errors, stopped, payload, frames, seen, gaps, expected', [
    ([], False, False, 10, 'x', False, 'OK'),
    ([], False, False, 10, 'x', True, 'OK WITH GAPS'),
    ([], False, False, 0, 'x', False, 'NO TRAFFIC'),
    ([], False, False, 10, None, True, 'NO TRAFFIC'),
    ([], True, False, 10, 'x', False, 'STOPPED EARLY'),
    ([('demo-start', 'boom')], True, False, 0, None, False, 'FAILED at demo-start'),
    ([('stop', 'boom')], False, True, 10, 'x', False, 'PAYLOAD CHECK FAILED'),
])
def test_every_status_outcome(errors, stopped, payload, frames, seen, gaps, expected):
    status = gateway.outcome(errors, stopped, payload, frames, seen, gaps)
    assert status == expected
    key = 'FAILED' if status.startswith('FAILED at ') else status
    assert key in gateway.NEXT and key in gateway.EXIT


# --- the laptop supervisor ----------------------------------------------------
def wait_for_file(path):
    # A venv python killed in its first milliseconds leaves its suspended child behind.
    deadline = time.monotonic() + 20
    while not path.exists():
        assert time.monotonic() < deadline, f'{path} never appeared'
        time.sleep(0.05)


class Clocked(gateway.Gateway):
    """A supervisor on a fake clock, with fake processes."""

    def __init__(self, tmp_path, hours=4, start=None):
        args = argparse.Namespace(peer=PEER, hours=hours, shell='pwsh', check_only=False)
        self.clock = T0.timestamp()
        super().__init__(args, common.Window.create(start or T0, hours), root=tmp_path)
        self.alive: set[int] = set()
        self.launched: list[str] = []
        self.next_pid = 100
        self.stats.update(adapter='wt0', gateway_ip=GATEWAY)

    def now(self):
        return self.clock

    def wait_until(self, until):
        if not self.stopped:
            self.clock = max(self.clock, until)

    def capture_processes(self):
        return []

    def netbird_note(self):
        return ''

    def relaunch(self, name, part):
        self.next_pid += 1
        self.alive.add(self.next_pid)
        part.job = dict(part.job, pid=self.next_pid)
        part.started = self.clock
        part.launches += 1
        self.restarts += 1
        self.launched.append(name)

    def add_parts(self):
        for pid, name in enumerate(gateway.COMPONENTS, 1):
            self.alive.add(pid)
            self.parts[name] = gateway.Component({'name': name, 'pid': pid}, self.clock)

    def step(self, name, seconds, adapter=True):
        for _ in range(int(seconds / gateway.TICK_S)):
            self.clock += gateway.TICK_S
            self.supervise(name, adapter)


@pytest.fixture
def supervisor(tmp_path, monkeypatch):
    run = Clocked(tmp_path)
    monkeypatch.setattr(gateway, 'process_for', lambda job: job['pid'] if job['pid'] in run.alive else None)
    monkeypatch.setattr(gateway, 'kill', lambda processes: run.alive.difference_update(processes) or [])
    run.add_parts()
    return run


def test_a_dead_capture_is_restarted_with_backoff_and_the_gap_is_logged(supervisor):
    supervisor.alive.discard(supervisor.parts['capture'].job['pid'])
    supervisor.step('capture', 10)
    assert supervisor.launched == []  # first the back-off
    supervisor.step('capture', 30)
    assert supervisor.launched == ['capture']
    assert any('capture stopped' in event for event in supervisor.events)
    assert any('capture running again; gap from' in event for event in supervisor.events)
    assert supervisor.restarts == 1 and supervisor.errors == []


def test_capture_gives_up_after_the_limit(supervisor, monkeypatch):
    monkeypatch.setattr(supervisor, 'relaunch', lambda name, part: supervisor.launched.append(name))
    supervisor.alive.discard(supervisor.parts['capture'].job['pid'])
    with pytest.raises(gateway.GiveUp):
        supervisor.step('capture', 3600)
    assert len(supervisor.launched) == len(gateway.RESTART_DELAYS_S)


def test_a_failing_restart_is_counted_and_retried(supervisor, monkeypatch):
    def refuse(name, part):
        supervisor.launched.append(name)
        raise OSError('access denied')

    monkeypatch.setattr(supervisor, 'relaunch', refuse)
    supervisor.alive.discard(supervisor.parts['serve'].job['pid'])
    supervisor.step('serve', 3600)
    assert len(supervisor.launched) == len(gateway.RESTART_DELAYS_S)
    assert supervisor.errors[0][0] == 'serve'  # reported, but capture keeps running
    assert supervisor.parts['serve'].gave_up


def test_losing_proclog_for_good_is_not_a_failure(supervisor, monkeypatch):
    monkeypatch.setattr(supervisor, 'relaunch', lambda name, part: None)
    supervisor.alive.discard(supervisor.parts['proclog'].job['pid'])
    supervisor.step('proclog', 3600)
    assert supervisor.parts['proclog'].gave_up and supervisor.errors == []


def test_a_healthy_period_resets_the_restart_limit(supervisor):
    for _ in range(len(gateway.RESTART_DELAYS_S) + 3):
        supervisor.alive.discard(supervisor.parts['sink'].job['pid'])
        supervisor.step('sink', 200)
        supervisor.step('sink', gateway.HEALTHY_RESET_S)
    assert supervisor.errors == [] and supervisor.parts['sink'].failures == 0


def test_a_missing_adapter_does_not_use_up_restarts(supervisor):
    supervisor.alive.discard(supervisor.parts['capture'].job['pid'])
    supervisor.step('capture', 1800, adapter=False)
    assert supervisor.launched == [] and supervisor.parts['capture'].failures == 0
    supervisor.step('capture', 10)
    assert supervisor.launched == ['capture']
    assert any('adapter is back' in event for event in supervisor.events)


def test_a_quiet_capture_is_restarted_only_while_the_peer_is_heard(supervisor, tmp_path):
    (supervisor.run / 'pcap').mkdir(parents=True)
    (supervisor.run / 'pcap/demo-netbird-ipv4_00001_x.pcap').write_bytes(b'0' * 80)
    pid = supervisor.parts['capture'].job['pid']
    supervisor.watch_capture(True)
    supervisor.clock += gateway.STALL_S + 60
    supervisor.watch_capture(True)
    assert pid in supervisor.alive  # nebula is silent, so no traffic is expected
    supervisor.stats['peer_heard_at'] = supervisor.clock
    supervisor.watch_capture(True)
    assert pid not in supervisor.alive
    assert any('has not grown' in event for event in supervisor.events)


def devices(last_seen):
    rows = [{'gateway': True, 'ip': 'local', 'last_seen': 0}]
    return rows + ([] if last_seen is None else [{'gateway': False, 'ip': PEER, 'last_seen': last_seen}])


def test_a_peer_that_never_connects_is_logged_once_and_closed(supervisor):
    start = supervisor.window.device_start.timestamp()
    for offset in range(-200, 600, 10):
        supervisor.clock = start + offset
        supervisor.watch_peer(devices(None))
    assert supervisor.peer.since == start
    supervisor.peer.close(start + 600, 'still silent')
    assert len([e for e in supervisor.events if 'unreachable' in e]) == 2
    assert 'to 2026-12-26T18:14:00+00:00 (still silent)' in supervisor.events[-1]
    assert supervisor.stats['peer_last_seen'] is None


def test_peer_silence_is_logged_from_and_to_and_ignores_an_unknown_api(supervisor):
    start = supervisor.window.device_start.timestamp()
    supervisor.clock = start + 100
    supervisor.watch_peer(devices(start + 99))
    supervisor.clock = start + 400
    supervisor.watch_peer(None)  # serve is down: we do not know
    assert supervisor.events == []
    supervisor.watch_peer(devices(start + 99))
    supervisor.clock = start + 500
    supervisor.watch_peer(devices(start + 500))
    assert supervisor.peer.periods == [(start + 99, start + 500)]
    assert 'peer unreachable from 2026-12-26T18:05:39+00:00 to 2026-12-26T18:12:20+00:00' in supervisor.events[-1]
    assert supervisor.stats['peer_last_seen'] == '2026-12-26T18:12:20+00:00'


def test_hard_preflight_failure_stops_at_once(tmp_path, monkeypatch):
    run = Clocked(tmp_path)

    def wrong_firewall(quick=False):
        raise gateway.CheckError('Firewall: wrong scope', hard=True)

    monkeypatch.setattr(run, 'preflight', wrong_firewall)
    with pytest.raises(gateway.CheckError):
        run.start()
    assert run.clock == T0.timestamp()


def fake_start(run, monkeypatch, shell_failures=0):
    calls = []

    def shell(name, *args, **kwargs):
        calls.append(args[args.index('-Test2RunId') + 1])
        if len(calls) <= shell_failures:
            raise gateway.ShellError('dashboard did not start', 1)
        return ''

    monkeypatch.setattr(run, 'shell', shell)
    monkeypatch.setattr(run, 'owned_state', lambda: {'jobs': []})
    monkeypatch.setattr(run, 'stop', lambda forced=False: None)
    return calls


def test_a_temporary_fault_delays_the_start_instead_of_aborting(tmp_path, monkeypatch):
    run = Clocked(tmp_path)
    failures = []

    def reconnecting(quick=False):
        if len(failures) < 8:
            failures.append(1)
            raise gateway.CheckError('NetBird: peer not recognised', hard=False)

    monkeypatch.setattr(run, 'preflight', reconnecting)
    run.stats['adapter'] = 'wt0'
    calls = fake_start(run, monkeypatch)
    assert run.start() == {'jobs': []}
    assert run.clock - T0.timestamp() == 8 * gateway.RETRY_PREFLIGHT_S and len(calls) == 1
    assert sum('not ready' in event for event in run.events) == 1  # logged once, not every retry


def test_demo_start_is_retried_with_a_new_run_directory(tmp_path, monkeypatch):
    run = Clocked(tmp_path)
    monkeypatch.setattr(run, 'preflight', lambda quick=False: None)
    calls = fake_start(run, monkeypatch, shell_failures=2)
    assert run.start() == {'jobs': []}
    assert len(set(calls)) == 3


def test_start_gives_up_when_the_window_is_nearly_over(tmp_path, monkeypatch):
    run = Clocked(tmp_path, hours=0.2)

    def down(quick=False):
        raise gateway.CheckError('Ollama: not reachable', hard=False)

    monkeypatch.setattr(run, 'preflight', down)
    with pytest.raises(RuntimeError, match='never became ready'):
        run.start()
    assert run.clock < run.window.device_end.timestamp()


@windows_only
@pytest.mark.parametrize('step', ['launch preflight', 'demo-start', 'gateway monitor', None])
def test_every_failure_path_finalizes_and_releases_keep_awake(tmp_path, monkeypatch, step):
    run = Clocked(tmp_path, hours=0.2)
    awake, finished = [], []
    monkeypatch.setattr(gateway.ctypes, 'windll', SimpleNamespace(
        kernel32=SimpleNamespace(SetThreadExecutionState=lambda flags: awake.append(flags) or 1)), raising=False)

    def preflight(quick=False):
        if step == 'launch preflight':
            raise gateway.CheckError('free disk: low', hard=True)
        run.stats.update(window_id='w', gateway_ip=GATEWAY)

    def start():
        run.attempted = True
        run.run.mkdir(parents=True)
        if step == 'demo-start':
            raise RuntimeError('boom')
        return {'jobs': []}

    def monitor(state):
        if step == 'gateway monitor':
            raise gateway.GiveUp('capture gone')
        run.clock = run.window.end.timestamp()

    monkeypatch.setattr(run, 'preflight', preflight)
    monkeypatch.setattr(run, 'start', start)
    monkeypatch.setattr(run, 'monitor', monitor)
    monkeypatch.setattr(run, 'finish', lambda: finished.append(1))
    code = run.execute()
    status = (run.collection / 'STATUS.md').read_text(encoding='utf-8')
    if step == 'launch preflight':
        assert not finished and not awake and code == 1
        assert 'FAILED at launch preflight' in status
        return
    assert finished == [1]
    assert awake == [gateway.ES_CONTINUOUS | gateway.ES_SYSTEM_REQUIRED, gateway.ES_CONTINUOUS]
    assert (f'FAILED at {step}' if step else 'NO TRAFFIC') in status  # None: nebula never connected


@windows_only
@pytest.mark.parametrize('missing', [[], ['no legacy records in the nebula device records']])
def test_a_missing_stream_is_listed_and_is_not_plain_ok(tmp_path, monkeypatch, missing):
    run = Clocked(tmp_path, hours=0.2)
    monkeypatch.setattr(gateway.ctypes, 'windll', SimpleNamespace(
        kernel32=SimpleNamespace(SetThreadExecutionState=lambda flags: 1)), raising=False)
    monkeypatch.setattr(run, 'preflight', lambda quick=False: run.stats.update(window_id='w'))

    def start():
        run.attempted = True
        run.run.mkdir(parents=True)
        return {'jobs': []}

    counts = dict.fromkeys(('sessions', 'without_program', 'upload_flows', 'upload_flows_with_program',
                            'b_upload_flows_attributed'), 3)
    result = dict(counts, by_role={'B': {'runs': 1, 'sessions': 2, 'full_windows': 1}}, by_verdict={'B': 2},
                  by_device={'nebula': 3}, by_process={'python': 3})

    def finish():
        run.frames = 10
        run.stats.update(peer_last_seen='x', missing_streams=missing,
                         records={'laptop process log': {'legacy': 1, 'lifetime': 40}},
                         attributions={'legacy': result, 'lifetime': dict(result, b_upload_flows_attributed=5)})

    monkeypatch.setattr(run, 'start', start)
    monkeypatch.setattr(run, 'monitor', lambda state: setattr(run, 'clock', run.window.end.timestamp()))
    monkeypatch.setattr(run, 'finish', finish)
    assert run.execute() == 0
    status = (run.collection / 'STATUS.md').read_text(encoding='utf-8')
    assert status.startswith('# Test 2 · OK WITH GAPS\n' if missing else '# Test 2 · OK\n')
    assert ('**MISSING STREAM:** no legacy records in the nebula device records' in status) == bool(missing)
    assert '|  | legacy | lifetime |' in status and '| B upload flows with a program | 3 | 5 |' in status
    assert '| B: runs / sessions / full | 1 / 2 / 1 | 1 / 2 / 1 |' in status and '| Verdict B | 2 | 2 |' in status
    assert 'laptop process log: legacy 1, lifetime 40' in status


@windows_only
def test_a_restarted_capture_gets_new_names_and_the_state_is_updated(tmp_path):
    run = Clocked(tmp_path)
    run.run.mkdir(parents=True)
    run.active.parent.mkdir(parents=True)
    (run.run / 'capture.stop').touch()
    job = {'name': 'capture', 'pid': 999999, 'start': common.timestamp(0), 'exe': sys.executable,
           'args': '-c "import os,pathlib,time; pathlib.Path(\'up\').write_text(os.environ[\'ANCHORGATE_ATTRIBUTION\']); '
                   'time.sleep(30)" -Segment r02'}
    state = {'run_dir': str(run.run), 'peer_ip': PEER, 'jobs': [job]}
    for path in (run.active, run.run / 'startup-state.json'):
        path.write_text(json.dumps(state), encoding='utf-8')
    part = gateway.Component(job, run.clock, launches=2)
    try:
        gateway.Gateway.relaunch(run, 'capture', part)
        wait_for_file(tmp_path / 'up')
        deadline = time.monotonic() + 10
        while (tmp_path / 'up').read_text() != 'both':
            assert time.monotonic() < deadline, 'a restarted component must record both attributions'
            time.sleep(0.05)
        assert part.job['args'].endswith('time.sleep(30)" -Segment r03') and part.job['args'].count('-Segment') == 1
        assert gateway.process_for(part.job) is not None
        assert not (run.run / 'capture.stop').exists()
        for path in (run.active, run.run / 'startup-state.json'):
            assert json.loads(path.read_text(encoding='utf-8'))['jobs'] == [part.job]
    finally:
        gateway.kill([p] if (p := gateway.process_for(part.job)) else [])


@windows_only
@pytest.mark.parametrize('shell', ['powershell', 'pwsh'])
def test_shell_returns_while_a_started_job_lives_on(tmp_path, shell):
    if not shutil.which(shell):
        pytest.skip(f'{shell} is not installed')
    run = Clocked(tmp_path)
    run.args.shell = shutil.which(shell)
    scripts = tmp_path / 'scripts/win'
    scripts.mkdir(parents=True)
    child = tmp_path / 'child.pid'
    (scripts / 'starter.ps1').write_text(
        f"$p=Start-Process '{sys.executable}' -ArgumentList '-c','\"import pathlib,time; "
        f"pathlib.Path(r''{tmp_path}/up'').touch(); time.sleep(40)\"' -WindowStyle Hidden "
        f"-PassThru -RedirectStandardOutput '{tmp_path}/o' -RedirectStandardError '{tmp_path}/e'\n"
        f"$p.Id | Set-Content '{child}'\n", encoding='utf-8')
    began = time.monotonic()
    try:
        run.shell('starter.ps1')
        assert time.monotonic() - began < 25
        wait_for_file(tmp_path / 'up')
    finally:
        if child.is_file():
            gateway.kill([psutil.Process(int(child.read_text().strip()))])


# --- the recording ------------------------------------------------------------
def raw_frame(sport=50000, dport=11434, payload=0):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 540, 1, 0, 64, 6, 0, socket.inet_aton(PEER), socket.inet_aton(GATEWAY))
    return ip + struct.pack('!HHIIBBHHH', sport, dport, 1, 1, 0x50, 0x18, 1000, 0, 0) + b'x' * payload


def raw_pcap(path, frames, tail=b''):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('wb') as fh:
        fh.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for ts, frame in frames:
            fh.write(struct.pack('<IIII', int(ts), int(ts % 1 * 1e6), len(frame), 554) + frame)
        fh.write(tail)
    return path


def test_a_cut_off_or_empty_capture_keeps_its_whole_records(tmp_path, monkeypatch):
    monkeypatch.setenv('PYTHONPATH', str(ROOT / 'src'))
    origin = tmp_path / 'pcap'
    half = struct.pack('<IIII', 1, 0, 40, 554) + raw_frame()[:13]
    cut = raw_pcap(origin / 'demo-netbird-ipv4_00001_a.pcap', [(1, raw_frame()), (2, raw_frame())], half)
    (origin / 'demo-netbird-ipv4_r02_00001_b.pcap').write_bytes(b'')
    before = cut.read_bytes()
    checked = recording.verify_capture(origin, tmp_path / 'v.log', dict(os.environ))
    assert checked['result'] == 'PASS' and checked['frames'] == 2 and checked['unreadable'] == 2
    report = recording.sanitize_capture(origin, tmp_path / 'sanitized', tmp_path / 'salvage')
    assert report['partial'] == [cut.name] and report['empty'] == ['demo-netbird-ipv4_r02_00001_b.pcap']
    assert report['corrupt'] == [] and report['files'] == 1
    clean = recording.verify_capture(tmp_path / 'sanitized', tmp_path / 'c.log', dict(os.environ))
    assert (clean['result'], clean['frames'], clean['unreadable']) == ('PASS', 2, 0)
    assert cut.read_bytes() == before  # the original is untouched


def test_a_large_unreadable_tail_is_reported_and_payload_still_fails(tmp_path, monkeypatch):
    monkeypatch.setenv('PYTHONPATH', str(ROOT / 'src'))
    origin = tmp_path / 'pcap'
    raw_pcap(origin / 'demo-netbird-ipv4_00001_a.pcap', [(1, raw_frame(payload=20))], b'\xff' * 500)
    checked = recording.verify_capture(origin, tmp_path / 'v.log', dict(os.environ))
    assert checked['result'] == 'FAIL' and checked['payload_reasons'] == {'demo_tcp_payload': 1}
    assert recording.sanitize_capture(origin, tmp_path / 's', tmp_path / 'salvage')['corrupt']


@pytest.fixture(scope='module')
def tiny_model(tmp_path_factory):
    from anchorgate.models import baseline
    from test_models_and_labels import _fake_labeled

    path = tmp_path_factory.mktemp('model') / 'tiny.joblib'
    baseline.save(baseline.train(_fake_labeled(), alpha=0.1)[0], str(path))
    return path


def live_recording(run, start, frames=True, silent=()):
    """A recording made with "both": the upload connection is too short for the legacy sampler.

    ``silent`` names (side, attribution) pairs whose records are left out.
    """
    from anchorgate.schemas import DeviceBatch
    from anchorgate.store import Store

    run.mkdir(parents=True)
    live = run / 'demo-live.sqlite'

    def seen(observer, pid, port, dport):
        row = dict(ts=start, pid=pid, process_name='python', laddr=PEER, lport=port, raddr=GATEWAY,
                   rport=dport, observer=observer)
        return dict(row, seen_until=start + 120) if observer == 'lifetime' else row

    # B asks the model, then uploads: sessions start from model traffic.
    records = [seen('legacy', 7, 50000, 11434), seen('lifetime', 7, 50000, 11434),
               seen('legacy', 8, 50002, 11434), seen('lifetime', 8, 50002, 11434), seen('lifetime', 8, 50001, 18080)]
    store = Store(live, wal=True)
    store.add_device_batch('nebula', DeviceBatch(
        os='Linux', device_ip=PEER, clock_offset=0.0,
        records=[r for r in records if ('nebula', r['observer']) not in silent],
        runs=[dict(run_id='L3-abc', pid=7, role='L', start=start - 1, end=start + 200),
              dict(run_id='B-def', pid=8, role='B', start=start - 1, end=start + 200)]))
    store.conn.close()
    # The laptop's own process log: Ollama answering the device. Sparse, as on a real night.
    (run / 'proclog').mkdir()
    server = dict(ts=start, pid=900, process_name='ollama.exe', laddr=GATEWAY, lport=11434, raddr=PEER, rport=50000)
    rows = [dict(server, observer='legacy'), dict(server, observer='lifetime', seen_until=start + 120)]
    (run / 'proclog/20261226T18.jsonl').write_text(
        ''.join(json.dumps(r) + '\n' for r in rows if ('laptop', r['observer']) not in silent), encoding='utf-8')
    clean = run / 'sanitized'
    clean.mkdir()
    if frames:
        flows = [(50000, 11434), (50001, 18080), (50002, 11434)]
        rows = [(start + i, raw_frame(*flows[i % 3])) for i in range(60)]
        raw_pcap(clean / 'demo-netbird-ipv4_00001_a.pcap', rows)
    recording.fold_wal(live)
    return live, clean


def scored(database):
    with closing(sqlite3.connect(database)) as db:
        return sorted(db.execute('SELECT session_id, decision FROM sessions').fetchall())


def flow_owners(path):
    with path.open(encoding='utf-8', newline='') as fh:
        return {(row['server_port'], row['process_name'], row['pid']) for row in csv.DictReader(fh)}


def test_one_recording_is_scored_under_both_attributions_as_rebuild_does(tmp_path, tiny_model, monkeypatch):
    monkeypatch.delenv('ANCHORGATE_ATTRIBUTION', raising=False)
    from anchorgate.rebuild import rebuild_both_attributions

    run = tmp_path / 'run'
    live, clean = live_recording(run, 6000.0)
    before = live.read_bytes()
    result = recording.rebuild(run, live, clean, tiny_model, GATEWAY, PEER)
    rebuild_both_attributions(tiny_model, tmp_path / 'direct', proclog=run / 'proclog', recording=live,
                              pcaps=sorted(clean.glob('*.pcap')))
    legacy, lifetime = result['attributions']['legacy'], result['attributions']['lifetime']
    for name in ('legacy', 'lifetime'):
        assert scored(run / f'rebuild/{name}.sqlite') == scored(tmp_path / f'direct/{name}.sqlite') != []
    assert (legacy['sessions'], lifetime['sessions']) == (2, 2)
    assert (legacy['upload_flows'], legacy['upload_flows_with_program'], legacy['b_upload_flows_attributed']) == (1, 0, 0)
    assert (lifetime['upload_flows'], lifetime['upload_flows_with_program'],
            lifetime['b_upload_flows_attributed']) == (1, 1, 1)
    assert legacy['by_role']['B']['sessions'] == lifetime['by_role']['B']['sessions'] == 1
    assert lifetime['by_role']['L3'] == {'runs': 1, 'sessions': 1, 'full_windows': 1}
    # The flow tables are joined the same way as the sessions of their variant.
    assert ('18080', 'unknown', '0') in flow_owners(run / 'rebuild/attributed-flows-legacy.csv')
    assert ('18080', 'python', '8') in flow_owners(run / 'rebuild/attributed-flows-lifetime.csv')
    assert set(json.loads((run / 'rebuild/variants.json').read_text())) == {'legacy', 'lifetime'}
    assert result['missing_streams'] == [] and result['run_ids'] == ['B-def', 'L3-abc']
    assert result['records'] == {'laptop process log': {'legacy': 1, 'lifetime': 1},
                                 'nebula device records': {'legacy': 2, 'lifetime': 3}}
    assert 'MISSING STREAM' not in (run / 'rebuild/summary.md').read_text(encoding='utf-8')
    assert live.read_bytes() == before  # the raw records stay as they were


@pytest.mark.parametrize('silent, expected', [
    (('nebula', 'legacy'), 'no legacy records in the nebula device records'),
    (('nebula', 'lifetime'), 'no lifetime records in the nebula device records'),
    (('laptop', 'legacy'), 'no legacy records in the laptop process log'),
    (('laptop', 'lifetime'), 'no lifetime records in the laptop process log')])
def test_a_sampler_that_recorded_nothing_is_named(tmp_path, tiny_model, silent, expected):
    live, clean = live_recording(tmp_path / 'run', 6000.0, silent={silent})
    result = recording.rebuild(tmp_path / 'run', live, clean, tiny_model, GATEWAY, PEER)
    assert result['missing_streams'] == [expected] and set(result['attributions']) == {'legacy', 'lifetime'}


def test_a_recording_with_columns_in_another_order_rebuilds_the_same(tmp_path, tiny_model):
    live, clean = live_recording(tmp_path / 'run', 6000.0)
    with closing(sqlite3.connect(live)) as db:
        columns = [row[1] for row in db.execute('PRAGMA table_info(device_connections)')]
        db.execute(f'CREATE TABLE reordered AS SELECT {",".join(reversed(columns))} FROM device_connections')
        db.execute('DROP TABLE device_connections')
        db.execute('ALTER TABLE reordered RENAME TO device_connections')
        db.commit()
    result = recording.rebuild(tmp_path / 'run', live, clean, tiny_model, GATEWAY, PEER)
    assert result['attributions']['lifetime']['b_upload_flows_attributed'] == 1
    with closing(sqlite3.connect(tmp_path / 'run/rebuild/lifetime.sqlite')) as db:
        assert db.execute('SELECT COUNT(seen_until), COUNT(observer) FROM device_connections').fetchone() == (3, 5)


def test_rebuild_of_a_night_where_nothing_connected(tmp_path, tiny_model):
    live, clean = live_recording(tmp_path / 'run', 6000.0, frames=False)
    result = recording.rebuild(tmp_path / 'run', live, clean, tiny_model, GATEWAY, PEER)
    assert [r['sessions'] for r in result['attributions'].values()] == [0, 0]
    assert all(r['upload_flows'] == 0 for r in result['attributions'].values())


def test_training_refuses_every_output_of_both_variants(tmp_path, tiny_model):
    from anchorgate.collections import read_training_csv, reject_training_paths

    run = tmp_path / 'data/collection/test2-netbird/20261226-233000-0123abcd'
    live, clean = live_recording(run, 6000.0)
    recording.rebuild(run, live, clean, tiny_model, GATEWAY, PEER)
    outputs = [p for p in (run / 'rebuild').iterdir() if p.is_file()]
    names = {p.name for p in outputs}
    assert {'legacy.sqlite', 'lifetime.sqlite', 'legacy.csv', 'lifetime.csv', 'comparison.csv',
            'attributed-flows-legacy.csv', 'attributed-flows-lifetime.csv', 'variants.json'} <= names
    for path in outputs:
        with pytest.raises(ValueError, match='evaluation-only'):
            reject_training_paths(path)
        if path.suffix == '.csv':  # a copy taken out of the collection still says what it is
            moved = tmp_path / 'moved' / path.name
            moved.parent.mkdir(exist_ok=True)
            shutil.copyfile(path, moved)
            with pytest.raises(ValueError, match='evaluation-only'):
                read_training_csv(moved)


def test_recording_settings_of_both_sides():
    assert common.LAPTOP_RECORDING == {'env': {'ANCHORGATE_ATTRIBUTION': 'both'}, 'proclog': [], 'serve': []}
    assert common.DEVICE_RECORDING['env'] == {'ANCHORGATE_ATTRIBUTION': 'both'}
    flags = common.DEVICE_RECORDING['device-logger']
    # In "both" mode --interval is the legacy sampling period, and the model was recorded at 1 s.
    assert flags[flags.index('--interval') + 1] == '1'
    assert flags[flags.index('--poll-interval') + 1] == '0.025'
    assert '--interval' not in common.LAPTOP_RECORDING['proclog']  # the legacy host sampler keeps 0.25 s
    start = (ROOT / 'scripts/win/demo-start.ps1').read_text(encoding='utf-8')
    proclog_line = next(line for line in start.splitlines() if "Start-DemoJob 'proclog'" in line)
    assert '--interval' not in proclog_line


def test_nothing_but_test2_records_both(monkeypatch):
    from anchorgate.config import Settings

    monkeypatch.delenv('ANCHORGATE_ATTRIBUTION', raising=False)
    assert Settings().attribution == 'legacy'
    ordinary = [p for p in (ROOT / 'scripts').rglob('*') if p.is_file() and p.suffix in ('.ps1', '.sh', '.cmd', '.py')
                and 'test2' not in p.name and not p.name.startswith('m1_')]
    assert any(p.name == 'demo-start.ps1' for p in ordinary) and any(p.name == 'demo-device.sh' for p in ordinary)
    # p4_extract pins "legacy"; no ordinary script may ask for another mode.
    lines = [(p.name, line) for p in ordinary for line in p.read_text(encoding='utf-8', errors='replace').splitlines()
             if 'ANCHORGATE_ATTRIBUTION' in line]
    assert [found for found in lines if 'both' in found[1] or 'lifetime' in found[1]] == []
    assert not any(name.startswith('demo') for name, _ in lines)


# --- the nebula plan ----------------------------------------------------------
def concurrency(slots):
    edges = sorted([(s.start, 1) for s in slots] + [(s.end, -1) for s in slots])
    level = peak = 0
    for _, change in edges:
        level += change
        peak = max(peak, level)
    return peak


def full_minutes(slot):
    return int(slot.end // 60) - math.ceil(slot.start / 60)


@pytest.mark.parametrize('offset', [0, 1, 29, 55, 56, 59])
def test_rehearsal_plan_covers_every_role_with_a_full_window(offset):
    window = common.Window.create(T0 + timedelta(seconds=offset), 0.17)
    slots = device.plan(window, False)
    assert {s.role for s in slots} == set(device.ROLES)
    assert concurrency(slots) == 2 and all(full_minutes(s) >= 1 for s in slots)
    assert min(s.start for s in slots) >= window.device_start.timestamp()
    assert max(s.end for s in slots) <= window.device_end.timestamp()


@pytest.mark.parametrize('offset', [0, 37])
def test_four_hour_plan_has_many_runs_of_each_role(offset):
    window = common.Window.create(T0 + timedelta(seconds=offset), 4)
    slots = device.plan(window, False)
    counts = Counter(s.role for s in slots)
    assert len(slots) == 115 and set(counts) == set(device.ROLES)
    assert all(19 <= n <= 20 for n in counts.values())
    assert all(full_minutes(s) == device.FULL_WINDOWS for s in slots)
    assert concurrency(slots) == 2
    minutes = Counter()
    for slot in slots:
        minutes.update(range(math.ceil(slot.start / 60), int(slot.end // 60)))
    assert set(minutes.values()) == {1, 2}  # some windows have one role only
    assert all(a.role != b.role for a, b in zip(slots, slots[1:]))
    assert device.plan(window, False) == slots  # repeatable


def test_plan_adds_opencode_runs_only_when_it_is_there():
    window = common.Window.create(T0, 4)
    with_it = Counter(s.role for s in device.plan(window, True))
    assert with_it['OpenCode'] >= 10 and set(with_it) == {*device.ROLES, 'OpenCode'}
    assert 'OpenCode' not in {s.role for s in device.plan(window, False)}


def test_opencode_absent_present_and_broken(tmp_path, monkeypatch):
    monkeypatch.setattr(device.shutil, 'which', lambda name: None)
    assert device.prepare_opencode(GATEWAY, tmp_path / 'a') == (None, device.STAND_INS)
    monkeypatch.setattr(device.shutil, 'which', lambda name: '/usr/bin/opencode')

    def answer(command, **kwargs):
        if command[1] == '--version':
            return '1.2.3\n'
        return (Path(kwargs['cwd']) / 'opencode.json').read_text(encoding='utf-8')

    monkeypatch.setattr(device.subprocess, 'check_output', answer)
    monkeypatch.setattr(device.subprocess, 'run', lambda *a, **k: None)
    executable, details = device.prepare_opencode(GATEWAY, tmp_path / 'b')
    assert executable == '/usr/bin/opencode' and '1.2.3' in details
    monkeypatch.setattr(device.subprocess, 'check_output', lambda *a, **k: '{}')
    executable, details = device.prepare_opencode(GATEWAY, tmp_path / 'c')
    assert executable is None and 'stand-ins' in details


@pytest.mark.parametrize('role', device.ROLES)
def test_every_planned_command_is_accepted_by_the_lab_client(role, monkeypatch):
    from anchorgate import cli
    from anchorgate.lab import clients

    calls = []
    monkeypatch.setattr(clients, 'main', lambda *a, **k: calls.append((a, k)))
    for name in ('ANCHORGATE_RUN_SECONDS', 'LLM_MODEL', 'ANCHORGATE_RUN_ID'):
        monkeypatch.setenv(name, 'restored-afterwards')
    params = device.draw(role, __import__('random').Random(1))
    command = device.lab_command(Path('anchorgate'), role, GATEWAY, 100, 'id', params)
    args = cli.build_parser().parse_args(command[1:])
    args.fn(args)
    (lab_role, _, passed), keywords = calls[0]
    assert keywords['target_host'] == GATEWAY and passed == {**params, **({'subtype': role} if lab_role == 'L' else {})}
    runner = {'A': clients.run_emulator_a, 'B': clients.run_emulator_b, 'C': clients.run_emulator_c,
              'L': clients.run_lookalike}[lab_role]
    inspect.signature(runner).bind(None, **{k: v for k, v in passed.items() if k != 'subtype'})


# --- the nebula runner --------------------------------------------------------
FAKE_WORKLOAD = """
import json, os, sys, time
args = sys.argv
run_id, role = args[args.index('--run-id') + 1], args[args.index('--role') + 1]
if role == 'B':
    sys.exit(1)
if role != 'C':
    with open(os.path.join(os.environ['ANCHORGATE_ANCHOR_DIR'], 'lab-%s.jsonl' % role), 'a') as fh:
        fh.write(json.dumps({'run_id': run_id}) + '\\n')
"""


class FakeDevice(device.DeviceRun):
    def launch(self, command, log, cwd, env):
        self.commands.append(command)
        if 'device-logger' in command:
            code = [sys.executable, '-c', 'import time; time.sleep(60)']
        else:
            code = [sys.executable, '-c', FAKE_WORKLOAD, *command[1:]]
        return super().launch(code, log, self.root, env)


def fake_device(tmp_path, monkeypatch, reachable, seconds=6):
    """A real runner over a few seconds, with fake workloads and a scripted gateway."""
    began = time.time()
    start, end = datetime.fromtimestamp(began, UTC), datetime.fromtimestamp(began + seconds, UTC)
    window = common.Window(start, end, start, end)
    slots = [device.Slot(role, began + i / 2, began + i / 2 + 4) for i, role in enumerate(['A', 'B', 'C'])]
    monkeypatch.setattr(device, 'plan', lambda *a: list(slots))
    monkeypatch.setattr(device, 'PROBE_S', 1)
    monkeypatch.setattr(device, 'MIN_RUN_S', 2)
    monkeypatch.setattr(device, 'FLUSH_S', 0.5)
    monkeypatch.setattr(device, 'prepare_opencode', lambda *a: (None, device.STAND_INS))
    monkeypatch.setattr(device, 'local_address', lambda gateway_ip: PEER)
    monkeypatch.setattr(device, 'gateway_services', lambda gateway_ip: None)
    signals = []

    def signal_group(process, sig):
        signals.append((process.pid, sig))
        if process.poll() is None:
            process.kill()

    monkeypatch.setattr(device, 'signal_group', signal_group)

    def sample(gateway_ip, timeout=3):
        if not reachable(time.time() - began):
            raise OSError('unreachable')
        return {'offset_seconds': 0.0, 'time': 'now'}

    monkeypatch.setattr(device, 'clock_sample', sample)
    run = FakeDevice(tmp_path, GATEWAY, window, 4, tmp_path / 'anchorgate')
    run.commands, run.signals = [], signals
    return run


def test_device_run_classifies_runs_and_flushes_the_logger_last(tmp_path, monkeypatch):
    run = fake_device(tmp_path, monkeypatch, lambda elapsed: True)
    assert run.execute() == 0
    rows = {r['run_id'].split('-')[0]: r for r in map(json.loads, run.log.read_text().splitlines())}
    assert (rows['A']['result'], rows['A']['requests']) == ('completed', 1)
    assert rows['B']['result'] == 'failed' and rows['C']['result'] == 'no-requests'
    assert rows['A']['params'] == {} and rows['A']['pid']
    summary = json.loads((run.run / 'summary.json').read_text())
    assert summary['outcome'] == 'FINISHED WITH PROBLEMS' and summary['never_train'] is True
    assert summary['window_id'].endswith(f'_4h_{GATEWAY}_{PEER}') and 'device logger' in summary['cpu']
    assert (run.collection / 'STATUS.md').read_text(encoding='utf-8').startswith('# Test 2 device')
    logger_command = run.commands[0]
    assert logger_command[1] == 'device-logger' and '--poll-interval' in logger_command
    assert logger_command[logger_command.index('--spool-dir') + 1] == str(run.run / 'device-log')
    from anchorgate import cli, device_logger

    calls = []
    monkeypatch.setattr(device_logger, 'run', lambda *a, **k: calls.append((a, k)))
    monkeypatch.setenv('ANCHORGATE_NETBIRD_GATEWAY', GATEWAY)
    monkeypatch.setattr('anchorgate.lab.clients.validate_demo_target', lambda target: target)
    monkeypatch.setenv('ANCHORGATE_ATTRIBUTION', run.env['ANCHORGATE_ATTRIBUTION'])
    args = cli.build_parser().parse_args(logger_command[1:])
    args.fn(args)
    (positional, keywords), = calls
    assert positional[2] == 1.0 and positional[4] == 0.025 and positional[5] == 'both'
    assert keywords == {'spool_dir': str(run.run / 'device-log')}
    assert run.logger.poll() is not None and not run.children
    # The workloads end early; the logger stays up to the end of the window, or the laptop would see a gap.
    assert time.time() >= run.window.device_end.timestamp()
    interrupts = [pid for pid, sig in run.signals if sig == device.signal.SIGINT]
    assert interrupts == [run.logger.pid]  # asked to post its records before being killed


def test_device_logs_when_the_gateway_becomes_unreachable_and_returns(tmp_path, monkeypatch):
    run = fake_device(tmp_path, monkeypatch, lambda elapsed: not 1.5 < elapsed < 5, seconds=8)
    run.execute()
    assert len(run.outage.periods) == 1
    line = next(e for e in run.events if 'unreachable from' in e and ' to ' in e)
    assert 'gateway unreachable from 20' in line


def test_device_stops_cleanly_when_the_laptop_never_appears(tmp_path, monkeypatch):
    run = fake_device(tmp_path, monkeypatch, lambda elapsed: False, seconds=4)
    assert run.execute() == 0
    assert [c for c in run.commands if 'lab-client' in c] == []
    assert run.counts['A'] == Counter({'gateway-unavailable': 1, 'requests': 0})
    summary = json.loads((run.run / 'summary.json').read_text())
    assert summary['outcome'] == 'NO WORKLOAD RAN' and summary['gateway_unreachable']
    assert 'still unreachable at the end' in run.events[-1]
    assert run.logger.poll() is not None


def test_device_waits_out_a_netbird_reconnect_when_the_timer_fires(monkeypatch):
    calls = []

    def flaky(gateway_ip, root):
        calls.append(1)
        if len(calls) < 4:
            raise ValueError('cannot read the local NetBird peer list')
        return Path('cli')

    monkeypatch.setattr(device, 'check_local', flaky)
    monkeypatch.setattr(device.time, 'sleep', lambda _: None)
    now = datetime.now(UTC)
    assert device.wait_for_local(GATEWAY, common.Window.create(now, 4)) == Path('cli') and len(calls) == 4
    calls.clear()
    with pytest.raises(ValueError):
        device.wait_for_local(GATEWAY, common.Window.create(now - timedelta(hours=5), 4))


def test_device_side_needs_neither_pandas_nor_sklearn():
    code = f"""
import sys
class Block:
    def find_spec(self, name, path=None, target=None):
        if name.split('.')[0] in ('pandas', 'sklearn', 'numpy', 'dpkt', 'joblib', 'scipy'):
            raise ImportError('not on the device: ' + name)
sys.meta_path.insert(0, Block())
sys.path[:0] = [{str(ROOT / 'scripts')!r}, {str(ROOT / 'src')!r}]
import test2_device, test2_schedule
import anchorgate.cli, anchorgate.device_logger, anchorgate.lab.clients, anchorgate.agent_runner
anchorgate.cli.build_parser()
"""
    result = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr


# --- the timer ----------------------------------------------------------------
START = '2026-12-26T23:30:00+05:30'


def test_timer_units_are_one_time_utc_low_priority_and_flush_friendly(tmp_path):
    start = common.parse_start(START)
    fire = schedule.fire_time(start, T0 - timedelta(hours=3))
    service, timer = schedule.unit_texts(Path('/home/kpv/AIML_Proj-p5a'), GATEWAY, start, 4, fire, '/usr/sbin:/usr/bin')
    assert 'OnCalendar=2026-12-26 17:59:00 UTC\n' in timer
    for line in ('AccuracySec=1s', 'Persistent=false', 'WantedBy=timers.target'):
        assert line in timer
    for line in ('Type=exec', 'WorkingDirectory=/home/kpv/AIML_Proj-p5a', 'Environment="PATH=/usr/sbin:/usr/bin"',
                 'Nice=10', 'IOSchedulingClass=idle', 'CPUWeight=20', 'KillMode=mixed', 'RuntimeMaxSec=15300',
                 'StandardOutput=append:/home/kpv/AIML_Proj-p5a/data/collection/test2-netbird/timer.log'):
        assert line in service
    exec_line = next(line for line in service.splitlines() if line.startswith('ExecStart='))
    assert f'--gateway {GATEWAY} --start ' in exec_line and exec_line.endswith('--hours 4')
    assert common.parse_start(exec_line.split('--start ')[1].split()[0]) == start


@pytest.fixture
def systemd(tmp_path, monkeypatch):
    fake = SimpleNamespace(states={}, calls=[], check=0, linger='yes')
    monkeypatch.setattr(schedule, 'unit_dir', lambda: tmp_path / 'units')

    def systemctl(*args, check=True):
        fake.calls.append(args)
        if args[0] == 'show':
            return fake.states.get((args[1], args[3]), '')
        if args[0] == 'restart':
            fake.states[('anchorgate-test2.timer', 'SubState')] = 'waiting'
        return ''

    def run(command, **kwargs):
        if command[0] == 'loginctl':
            return SimpleNamespace(returncode=0, stdout=fake.linger + '\n')
        assert command[2:4] == ['--check', '--offline-ok']
        return SimpleNamespace(returncode=fake.check)

    monkeypatch.setattr(schedule, 'systemctl', systemctl)
    monkeypatch.setattr(schedule.subprocess, 'run', run)
    fake.root, fake.units = tmp_path / 'repo', tmp_path / 'units'
    return fake


def install(systemd, start=START, replace=False):
    args = argparse.Namespace(gateway=GATEWAY, start=start, hours=4.0, replace=replace)
    return schedule.install(args, root=systemd.root, now=T0 - timedelta(hours=3))


def test_timer_install_writes_units_and_cancel_removes_them(systemd):
    assert install(systemd) == 0
    assert ('enable', 'anchorgate-test2.timer') in systemd.calls
    assert b'\r\n' not in (systemd.units / 'anchorgate-test2.service').read_bytes()
    assert schedule.scheduled() == '2026-12-26 17:59:00 UTC'
    assert schedule.cancel() == 0 and not list(systemd.units.iterdir())


@pytest.mark.parametrize('problem, message', [
    ('past', 'in the past'), ('running', 'in progress'), ('waiting', '--replace'),
    ('check', 'device check failed'), ('linger', 'enable-linger')])
def test_timer_refusals_change_nothing(systemd, problem, message):
    if problem == 'running':
        systemd.states[('anchorgate-test2.service', 'ActiveState')] = 'active'
    if problem == 'waiting':
        systemd.states[('anchorgate-test2.timer', 'SubState')] = 'waiting'
    systemd.check = int(problem == 'check')
    systemd.linger = 'no' if problem == 'linger' else 'yes'
    with pytest.raises((ValueError, RuntimeError), match=message):
        install(systemd, start='2026-12-26T20:00:00+05:30' if problem == 'past' else START)
    assert not systemd.units.exists()


def test_timer_replaces_a_waiting_timer_when_asked_and_an_elapsed_one_anyway(systemd, capsys):
    systemd.states[('anchorgate-test2.timer', 'SubState')] = 'elapsed'
    assert install(systemd) == 0
    assert install(systemd, replace=True) == 0
    assert 'WARNING: a timer already exists' in capsys.readouterr().out


def test_systemctl_finds_the_user_bus_from_a_bare_ssh_session(monkeypatch):
    seen = []
    monkeypatch.delenv('XDG_RUNTIME_DIR', raising=False)
    monkeypatch.setattr(schedule.os, 'getuid', lambda: 1000, raising=False)
    monkeypatch.setattr(schedule.subprocess, 'run', lambda command, **kw:
                        seen.append(kw['env']) or SimpleNamespace(returncode=0, stdout='', stderr=''))
    schedule.systemctl('daemon-reload')
    monkeypatch.setenv('XDG_RUNTIME_DIR', '/elsewhere')
    schedule.systemctl('daemon-reload')
    assert [env['XDG_RUNTIME_DIR'] for env in seen] == ['/run/user/1000', '/elsewhere']


# --- the files ----------------------------------------------------------------
NIGHT = ['scripts/test2_common.py', 'scripts/test2_device.py', 'scripts/test2_gateway.py',
         'scripts/test2_recording.py', 'scripts/test2_schedule.py', 'scripts/test2-device.sh',
         'scripts/test2-schedule.sh', 'scripts/win/run-test2.ps1', 'scripts/win/test2-preflight.ps1']


@pytest.mark.parametrize('name', NIGHT)
def test_night_scripts_depend_on_no_containers_or_control_channel(name):
    text = (ROOT / name).read_text(encoding='utf-8').lower()
    assert 'docker' not in text and 'tailscale' not in text


@pytest.mark.parametrize('name', ['scripts/test2-device.sh', 'scripts/test2-schedule.sh', 'scripts/demo-device.sh'])
def test_shell_scripts_parse_and_use_lf(name):
    if 'test2' in name:
        assert b'\r' not in (ROOT / name).read_bytes()
    bash = Path(r'C:\Program Files\Git\bin\bash.exe')
    shell = str(bash) if bash.is_file() else shutil.which('sh')
    if not shell:
        pytest.skip('no POSIX shell')
    subprocess.run([shell, '-n', str(ROOT / name)], check=True, timeout=30)


# --- end to end ---------------------------------------------------------------
@windows_only
@pytest.mark.parametrize('shell', ['powershell', 'pwsh'])
def test_dry_run_through_real_start_stop_restarts_and_rebuild(tmp_path, tiny_model, shell):
    if not shutil.which(shell):
        pytest.skip(f'{shell} is not installed')
    result = subprocess.run([sys.executable, str(ROOT / 'tests/m3_dryrun.py'), str(tmp_path / 'root'),
                             str(tiny_model), shell], capture_output=True, text=True, errors='replace',
                            timeout=300, env=dict(os.environ, PYTHONPATH=str(ROOT / 'src')))
    out = result.stdout
    assert result.returncode == 0, out[-4000:] + result.stderr[-2000:]
    status = json.loads((tmp_path / 'root/data/collection/test2-netbird/status.json').read_text())
    assert status['outcome'] == 'OK WITH GAPS' and status['restarts'] == 2, status
    assert status['clean_stop'] == 'PASS' and status['processes_left'] == 0 and status['raw_empty'] == 'PASS'
    assert status['original_payload'] == status['sanitized_payload'] == status['final_db'] == 'PASS'
    legacy, lifetime = status['attributions']['legacy'], status['attributions']['lifetime']
    assert legacy['sessions'] >= 1 and legacy['by_role']['A']['runs'] == lifetime['by_role']['A']['runs'] == 1
    assert legacy['b_upload_flows_attributed'] == 0 and lifetime['b_upload_flows_attributed'] >= 1
    assert status['missing_streams'] == [] and len(status['peer_unreachable']) == 1
    # Every gateway job records both, the restarted server included.
    environment = result.stdout.split('environment ')[1].splitlines()[0]
    assert json.loads(environment) == {'proclog': ['both'], 'sink': ['both'], 'serve': ['both', 'both']}
    run = Path(status['run_directory'])
    state = json.loads((run / 'startup-state.json').read_text(encoding='utf-8-sig'))
    summary = json.loads((run / 'summary.json').read_text(encoding='utf-8-sig'))
    sidecar = Path(state['database'] + '.ollama.json')
    assert summary['ollama_version'] == '0.40.26'
    assert json.loads(sidecar.read_text(encoding='utf-8-sig'))['ollama_version'] == '0.40.26'
    assert '--interval' not in next(job['args'] for job in state['jobs'] if job['name'] == 'proclog')
    assert (run / 'rebuild/legacy.sqlite').is_file() and (run / 'rebuild/lifetime.sqlite').is_file()
    assert any('_r02_' in p.name for p in (run / 'pcap').glob('*.pcap')) and (run / 'events.log').is_file()

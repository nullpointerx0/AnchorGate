"""Windows Test 2 supervisor, launched by win/run-test2.ps1. No admin needed.

It waits for the window, starts the NetBird gateway, restarts parts that fail,
logs when the peer goes silent, then stops, checks the recording and builds the
sessions database. STATUS.md says what happened.
"""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import ctypes
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

import psutil

from test2_common import (COLLECTION, LAPTOP_RECORDING, MODEL, UTC, Outage, Window, atomic_write,
                          parse_start, request_json, timestamp, window_id, window_stamp, write_json)
from test2_recording import fold_wal, live_database, rebuild, sanitize_capture, verify_capture

ROOT = Path(__file__).resolve().parent.parent
LOCAL_API = 'http://127.0.0.1:8080'
OLLAMA = 'http://127.0.0.1:11434'
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
CAPTURE_NAME = 'demo-netbird-ipv4'
COMPONENTS = ('proclog', 'sink', 'serve', 'capture')
TICK_S = 10
RESTART_DELAYS_S = (5, 15, 30, 60, 120, 120, 120, 120)
START_DELAYS_S = (15, 30, 60, 120)
RETRY_PREFLIGHT_S = 15
HEALTHY_RESET_S = 600
STALL_S = 300
PEER_SILENT_S = 60
# Stop trying to start when less than this remains of the device window.
MIN_USEFUL_S = 120

EXIT = {'OK': 0, 'OK WITH GAPS': 0, 'NO TRAFFIC': 2, 'PAYLOAD CHECK FAILED': 3, 'FAILED': 1,
        'STOPPED EARLY': 130}
NEXT = {
    'OK': 'Read the counts below. For a rehearsal, check every gate in docs/TEST2.md.',
    'OK WITH GAPS': 'The run finished with interruptions. Read the events below before using the recording.',
    'NO TRAFFIC': "Check nebula's summary, NetBird and the firewall, then repeat the rehearsal.",
    'PAYLOAD CHECK FAILED': 'Keep the recordings local. Inspect the verification logs before using or copying them.',
    'FAILED': 'Read the failed step below and inspect the run logs before retrying.',
    'STOPPED EARLY': 'Read the cleanup checks below. Repeat the rehearsal before relying on a partial recording.',
}


class CheckError(RuntimeError):
    """A failed preflight. Hard failures need a person; others may recover by themselves."""

    def __init__(self, message: str, hard: bool) -> None:
        super().__init__(message)
        self.hard = hard


class GiveUp(RuntimeError):
    """Capture cannot be recovered. The run stops and keeps what it has."""


class ShellError(RuntimeError):
    def __init__(self, message: str, code: int) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Component:
    job: dict
    started: float
    failures: int = 0
    launches: int = 1
    down_since: float | None = None
    next_try: float = 0.0
    scheduled: bool = False
    gave_up: bool = False
    adapter_lost: bool = False


def outcome(errors: list, stopped: bool, payload_failed: bool, frames: int, seen: str | None,
            gaps: bool = False) -> str:
    if payload_failed:
        return 'PAYLOAD CHECK FAILED'
    if errors:
        return f'FAILED at {errors[0][0]}'
    if stopped:
        return 'STOPPED EARLY'
    if not frames or not seen:
        return 'NO TRAFFIC'
    return 'OK WITH GAPS' if gaps else 'OK'


def comparison(results: dict) -> list[str]:
    """The key counts under each attribution, side by side."""
    names = list(results)

    def row(label: str, values: list) -> str:
        return f'| {label} | ' + ' | '.join(str(value) for value in values) + ' |'

    lines = ['', '## Both attributions of the same recording', '', row('', names), '|---' * (len(names) + 1) + '|']
    for label, key in [('Sessions', 'sessions'), ('Sessions without a program', 'without_program'),
                       ('Upload flows (port 18080)', 'upload_flows'),
                       ('Upload flows with a program', 'upload_flows_with_program'),
                       ('B upload flows with a program', 'b_upload_flows_attributed')]:
        lines.append(row(label, [results[name][key] for name in names]))
    empty = {'runs': 0, 'sessions': 0, 'full_windows': 0}
    for role in sorted({role for result in results.values() for role in result['by_role']}):
        lines.append(row(f'{role}: runs / sessions / full',
                         ['{runs} / {sessions} / {full_windows}'.format(**results[name]['by_role'].get(role, empty))
                          for name in names]))
    for verdict in sorted({v for result in results.values() for v in result['by_verdict']}):
        lines.append(row(f'Verdict {verdict}', [results[name]['by_verdict'].get(verdict, 0) for name in names]))
    lines += ['', 'The upload gate applies to lifetime; legacy may be 0. Verdict counts are information, not a gate.']
    for title, key in [('device', 'by_device'), ('program', 'by_process')]:
        for name in names:
            counts = ', '.join(f'{label} {number}' for label, number in results[name][key].items())
            lines.append(f'- Sessions by {title}, {name}: {counts or "no sessions"}')
    return lines


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding='utf-8-sig'))


def process_for(job: dict) -> psutil.Process | None:
    try:
        proc = psutil.Process(job['pid'])
        if abs(proc.create_time() - datetime.fromisoformat(job['start']).timestamp()) < 1:
            return proc
    except psutil.NoSuchProcess:
        pass
    return None


def kill(processes: list) -> list:
    """Kill each process and what it started. A venv python runs as a child of its launcher."""
    tree = []
    for proc in processes:
        try:
            tree += proc.children(recursive=True)
        except psutil.NoSuchProcess:
            pass
        tree.append(proc)
    processes = tree
    for proc in processes:
        try:
            proc.kill()
        except psutil.NoSuchProcess:
            pass
    return psutil.wait_procs(processes, timeout=10)[1] if processes else []


def raw_empty(root: Path) -> None:
    raw = root / 'data/pcap/raw'
    if raw.exists() and (not raw.is_dir() or any(raw.iterdir())):
        raise RuntimeError('data/pcap/raw is not empty. Preserve it and resolve the earlier recording before retrying.')


@contextmanager
def runner_lock(path: Path):
    import msvcrt

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('a+b') as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise RuntimeError('Another overnight runner is active. Read the existing STATUS.md.') from exc
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


class Gateway:
    def __init__(self, args: argparse.Namespace, window: Window, root: Path = ROOT):
        self.args, self.window, self.root = args, window, root
        self.collection = root / COLLECTION
        self.active = root / 'data/demo-active/state.json'
        self.events_file = self.collection / f'events-{window_stamp(window)}.log'
        self.new_run_id()
        self.model = (root / os.environ.get('ANCHORGATE_DEMO_MODEL', 'data/models/stage-i-hosted-candidate.joblib')).resolve()
        self.env = dict(os.environ, PYTHONPATH=str(root / 'src'), ANCHORGATE_DEMO_MODEL=str(self.model),
                        ANCHORGATE_TEST2_PROCLOG_ARGS=' '.join(LAPTOP_RECORDING['proclog']),
                        ANCHORGATE_TEST2_SERVE_ARGS=' '.join(LAPTOP_RECORDING['serve']),
                        **LAPTOP_RECORDING['env'])
        self.errors: list[tuple[str, str]] = []
        self.events: list[str] = []
        self.stats = {'peer_ip': args.peer, 'window': window.report(), 'never_train': True,
                      'peer_last_seen': None, 'run_directory': None}
        self.peer = Outage('peer', self.log)
        self.adapter_outage = Outage('NetBird adapter', self.log)
        self.parts: dict[str, Component] = {}
        self.restarts = 0
        self.api_failures = 0
        self.progress: tuple = (0, 0)
        self.progress_at = 0.0
        self.stopped = False
        self.attempted = False
        self.payload_failed = False
        self.frames = 0
        self.awake = False

    def new_run_id(self) -> None:
        self.run_id = self.window.start.astimezone().strftime('%Y%m%d-%H%M%S') + '-' + uuid4().hex[:8]
        self.run = self.collection / self.run_id

    def now(self) -> float:
        return time.time()

    def log(self, message: str) -> None:
        line = f'{timestamp(self.now())} {message}'
        self.events.append(line)
        print(f'[test2] {line}', flush=True)
        try:
            self.events_file.parent.mkdir(parents=True, exist_ok=True)
            with self.events_file.open('a', encoding='utf-8') as fh:
                fh.write(line + '\n')
        except OSError as exc:
            print(f'[test2] Could not write the events log: {exc}', file=sys.stderr)

    def notice(self, signum, _frame) -> None:
        if not self.stopped:
            print('\nCtrl+C received. Finishing cleanup before exit.', flush=True)
        self.stopped = True

    def wait_until(self, until: float) -> None:
        while not self.stopped and (remaining := until - self.now()) > 0:
            time.sleep(min(1, remaining))

    def shell(self, name: str, *args: str, timeout: int = 90) -> str:
        command = [self.args.shell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
                   str(self.root / 'scripts/win' / name), *args]
        # A file, never a pipe: the jobs demo-start leaves running would keep a pipe open forever.
        with tempfile.TemporaryFile('w+', encoding='utf-8', errors='replace') as capture:
            result = subprocess.run(command, cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=capture, stderr=subprocess.STDOUT, timeout=timeout,
                                    creationflags=getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0))
            capture.seek(0)
            output = capture.read()
        if self.run.is_dir():
            atomic_write(self.run / f'{name}.log', output)
        if result.returncode:
            raise ShellError(' '.join(output.split()) or f'{name} exited with {result.returncode}', result.returncode)
        return output

    def write_status(self, status: str, next_step: str) -> None:
        try:
            self._write_status(status, next_step)
        except OSError as exc:
            print(f'[test2] Could not write STATUS.md: {exc}', file=sys.stderr)

    def _write_status(self, status: str, next_step: str) -> None:
        result = dict(self.stats, outcome=status, next=next_step, last_update_utc=timestamp(self.now()),
                      errors=[{'step': step, 'error': message} for step, message in self.errors],
                      events=self.events, peer_unreachable=self.peer.describe(), restarts=self.restarts)
        w = self.window
        missing = result.get('missing_streams') or []
        lines = [f'# Test 2 · {status}', '', next_step, '',
                 *[f'**MISSING STREAM:** {entry}' for entry in missing], *([''] if missing else []),
                 f'- Window (gateway local): {w.start.astimezone().isoformat()} to {w.end.astimezone().isoformat()}',
                 f'- Window (UTC): {w.start.isoformat()} to {w.end.isoformat()}',
                 f'- Window id: {result.get("window_id", "not known until the launch checks pass")}',
                 f'- Last update (UTC): {result["last_update_utc"]}',
                 f'- Nebula last seen (UTC): {result["peer_last_seen"] or "no device report yet"}',
                 f'- Nebula unreachable: {"; ".join(result["peer_unreachable"]) or "no period recorded"}',
                 f'- Component restarts: {self.restarts}']
        for key, title in [('run_directory', 'Recording'), ('live_database', 'Live database (device records)'),
                           ('rebuild_directory', 'Results under both attributions'),
                           ('capture_rotations', 'Capture rotations'), ('capture_bytes', 'Capture bytes'),
                           ('captured_frames', 'Captured frames'), ('partial_captures', 'Capture files cut off mid-record'),
                           ('raw_empty', 'Raw directory empty'),
                           ('original_payload', 'Original payload check'), ('sanitized_payload', 'Sanitized payload check'),
                           ('live_db', 'Live DB integrity'), ('final_db', 'Final DB integrity'), ('clean_stop', 'Clean stop'),
                           ('processes_left', 'Run processes left')]:
            if result.get(key) is not None:
                lines.append(f'- {title}: {result[key]}')
        for source, found in (result.get('records') or {}).items():
            lines.append(f'- Records during the captures, {source}: ' +
                         ', '.join(f'{name} {number}' for name, number in found.items()))
        if result.get('attributions'):
            lines += comparison(result['attributions'])
        if self.errors:
            lines += ['', '## Errors'] + [f'- {step}: {message}' for step, message in self.errors]
        if self.events:
            lines += ['', f'## Last events (all in {self.events_file.name})'] + [f'- {e}' for e in self.events[-20:]]
        for directory in [self.collection] + ([self.run] if self.attempted and self.run.is_dir() else []):
            atomic_write(directory / 'STATUS.md', '\n'.join(lines) + '\n')
            write_json(directory / 'status.json', result)

    def preflight(self, quick: bool = False) -> None:
        failures: list[str] = []
        hard = False

        def check(name, action, can_recover: bool = False):
            nonlocal hard
            try:
                result = action()
                print(f'[test2] PASS {name}')
                return result
            except Exception as exc:
                recoverable = can_recover and not (isinstance(exc, ShellError) and exc.code == 3)
                hard = hard or not recoverable
                failures.append(f'{name}: {exc}')
                print(f'[test2] FAIL {failures[-1]}')

        def state_free():
            if self.active.exists():
                raise RuntimeError('A demo is active or stale. Inspect state.json. If it belongs to the earlier demo, '
                                   'run .\\scripts\\win\\demo-stop.ps1 in this checkout before retrying.')

        def disk():
            free = shutil.disk_usage(self.root).free / 2**30
            if free < 20:
                raise RuntimeError(f'{free:.1f} GiB free, need 20 GiB.')
            self.stats['free_gib'] = round(free, 1)

        def network():
            flags = ['-Quick'] if quick else []
            output = self.shell('test2-preflight.ps1', '-PeerIP', self.args.peer, *flags)
            return json.loads(output.strip().splitlines()[-1])

        def ollama():
            tags = request_json(f'{OLLAMA}/api/tags', 5)
            if MODEL not in {tag.get('name') for tag in tags['models']}:
                raise RuntimeError(f'{MODEL} is not installed in Ollama.')
            if not quick:
                reply = request_json(f'{OLLAMA}/api/generate', 120, {'model': MODEL, 'keep_alive': '30m', 'stream': False})
                if not reply.get('done'):
                    raise RuntimeError(f'Ollama did not complete the {MODEL} load.')
                loaded = request_json(f'{OLLAMA}/api/ps', 5)
                if MODEL not in {tag.get('name') for tag in loaded['models']}:
                    raise RuntimeError(f'Ollama did not report {MODEL} loaded.')

        def model():
            from anchorgate.models.baseline import load

            bundle = load(self.model)
            missing = {'clf', 'iforest', 'qhat', 'features', 'version'} - bundle.keys()
            if missing:
                raise RuntimeError(f'Model bundle is missing keys: {sorted(missing)}')
            self.stats['model_version'] = bundle['version']

        check('demo state', state_free)
        check('free disk', disk)
        check('raw directory', lambda: raw_empty(self.root))
        adapter = check('NetBird peer, firewall, dumpcap and listeners', network, can_recover=True)
        if adapter:
            if quick and self.stats.get('gateway_ip') not in (None, adapter['Address']):
                hard = True
                failures.append('The gateway IP changed after the nebula timer was set. Reschedule both devices.')
            self.stats.update(gateway_ip=adapter['Address'], adapter=adapter['Name'],
                              window_id=window_id(self.window, self.args.hours, adapter['Address'], self.args.peer))
        check('Ollama', ollama, can_recover=True)
        if not quick:
            check('demo model', model)
        battery = psutil.sensors_battery()
        if not battery or battery.power_plugged is not True:
            print('WARNING: AC POWER COULD NOT BE CONFIRMED. Plug in the laptop and keep the lid open.')
            self.stats['power'] = 'AC not confirmed'
        else:
            self.stats['power'] = 'AC connected'
        if failures:
            raise CheckError(' | '.join(failures), hard)

    # --- starting -----------------------------------------------------------
    def owned_state(self) -> dict | None:
        if self.active.is_file():
            state = read_json(self.active)
            if Path(state.get('run_dir', '')).resolve() == self.run.resolve() and state.get('peer_ip') == self.args.peer:
                return state
        return None

    def latest_useful_start(self) -> float:
        return self.window.device_end.timestamp() - MIN_USEFUL_S

    def start(self) -> dict | None:
        """Start the gateway, waiting out temporary faults. Returns None if stopped."""
        attempts = 0
        waiting = None
        while not self.stopped:
            try:
                self.preflight(quick=True)
                attempts += 1
                if attempts > 1:
                    self.new_run_id()
                self.attempted = True
                self.shell('demo-start.ps1', '-PeerIP', self.args.peer, '-InterfaceAlias', self.stats['adapter'],
                           '-NoBrowser', '-Test2RunId', self.run_id, '-Python', sys.executable, timeout=420)
                state = self.owned_state()
                if not state:
                    raise RuntimeError('demo-start did not publish the expected run state.')
                self.log(f'gateway recording started in {self.run.name}')
                return state
            except CheckError as exc:
                if exc.hard:
                    raise
                problem, delay = str(exc), RETRY_PREFLIGHT_S
            except (ShellError, subprocess.SubprocessError, OSError, RuntimeError) as exc:
                problem = str(exc)
                self.stop(forced=True)
                if attempts > len(START_DELAYS_S):
                    raise RuntimeError(f'demo-start failed {attempts} times; last: {problem}') from exc
                delay = START_DELAYS_S[max(0, attempts - 1)]
            if problem != waiting:
                self.log(f'gateway not ready, will retry: {problem[:300]}')
                waiting = problem
            if self.now() + delay >= self.latest_useful_start():
                raise RuntimeError(f'The gateway never became ready in this window. Last problem: {problem}')
            self.write_status('WAITING FOR GATEWAY', 'Retrying. The reason is in the events below.')
            self.wait_until(self.now() + delay)
        return None

    # --- watching -----------------------------------------------------------
    def capture_processes(self) -> list:
        prefix = os.path.normcase(str(self.run / 'pcap' / CAPTURE_NAME))
        return [proc for proc in psutil.process_iter(['name', 'cmdline'])
                if (proc.info['name'] or '').lower() == 'dumpcap.exe'
                and any(os.path.normcase(arg).startswith(prefix) for arg in proc.info['cmdline'] or [])]

    def adapter_up(self) -> bool:
        name = self.stats.get('adapter')
        stats = psutil.net_if_stats().get(name)
        return bool(stats and stats.isup and any(
            entry.family == socket.AF_INET and entry.address == self.stats.get('gateway_ip')
            for entry in psutil.net_if_addrs().get(name, ())))

    def netbird_note(self) -> str:
        """What NetBird says about the peer, to help diagnose a silent period."""
        try:
            status = json.loads(subprocess.check_output(['netbird', 'status', '--json'], text=True, timeout=10,
                                                        stdin=subprocess.DEVNULL))
            for peer in status['peers']['details'] or []:
                if peer['netbirdIp'].split('/')[0] == self.args.peer:
                    return f' (NetBird reports {peer.get("status", "no status")})'
            return ' (NetBird no longer lists the peer)'
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return ' (NetBird status unavailable)'

    def save_job(self, job: dict) -> None:
        """Record a relaunched job where demo-stop and the fallback stop will find it."""
        for path in (self.active, self.run / 'startup-state.json'):
            if path.is_file():
                state = read_json(path)
                if Path(state.get('run_dir', '')).resolve() != self.run.resolve():
                    continue
                state['jobs'] = [job if old['name'] == job['name'] else old for old in state['jobs']]
                atomic_write(path, json.dumps(state, indent=2) + '\n')

    def relaunch(self, name: str, part: Component) -> None:
        old = process_for(part.job)
        kill(([old] if old else []) + (self.capture_processes() if name == 'capture' else []))
        part.launches += 1
        label = f'r{min(part.launches, 99):02d}'
        arguments = part.job['args']
        if name == 'capture':
            (self.run / 'capture.stop').unlink(missing_ok=True)
            arguments = re.sub(r' -Segment r\d\d$', '', arguments) + f' -Segment {label}'
        env = dict(self.env, ANCHORGATE_AI_ENDPOINTS=f'{self.stats["gateway_ip"]}:11434')
        with (self.run / f'{name}.{label}.out.log').open('ab') as out, \
                (self.run / f'{name}.{label}.err.log').open('ab') as err:
            flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0) | getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)
            process = subprocess.Popen(f'"{part.job["exe"]}" {arguments}', cwd=self.root, env=env, stdout=out,
                                       stderr=err, stdin=subprocess.DEVNULL, creationflags=flags)
        started = psutil.Process(process.pid).create_time()
        part.job = dict(part.job, pid=process.pid, args=arguments,
                        start=datetime.fromtimestamp(started, UTC).isoformat())
        part.started = self.now()
        self.restarts += 1
        self.save_job(part.job)

    def supervise(self, name: str, adapter: bool) -> None:
        part, now = self.parts[name], self.now()
        # capture.ps1 exits by itself when its dumpcap does, so the job's life is the test.
        alive = process_for(part.job) is not None
        if name == 'capture':
            if not adapter:
                # Waiting for the adapter to return does not use up the restart limit.
                part.adapter_lost = True
                part.scheduled = False
                if not alive:
                    part.down_since = part.down_since or now
                return
            if part.adapter_lost:
                part.adapter_lost = False
                self.log('NetBird adapter is back; restarting capture with new file names')
                self.try_relaunch(name, part)
                return
        if alive:
            part.scheduled = False
            if part.down_since is not None and now - part.started >= TICK_S:
                self.log(f'{name} running again; gap from {timestamp(part.down_since)} to {timestamp(part.started)}')
                part.down_since = None
            if part.failures and now - part.started >= HEALTHY_RESET_S:
                part.failures = 0
            return
        if part.gave_up:
            return
        if not part.scheduled:
            part.scheduled = True
            part.down_since = part.down_since or now
            part.next_try = now + RESTART_DELAYS_S[min(part.failures, len(RESTART_DELAYS_S) - 1)]
            self.log(f'{name} stopped (see its .err.log); restart {part.failures + 1} of {len(RESTART_DELAYS_S)}')
        if now < part.next_try:
            return
        if part.failures >= len(RESTART_DELAYS_S):
            part.gave_up = True
            message = f'{name} could not be restarted after {part.failures} attempts'
            self.log(message)
            if name == 'capture':
                raise GiveUp(message)
            if name == 'proclog':
                return  # Nebula's ownership comes from its own records, so the recording stays usable.
            self.errors.append((name, message + '; capture continued'))
            return
        part.failures += 1
        part.scheduled = False
        self.try_relaunch(name, part)

    def try_relaunch(self, name: str, part: Component) -> None:
        try:
            self.relaunch(name, part)
        except (OSError, psutil.Error, ValueError, KeyError) as exc:
            self.log(f'{name} restart failed: {exc}')

    def read_devices(self) -> list | None:
        """The API health check. Returns None when the answer is unknown."""
        part = self.parts['serve']
        if process_for(part.job) is None or self.now() - part.started < TICK_S:
            return None
        try:
            status = request_json(f'{LOCAL_API}/api/v1/status', 5)
            devices = request_json(f'{LOCAL_API}/api/v1/devices', 5)
            if not status['model_loaded']:
                raise RuntimeError('model is no longer loaded')
            self.api_failures = 0
            return devices
        except (OSError, ValueError, RuntimeError, KeyError) as exc:
            self.api_failures += 1
            if self.api_failures >= 3:
                self.log(f'serve is not answering ({exc}); stopping it so it can restart')
                kill([proc] if (proc := process_for(part.job)) else [])
                self.api_failures = 0
            return None

    def watch_capture(self, adapter: bool) -> None:
        files = [path.stat() for path in (self.run / 'pcap').glob('*.pcap')]
        progress = (len(files), sum(file.st_size for file in files))
        self.stats.update(capture_rotations=progress[0], capture_bytes=progress[1])
        now = self.now()
        if progress != self.progress or not adapter:
            self.progress, self.progress_at = progress, now
            return
        # A silent peer sends nothing, so only a heard peer makes a quiet capture suspicious.
        heard = self.stats.get('peer_heard_at')
        if heard and now - heard < PEER_SILENT_S and now - self.progress_at > STALL_S:
            self.log(f'capture has not grown for {STALL_S} s while nebula is reporting; restarting it')
            part = self.parts['capture']
            kill(([proc] if (proc := process_for(part.job)) else []) + self.capture_processes())
            self.progress_at = now

    def watch_peer(self, devices: list | None) -> None:
        if devices is None:
            return  # Unknown while the API is down; the serve gap is logged separately.
        now = self.now()
        seen = [d['last_seen'] for d in devices if not d['gateway'] and d['ip'] == self.args.peer]
        last = max(seen, default=None)
        if last is not None:
            self.stats['peer_last_seen'] = timestamp(last)
        start, end = self.window.device_start.timestamp(), self.window.device_end.timestamp()
        if last is not None and now - last <= PEER_SILENT_S:
            self.stats['peer_heard_at'] = last
            self.peer.up(last)
        elif start <= now < end:
            since = max(last or start, start)
            if now - since > PEER_SILENT_S and self.peer.since is None:
                self.peer.down(since, self.netbird_note())

    def tick(self) -> None:
        adapter = self.adapter_up()
        if adapter:
            self.adapter_outage.up(self.now())
        else:
            self.adapter_outage.down(self.now())
        for name in COMPONENTS:
            self.supervise(name, adapter)
        self.watch_peer(self.read_devices())
        self.watch_capture(adapter)

    def monitor(self, state: dict) -> None:
        self.parts = {job['name']: Component(job, self.now()) for job in state['jobs']}
        missing = set(COMPONENTS) - self.parts.keys()
        if missing:
            raise RuntimeError(f'demo-start did not report these jobs: {sorted(missing)}')
        self.progress_at = self.now()
        status_due = 0.0
        broken_ticks = 0
        end = self.window.end.timestamp()
        try:
            while not self.stopped and self.now() < end:
                try:
                    self.tick()
                    broken_ticks = 0
                except GiveUp:
                    raise
                except Exception as exc:  # one bad check must not end the night
                    broken_ticks += 1
                    self.log(f'health check could not complete ({type(exc).__name__}: {exc})')
                    if broken_ticks >= 30:
                        raise RuntimeError(f'Health checks failed {broken_ticks} times in a row: {exc}') from exc
                if self.now() >= status_due:
                    self.write_status('RUNNING', 'The gateway is recording. Keep the laptop connected to AC.')
                    status_due = self.now() + 60
                self.wait_until(min(self.now() + TICK_S, end))
        finally:
            note = 'the run stopped' if self.stopped else 'the window ended'
            self.peer.close(min(self.now(), self.window.device_end.timestamp()), f'still silent when {note}')
            self.adapter_outage.close(self.now(), f'still down when {note}')
            for name, part in self.parts.items():
                if part.down_since is not None:
                    self.log(f'{name} gap from {timestamp(part.down_since)} to the end of recording')

    # --- finishing ----------------------------------------------------------
    def stop(self, forced: bool = False) -> dict | None:
        """Stop only the processes this run started. A pre-existing demo is never touched."""
        state = self.owned_state()
        live_state = state is not None
        journal = self.run / 'startup-state.json'
        if state is None and journal.is_file():
            state = read_json(journal)
        if state is None:
            return None
        error = None
        if live_state and not forced:
            try:
                self.shell('demo-stop.ps1', '-Python', sys.executable, timeout=180)
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                error = exc
        (self.run / 'capture.stop').touch()
        jobs = [proc for job in state['jobs'] if (proc := process_for(job)) is not None]
        processes = list({proc.pid: proc for proc in self.capture_processes() + jobs}.values())
        still_alive = kill(processes)
        self.stats['processes_left'] = len(still_alive)
        if still_alive:
            raise RuntimeError(f'Run-owned processes still alive: {[proc.pid for proc in still_alive]}')
        if self.owned_state() is not None:
            self.active.replace(self.run / 'state-recovered.json')
        summary_path = self.run / 'summary.json'
        if summary_path.is_file():
            summary = read_json(summary_path)
            if not summary.get('ended'):
                write_json(summary_path, dict(summary, ended=timestamp(), window_id=self.stats.get('window_id')))
        if not forced:
            self.stats['clean_stop'] = 'PASS' if error is None else 'RECOVERED; demo-stop reported an error'
            if error is not None:
                self.log(f'demo-stop reported: {error}. Run processes were stopped directly.')
        return state

    def finish(self) -> None:
        state, sanitized_ok = None, False
        try:
            state = self.stop()
        except Exception as exc:
            self.errors.append(('stop', str(exc)))
        if not self.run.is_dir():
            return
        self.stats['run_directory'] = str(self.run)
        origin, clean = self.run / 'pcap', self.run / 'sanitized'
        try:
            raw_empty(self.root)
            self.stats['raw_empty'] = 'PASS'
        except Exception as exc:
            self.stats['raw_empty'] = 'FAIL'
            self.errors.append(('raw directory check', str(exc)))
        if state is None:
            self.errors.append(('finalization', 'No stopped demo state was available. Capture and database cannot be confirmed.'))
            return
        try:
            result = verify_capture(origin, self.run / 'verify-original.log', self.env)
            self.stats.update(captured_frames=result['frames'], original_payload=result['result'])
            self.frames = result['frames']
            self.payload_failed |= result['result'] == 'FAIL'
        except Exception as exc:
            self.errors.append(('verify original capture', str(exc)))
        try:
            report = sanitize_capture(origin, clean, self.run / 'salvage')
            if report['partial']:
                self.stats['partial_captures'] = f'{len(report["partial"])} (whole records kept)'
            if report['corrupt']:
                self.errors.append(('capture files', f'Unreadable data beyond a partial record in: {report["corrupt"]}'))
            result = verify_capture(clean, self.run / 'verify-sanitized.log', self.env)
            self.stats['sanitized_payload'] = result['result']
            self.payload_failed |= result['result'] == 'FAIL'
            sanitized_ok = result['result'] != 'FAIL' and result['frames'] == self.frames
            if not sanitized_ok:
                self.errors.append(('verify sanitized capture', 'Sanitized files failed verification or frame counts changed.'))
        except Exception as exc:
            self.errors.append(('sanitize and verify capture', str(exc)))
        self.stats['live_database'] = state['database']
        try:
            fold_wal(Path(state['database']))
            with closing(live_database(Path(state['database']))):
                self.stats['live_db'] = 'PASS'
        except Exception as exc:
            self.stats['live_db'] = 'FAIL'
            self.errors.append(('live database integrity', str(exc)))
        if sanitized_ok and self.stats.get('live_db') == 'PASS' and not self.payload_failed:
            try:
                summary = rebuild(self.run, Path(state['database']), clean, self.model,
                                  state['gateway_ip'], self.args.peer)
                summary['peer_last_seen'] = summary['peer_last_seen'] or self.stats['peer_last_seen']
                self.stats.update(summary)
                if (self.frames and self.stats['peer_last_seen']
                        and not any(result['sessions'] for result in summary['attributions'].values())):
                    raise RuntimeError('Captured frames and device reports are present, but no session was built.')
            except Exception as exc:
                self.errors.append(('build sessions database', str(exc)))

    def nebula_command(self) -> str:
        start = self.window.start.astimezone().isoformat()
        return (f'sh scripts/test2-schedule.sh install --gateway {self.stats["gateway_ip"]} '
                f'--start {start} --hours {self.args.hours:g}')

    def announce(self) -> None:
        w = self.window
        print(f'Gateway local: {w.start.astimezone().isoformat()} to {w.end.astimezone().isoformat()}')
        print(f'Gateway UTC:   {w.start.isoformat()} to {w.end.isoformat()}')
        print(f'Nebula UTC:    {w.device_start.isoformat()} to {w.device_end.isoformat()}')
        print(f'Window id:     {self.stats["window_id"]}')
        print(f'Nebula timer:  {self.nebula_command()}')

    def check_only(self) -> int:
        """Report readiness without starting, locking or replacing STATUS.md."""
        if self.active.is_file() and Path(read_json(self.active).get('run_dir', '')).parent == self.collection:
            print(f'[test2] A Test 2 run is recording now. Read {self.collection / "STATUS.md"}.')
            return 0
        try:
            self.preflight()
        except CheckError as exc:
            print(f'[test2] NOT READY: {exc}', file=sys.stderr)
            return 1
        self.announce()
        print(f'[test2] PREFLIGHT PASSED. {self.netbird_note().strip(" ()")}.')
        return 0

    def execute(self) -> int:
        step = 'launch preflight'
        try:
            if self.now() >= self.latest_useful_start():
                raise RuntimeError('That window is over or nearly over. Set a later start on both devices.')
            self.preflight()
            self.announce()
            step = 'keep awake'
            if not self.stopped:
                self.awake = bool(ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED))
                if not self.awake:
                    raise RuntimeError('Windows failed to set the no-sleep request.')
            step = 'wait for window'
            start = self.window.start.timestamp()
            if self.now() > start:
                self.log('the window has already started; starting late')
            while not self.stopped and self.now() < start:
                self.write_status('WAITING', 'Launch checks passed. Leave the laptop plugged in and this window open.')
                self.wait_until(min(start, self.now() + 300))
            if not self.stopped:
                step = 'demo-start'
                state = self.start()
                if state:
                    self.stats['run_directory'] = str(self.run)
                    step = 'gateway monitor'
                    self.monitor(state)
        except Exception as exc:
            self.errors.append((step, str(exc)))
            print(f'[test2] {step}: {exc}', file=sys.stderr)
        finally:
            try:
                if self.attempted:
                    self.write_status('FINALIZING', 'Stopping capture and checking the recording.')
                    self.finish()
            except Exception as exc:
                self.errors.append(('finalization', str(exc)))
            finally:
                if self.awake:
                    ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS)
        missing = self.stats.get('missing_streams')
        gaps = bool(self.restarts or self.peer.periods or self.adapter_outage.periods or missing)
        status = outcome(self.errors, self.stopped, self.payload_failed, self.frames,
                         self.stats['peer_last_seen'], gaps)
        key = 'FAILED' if status.startswith('FAILED at ') else status
        if self.attempted and self.run.is_dir() and self.events_file.is_file():
            shutil.copyfile(self.events_file, self.run / 'events.log')
        self.write_status(status, 'A sampler recorded nothing, so that column is not a measurement. '
                                  'See MISSING STREAM below.' if missing and key == 'OK WITH GAPS' else NEXT[key])
        print(f'[test2] {status}. {self.collection / "STATUS.md"}')
        return EXIT[key]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--start', required=True)
    parser.add_argument('--hours', type=float, required=True)
    parser.add_argument('--peer', required=True)
    parser.add_argument('--shell', required=True)
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    if sys.platform != 'win32':
        parser.error('run-test2.ps1 requires Windows.')
    sys.path.insert(0, str(ROOT / 'src'))
    from anchorgate.lab.netbird import is_netbird_ipv4

    try:
        if not is_netbird_ipv4(args.peer):
            raise ValueError('PeerIP must be one literal NetBird IPv4 address in 100.64.0.0/10.')
        gateway = Gateway(args, Window.create(parse_start(args.start, local_time=True), args.hours))
        if args.check_only:
            return gateway.check_only()
        signal.signal(signal.SIGINT, gateway.notice)
        signal.signal(signal.SIGBREAK, gateway.notice)
        with runner_lock(gateway.collection / 'runner.lock'):
            return gateway.execute()
    except (ValueError, RuntimeError, OSError) as exc:
        print(f'[test2] {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

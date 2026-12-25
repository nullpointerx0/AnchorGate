"""Windows Test 2 supervisor, launched by win/run-test2.ps1."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from uuid import uuid4

import psutil

from test2_common import COLLECTION, MODEL, UTC, Window, atomic_write, parse_start, request_json, timestamp, write_json
from test2_recording import rebuild, sanitize_capture, verify_capture

ROOT = Path(__file__).resolve().parent.parent
LOCAL_API = 'http://127.0.0.1:8080'
OLLAMA = 'http://127.0.0.1:11434'
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001

EXIT = {'OK': 0, 'NO TRAFFIC': 2, 'PAYLOAD CHECK FAILED': 3, 'FAILED': 1, 'STOPPED EARLY': 130}
NEXT = {
    'OK': 'Read the counts below and keep the recordings for Test 2. For a rehearsal, check every gate in docs/TEST2.md.',
    'NO TRAFFIC': 'Check nebula’s summary, NetBird route and firewall, then repeat the rehearsal.',
    'PAYLOAD CHECK FAILED': 'Keep the recordings local. Inspect the verification logs before using or copying them.',
    'FAILED': 'Read the failed step below and inspect the run logs before retrying.',
    'STOPPED EARLY': 'Read the cleanup checks below. Repeat the rehearsal before relying on a partial recording.',
}


def outcome(errors: list, stopped: bool, payload_failed: bool, frames: int, seen: str | None) -> str:
    if payload_failed:
        return 'PAYLOAD CHECK FAILED'
    if errors:
        return f'FAILED at {errors[0][0]}'
    if stopped:
        return 'STOPPED EARLY'
    return 'OK' if frames and seen else 'NO TRAFFIC'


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
        self.run_id = window.start.astimezone().strftime('%Y%m%d-%H%M%S') + '-' + uuid4().hex[:8]
        self.run = self.collection / self.run_id
        self.model = (root / os.environ.get('ANCHORGATE_DEMO_MODEL', 'data/models/stage-i-hosted-candidate.joblib')).resolve()
        self.env = dict(os.environ, PYTHONPATH=str(root / 'src'), ANCHORGATE_DEMO_MODEL=str(self.model))
        self.errors: list[tuple[str, str]] = []
        self.stats = {'peer_ip': args.peer, 'window': window.report(), 'never_train': True,
                      'peer_last_seen': None, 'run_directory': None}
        self.stopped = False
        self.attempted = False
        self.payload_failed = False
        self.frames = 0
        self.awake = False

    def notice(self, signum, _frame) -> None:
        if not self.stopped:
            print('\nCtrl+C received. Finishing cleanup before exit.', flush=True)
        self.stopped = True

    def shell(self, name: str, *args: str, timeout: int = 90) -> str:
        command = [self.args.shell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
                   str(self.root / 'scripts/win' / name), *args]
        result = subprocess.run(command, cwd=self.root, env=self.env, capture_output=True,
                                text=True, errors='replace', timeout=timeout,
                                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        output = result.stdout + result.stderr
        if self.run.is_dir():
            atomic_write(self.run / f'{name}.log', output)
        if result.returncode:
            raise RuntimeError(' '.join(output.split()) or f'{name} exited with {result.returncode}')
        return result.stdout

    def write_status(self, status: str, next_step: str) -> None:
        result = dict(self.stats, outcome=status, next=next_step, last_update_utc=timestamp(),
                      errors=[{'step': step, 'error': message} for step, message in self.errors])
        w = self.window
        lines = [f'# Test 2 · {status}', '', next_step, '',
                 f'- Window (gateway local): {w.start.astimezone().isoformat()} to {w.end.astimezone().isoformat()}',
                 f'- Window (UTC): {w.start.isoformat()} to {w.end.isoformat()}',
                 f'- Last update (UTC): {result["last_update_utc"]}',
                 f'- Nebula last seen (UTC): {result["peer_last_seen"] or "no device report yet"}']
        for key, title in [('run_directory', 'Recording'), ('database', 'Final sessions DB'),
                           ('capture_rotations', 'Capture rotations'), ('capture_bytes', 'Capture bytes'),
                           ('captured_frames', 'Captured frames'), ('sessions', 'Sessions'),
                           ('live_sessions', 'Live sessions before rebuild'), ('without_program', 'Sessions without a program'),
                           ('b_upload_flows_attributed', 'B upload flows with a program'), ('raw_empty', 'Raw directory empty'),
                           ('original_payload', 'Original payload check'), ('sanitized_payload', 'Sanitized payload check'),
                           ('live_db', 'Live DB integrity'), ('final_db', 'Final DB integrity'), ('clean_stop', 'Clean stop')]:
            if result.get(key) is not None:
                lines.append(f'- {title}: {result[key]}')
        for key, title in [('by_device', 'By device'), ('by_process', 'By process'), ('by_verdict', 'By verdict')]:
            if key in result:
                counts = ', '.join(f'{name} {count}' for name, count in result[key].items())
                lines.append(f'- {title}: {counts or "no sessions"}')
        lines.extend(f'- {step}: {message}' for step, message in self.errors)
        for directory in [self.collection] + ([self.run] if self.attempted and self.run.is_dir() else []):
            atomic_write(directory / 'STATUS.md', '\n'.join(lines) + '\n')
            write_json(directory / 'status.json', result)

    def preflight(self, quick: bool = False) -> None:
        failures = []

        def check(name, action):
            try:
                result = action()
                print(f'[test2] PASS {name}')
                return result
            except Exception as exc:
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
            return json.loads(self.shell('test2-preflight.ps1', '-PeerIP', self.args.peer, *flags))

        def ollama():
            tags = request_json(f'{OLLAMA}/api/tags', 5)
            if MODEL not in {tag.get('name') for tag in tags['models']}:
                raise RuntimeError(f'{MODEL} is not installed in Ollama.')
            if not quick:
                reply = request_json(f'{OLLAMA}/api/generate', 60, {'model': MODEL, 'keep_alive': '30m', 'stream': False})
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
        adapter = check('NetBird peer, firewall, dumpcap and listeners', network)
        if adapter:
            if quick and self.stats.get('gateway_ip') != adapter['Address']:
                failures.append('The gateway IP changed after the nebula command was printed. Reschedule both devices.')
            self.stats.update(gateway_ip=adapter['Address'], adapter=adapter['Name'])
        check('Ollama', ollama)
        if not quick:
            check('demo model', model)
        battery = psutil.sensors_battery()
        if not battery or battery.power_plugged is not True:
            print('WARNING: AC POWER COULD NOT BE CONFIRMED. Plug in the laptop and keep the lid open.')
            self.stats['power'] = 'AC not confirmed'
        else:
            self.stats['power'] = 'AC connected'
        if failures:
            raise RuntimeError(' | '.join(failures))

    def owned_state(self) -> dict | None:
        if self.active.is_file():
            state = read_json(self.active)
            if Path(state.get('run_dir', '')).resolve() == self.run and state.get('peer_ip') == self.args.peer:
                return state
        return None

    def capture_processes(self) -> list:
        expected = os.path.normcase(str(self.run / 'pcap/demo-netbird-ipv4.pcap'))
        return [proc for proc in psutil.process_iter(['name', 'cmdline'])
                if (proc.info['name'] or '').lower() == 'dumpcap.exe'
                and any(os.path.normcase(arg) == expected for arg in proc.info['cmdline'] or [])]

    def monitor(self, state: dict) -> None:
        started = time.monotonic()
        status_due = 0.0
        api_errors = 0
        while not self.stopped and time.time() < self.window.end.timestamp():
            for job in state['jobs']:
                if process_for(job) is None:
                    raise RuntimeError(f'{job["name"]} exited. See {job["name"]}.err.log.')
            if len(self.capture_processes()) != 1:
                raise RuntimeError('The run-owned dumpcap process is missing or duplicated.')
            now = time.monotonic()
            try:
                status = request_json(f'{LOCAL_API}/api/v1/status', 4)
                devices = request_json(f'{LOCAL_API}/api/v1/devices', 4)
                if not status['model_loaded']:
                    raise RuntimeError('Dashboard model is no longer loaded.')
                self.stats['sessions'] = status['sessions_total']
                observed = [device['last_seen'] for device in devices if not device['gateway'] and device['ip'] == self.args.peer]
                if observed:
                    self.stats['peer_last_seen'] = timestamp(max(observed))
                api_errors = 0
            except (OSError, ValueError, RuntimeError, KeyError) as exc:
                api_errors += 1
                if api_errors >= 3:
                    raise RuntimeError(f'Gateway API failed three consecutive health checks: {exc}') from exc
            rotations = list((self.run / 'pcap').glob('*.pcap'))
            files = [path.stat() for path in rotations]
            self.stats.update(capture_rotations=len(files), capture_bytes=sum(file.st_size for file in files))
            if now - started > 150 and not files:
                raise RuntimeError('dumpcap did not create a pcap rotation.')
            if any(file.st_size > 24 for file in files) and time.time() - max(file.st_mtime for file in files) > 180:
                raise RuntimeError('No capture rotation or write for over three minutes.')
            if now >= status_due:
                self.write_status('RUNNING', 'The gateway is recording. Keep the laptop connected to AC.')
                status_due = now + 120
            self.wait_until(min(time.time() + 15, self.window.end.timestamp()))

    def wait_until(self, until: float) -> None:
        while not self.stopped and (remaining := until - time.time()) > 0:
            time.sleep(min(1, remaining))

    def stop(self) -> dict | None:
        state = self.owned_state()
        live_state = state is not None
        journal = self.run / 'startup-state.json'
        if state is None and journal.is_file():
            state = read_json(journal)
        if state is None:
            return None
        error = None
        if live_state:
            try:
                self.shell('demo-stop.ps1', '-Python', sys.executable, timeout=120)
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                error = exc
        # The fallback is scoped to identities journaled by this invocation and to
        # dumpcap with the precise output path. A pre-existing demo is never stopped.
        (self.run / 'capture.stop').touch()
        capture = self.capture_processes()
        jobs = [proc for job in state['jobs'] if (proc := process_for(job)) is not None]
        processes = list({proc.pid: proc for proc in capture + jobs}.values())
        if processes:
            for proc in processes:
                try:
                    proc.kill()
                except psutil.NoSuchProcess:
                    pass
            _, still_alive = psutil.wait_procs(processes, timeout=10)
            if still_alive:
                raise RuntimeError(f'Run-owned processes still alive: {[proc.pid for proc in still_alive]}')
        if self.owned_state() is not None:
            try:
                self.shell('demo-stop.ps1', '-Python', sys.executable, timeout=30)
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                if self.owned_state() is not None:
                    self.active.rename(self.run / 'state-recovered.json')
                error = error or exc
        summary_path = self.run / 'summary.json'
        if summary_path.is_file():
            summary = read_json(summary_path)
            if not summary.get('ended'):
                write_json(summary_path, dict(summary, ended=timestamp()))
        self.stats['clean_stop'] = 'PASS' if error is None else 'RECOVERED; see stop error'
        if error is not None:
            self.errors.append(('stop', str(error)))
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
            sanitize_capture(origin, clean)
            result = verify_capture(clean, self.run / 'verify-sanitized.log', self.env)
            self.stats['sanitized_payload'] = result['result']
            self.payload_failed |= result['result'] == 'FAIL'
            sanitized_ok = result['result'] != 'FAIL' and result['frames'] == self.frames
            if not sanitized_ok:
                self.errors.append(('verify sanitized capture', 'Sanitized files failed verification or frame counts changed.'))
        except Exception as exc:
            self.errors.append(('sanitize and verify capture', str(exc)))
        try:
            from contextlib import closing
            from test2_recording import live_database

            with closing(live_database(Path(state['database']))) as live:
                self.stats['live_sessions'] = live.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]
            self.stats['live_db'] = 'PASS'
        except Exception as exc:
            self.stats['live_db'] = 'FAIL'
            self.errors.append(('live database integrity', str(exc)))
        if sanitized_ok and self.stats.get('live_db') == 'PASS' and not self.payload_failed:
            try:
                self.stats.update(rebuild(self.run, Path(state['database']), clean, self.model,
                                          state['gateway_ip'], self.args.peer))
                if self.frames and self.stats['peer_last_seen'] and not self.stats['sessions']:
                    raise RuntimeError('Captured frames and device reports are present, but the final DB has no sessions.')
            except Exception as exc:
                self.errors.append(('build sessions database', str(exc)))

    def execute(self) -> int:
        step = 'launch preflight'
        try:
            if self.window.start <= datetime.now(UTC):
                raise RuntimeError('The requested window already started. Set a future start time on both devices.')
            self.preflight()
            gateway = self.stats['gateway_ip']
            print(f'Gateway local: {self.window.start.astimezone().isoformat()} to {self.window.end.astimezone().isoformat()}')
            print(f'Gateway UTC:   {self.window.start.isoformat()} to {self.window.end.isoformat()}')
            print(f'Nebula UTC:    {self.window.device_start.isoformat()} to {self.window.device_end.isoformat()}')
            print(f'sh scripts/test2-device.sh --gateway {gateway} --start {self.window.start.isoformat()} --hours {self.args.hours:g}')
            if self.args.check_only and not self.stopped:
                self.write_status('PREFLIGHT PASSED', 'Use the printed nebula command and run again without -CheckOnly.')
                return 0
            step = 'keep awake'
            if not self.stopped:
                self.awake = bool(ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED))
                if not self.awake:
                    raise RuntimeError('Windows failed to set the no-sleep request.')
            step = 'wait for window'
            self.write_status('WAITING', 'Launch checks passed. Leave the laptop plugged in and the terminal open.')
            self.wait_until(self.window.start.timestamp())
            if not self.stopped:
                step = 'start-time preflight'
                self.preflight(quick=True)
            if not self.stopped:
                step = 'demo-start'
                self.attempted = True
                self.shell('demo-start.ps1', '-PeerIP', self.args.peer, '-InterfaceAlias', self.stats['adapter'],
                           '-NoBrowser', '-Test2RunId', self.run_id, '-Python', sys.executable, timeout=300)
                state = self.owned_state()
                if not state:
                    raise RuntimeError('demo-start did not publish the expected run state.')
                self.stats['run_directory'] = str(self.run)
                if time.time() >= self.window.device_end.timestamp():
                    raise RuntimeError('Startup finished after the device window. Choose a new start and rehearse again.')
                step = 'gateway monitor'
                self.monitor(state)
        except Exception as exc:
            self.errors.append((step, str(exc)))
            print(f'[test2] {step}: {exc}', file=sys.stderr)
        finally:
            try:
                if self.attempted:
                    try:
                        self.write_status('FINALIZING', 'The window ended. Stopping capture and checking the recording.')
                    finally:
                        self.finish()
            except Exception as exc:
                self.errors.append(('finalization', str(exc)))
            finally:
                if self.awake:
                    ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS)
        status = outcome(self.errors, self.stopped, self.payload_failed, self.frames, self.stats['peer_last_seen'])
        key = 'FAILED' if status.startswith('FAILED at ') else status
        self.write_status(status, NEXT[key])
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
        signal.signal(signal.SIGINT, gateway.notice)
        signal.signal(signal.SIGBREAK, gateway.notice)
        with runner_lock(gateway.collection / 'runner.lock'):
            return gateway.execute()
    except (ValueError, RuntimeError, OSError) as exc:
        print(f'[test2] {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

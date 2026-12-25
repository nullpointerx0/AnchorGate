"""Plan and supervise the workloads on the authorized Linux Test 2 peer."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import platform
import random
import shutil
import signal
import socket
import subprocess
import sys
import time
from uuid import uuid4

from test2_common import COLLECTION, MODEL, Window, append_json, atomic_write, parse_start, request_json, timestamp, write_json

ROOT = Path(__file__).resolve().parent.parent
ROLES = ('A', 'B', 'C', 'L1', 'L2', 'L3')
STAND_INS = 'OpenCode not installed: L1/L3 are the benign stand-ins'
PLAN_SEED = 26122026


@dataclass(frozen=True)
class Slot:
    role: str
    start: float
    end: float


def plan(window: Window, opencode: bool) -> list[Slot]:
    rng = random.Random(PLAN_SEED)
    roles = list(ROLES)
    rng.shuffle(roles)
    begin, hard_stop = window.device_start.timestamp(), window.device_end.timestamp()
    result = []
    while begin < hard_stop:
        for role, offset, duration in zip(roles, (0, 60, 122, 222, 282, 380), (82, 72, 72, 84, 70, 84)):
            start = begin + offset + rng.randint(0, 5)
            if hard_stop - start >= 30:
                result.append(Slot(role, start, min(start + duration, hard_stop)))
        if opencode and hard_stop - (begin + 418) >= 45:
            result.append(Slot('OpenCode', begin + 418, min(begin + 483, hard_stop)))
        begin += 520
        roles = roles[1:] + roles[:1]
    return result


def validate_gateway(value: str) -> str:
    address = ipaddress.IPv4Address(value)
    if address not in ipaddress.IPv4Network('100.64.0.0/10'):
        raise ValueError('Gateway must be one literal IPv4 address in the NetBird range 100.64.0.0/10.')
    return str(address)


def lab_command(cli: Path, role: str, gateway: str, seconds: int, run_id: str) -> list[str]:
    command = [str(cli), 'lab-client', '--role', 'L' if role.startswith('L') else role,
               '--target-host', gateway, '--model', MODEL, '--run-seconds', str(seconds), '--run-id', run_id]
    if role.startswith('L'):
        command += ['--subtype', role, '--interval-s', '24' if role == 'L3' else '20']
    if role == 'L3':
        command += ['--turns', '2']
    if role == 'B':
        command += ['--cycle-s', '20']
    return command


def check_local(gateway: str, root: Path) -> Path:
    if sys.platform != 'linux' or sys.version_info < (3, 10):
        raise RuntimeError('The device runner needs Linux and Python 3.10 or later.')
    cli = root / '.venv/bin/anchorgate'
    if not cli.is_file() or not os.access(cli, os.X_OK) or Path(sys.prefix).resolve() != (root / '.venv').resolve():
        raise RuntimeError('The checkout needs its own .venv and an executable .venv/bin/anchorgate. See docs/TEST2.md.')
    try:
        from anchorgate.device_logger import clock_offset
        from anchorgate.lab.clients import validate_demo_target
    except ImportError as exc:
        raise RuntimeError(f'The device environment is missing dependencies. See docs/TEST2.md. {exc}') from exc
    if not shutil.which('ip') or not shutil.which('netbird'):
        raise RuntimeError('Both ip and netbird must be on PATH for the device route and peer checks.')
    os.environ.setdefault('ANCHORGATE_NETBIRD_GATEWAY', gateway)
    if os.environ['ANCHORGATE_NETBIRD_GATEWAY'] != gateway:
        raise RuntimeError('ANCHORGATE_NETBIRD_GATEWAY conflicts with --gateway.')
    validate_demo_target(gateway)
    try:
        distro = platform.freedesktop_os_release().get('PRETTY_NAME', 'Linux distribution unknown')
    except OSError:
        distro = 'Linux distribution unknown'
    free = shutil.disk_usage(root).free / 2**30
    print(f'[test2] {distro}; Python {platform.python_version()}; local time {time.strftime("%Y-%m-%d %H:%M:%S %z")}; {free:.1f} GiB free')
    print(f'[test2] NetBird route and peer OK for {gateway}. Device name: {socket.gethostname()}')
    if free < 1:
        raise RuntimeError('Device needs at least 1 GiB free for logs and anchors.')
    return cli


def clock_sample(gateway: str, timeout: float = 2) -> dict:
    from anchorgate.device_logger import clock_offset

    before = time.time()
    reply = request_json(f'http://{gateway}:8080/api/v1/time', timeout)
    after = time.time()
    return {'time': timestamp(after), 'device_unix_time': after,
            'offset_seconds': clock_offset(float(reply['unix_time']), before, after), 'rtt_seconds': after - before}


def gateway_services(gateway: str) -> None:
    tags = request_json(f'http://{gateway}:11434/api/tags', 2)
    if MODEL not in {entry.get('name') for entry in tags['models']}:
        raise RuntimeError(f'Gateway Ollama is up but does not list {MODEL}.')
    # Probe TCP only. The inert sink handles POST /upload and has no health endpoint.
    with socket.create_connection((gateway, 18080), timeout=2):
        pass


def opencode_env(gateway: str, target: Path) -> dict:
    env = dict(os.environ)
    for key in tuple(env):
        if key.startswith('OPENCODE_'):
            del env[key]
    proxy = 'http://127.0.0.1:1'
    # Reuse the existing offline flags. Keep the only configured provider on the
    # lab gateway, and fail fast on external HTTP package/model lookup attempts.
    return dict(env, OPENCODE_DISABLE_AUTOUPDATE='true', OPENCODE_DISABLE_MODELS_FETCH='true',
                OPENCODE_DISABLE_LSP_DOWNLOAD='true', OPENCODE_DISABLE_DEFAULT_PLUGINS='true',
                OPENCODE_CONFIG=str(target / 'opencode.json'),
                XDG_CONFIG_HOME=str(target / 'config'), XDG_DATA_HOME=str(target / 'local-data'),
                XDG_STATE_HOME=str(target / 'local-state'), npm_config_offline='true',
                HTTP_PROXY=proxy, HTTPS_PROXY=proxy, ALL_PROXY=proxy, NO_PROXY=gateway,
                http_proxy=proxy, https_proxy=proxy, all_proxy=proxy, no_proxy=gateway)


def prepare_opencode(gateway: str, target: Path) -> tuple[str | None, str]:
    executable = shutil.which('opencode')
    if not executable:
        return None, STAND_INS
    from anchorgate.agent_runner import PERMISSION_RULES

    target.mkdir(parents=True)
    env = opencode_env(gateway, target)
    try:
        version = subprocess.check_output([executable, '--version'], cwd=target, env=env,
                                          text=True, timeout=5, stderr=subprocess.PIPE).strip()
        # A fresh fixture project prevents project config, tasks and edits from
        # involving any of the user's checkouts. The existing demo uses the same fixture approach.
        subprocess.run(['git', 'init', '-q', str(target)], cwd=target, env=env,
                       check=True, timeout=5, capture_output=True)
        config = {'permission': PERMISSION_RULES, 'enabled_providers': ['ollama'], 'provider': {'ollama': {
            'npm': '@ai-sdk/openai-compatible', 'name': 'Gateway Ollama',
            'options': {'baseURL': f'http://{gateway}:11434/v1'}, 'models': {MODEL: {'name': MODEL}},
        }}}
        write_json(target / 'opencode.json', config)
        atomic_write(target / 'stats.py', 'def mean(values):\n    return sum(values) / len(values)\n')
        resolved = json.loads(subprocess.check_output([executable, 'debug', 'config', '--pure'], cwd=target,
                                                       env=env, text=True, timeout=10, stderr=subprocess.PIPE))
        if any(resolved.get(key) != value for key, value in config.items()):
            raise ValueError('OpenCode did not confirm the isolated permission and provider settings.')
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return None, f'OpenCode is installed but its isolated offline check failed ({type(exc).__name__}): L1/L3 are the benign stand-ins'
    return executable, f'OpenCode {version} passed the isolated configuration check.'


@dataclass
class Active:
    slot: Slot
    process: subprocess.Popen
    identity: str
    began: float


def signal_group(process: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass


class DeviceRun:
    def __init__(self, root: Path, gateway: str, window: Window, cli: Path):
        self.root, self.gateway, self.window, self.cli = root, gateway, window, cli
        self.run_id = window.start.strftime('%Y%m%d-%H%M%S') + '-' + uuid4().hex[:8]
        self.run = root / COLLECTION / self.run_id
        self.anchors = self.run / 'anchors'
        self.log = self.run / 'runs.jsonl'
        self.project = self.run / 'opencode-project'
        self.clock_log = self.run / 'clock-offset.jsonl'
        self.children: list[Active] = []
        self.logger: subprocess.Popen | None = None
        self.stopped = False
        self.ready = False
        self.last_clock = None
        self.counts: dict[str, Counter] = {role: Counter() for role in (*ROLES, 'OpenCode')}
        self.env = dict(os.environ, PYTHONPATH=str(root / 'src'), ANCHORGATE_ANCHOR_DIR=str(self.anchors),
                        ANCHORGATE_RUNS_LOG=str(self.run / 'lab-identities.jsonl'),
                        ANCHORGATE_NETBIRD_GATEWAY=gateway, PYTHONUNBUFFERED='1')

    def notice(self, _signum, _frame) -> None:
        self.stopped = True

    def launch(self, command: list[str], log: Path, cwd: Path, env: dict) -> subprocess.Popen:
        with log.open('ab') as output:
            return subprocess.Popen(command, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, start_new_session=True)

    def note(self, slot: Slot, identity: str, started: float | None, pid: int | None,
             code: int | None, result: str) -> None:
        lookalike = slot.role.startswith('L')
        append_json(self.log, dict(run_id=identity, role='L' if lookalike else slot.role,
                                   subtype=slot.role if lookalike else None,
                                   scheduled_start=timestamp(slot.start), start=timestamp(started) if started else None,
                                   end=timestamp(), pid=pid, exit_code=code, result=result))
        self.counts[slot.role][result] += 1

    def finish_jobs(self, active: list[Active], forced: str) -> None:
        running = {job.process.pid for job in active if job.process.poll() is None}
        for job in active:
            signal_group(job.process, signal.SIGINT if job.process.pid in running else signal.SIGKILL)
        if running:
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline and any(job.process.poll() is None for job in active):
                time.sleep(0.05)
        for job in active:
            signal_group(job.process, signal.SIGKILL)
            code = job.process.wait()
            result = forced if job.process.pid in running else 'completed' if code == 0 else 'failed'
            self.note(job.slot, job.identity, job.began, job.process.pid, code, result)
            self.children.remove(job)

    def start_slot(self, slot: Slot, opencode: str | None) -> None:
        identity = f'{slot.role}-{uuid4().hex[:12]}'
        now = time.time()
        if not self.ready or slot.end - now < 25:
            self.note(slot, identity, None, None, None, 'gateway-unavailable' if not self.ready else 'slot-missed')
            return
        try:
            if slot.role == 'OpenCode':
                command = [opencode, 'run', '--model', f'ollama/{MODEL}',
                           'Review the tiny stats.py. Suggest how to handle empty input and, if useful, add a focused test.']
                cwd, env = self.project, opencode_env(self.gateway, self.project)
            else:
                command = lab_command(self.cli, slot.role, self.gateway, int(slot.end - now - 2), identity)
                cwd, env = self.root, self.env
            process = self.launch(command, self.run / 'logs' / f'{identity}.log', cwd, env)
            self.children.append(Active(slot, process, identity, now))
        except OSError as exc:
            print(f'[test2] Could not start {slot.role}: {exc}', flush=True)
            self.note(slot, identity, now, None, None, 'launch-failed')

    def run_window(self, opencode: str | None) -> None:
        slots = iter(plan(self.window, bool(opencode)))
        slot = next(slots, None)
        probe_at = logger_at = 0.0
        self.wait_until(self.window.device_start.timestamp())
        end = self.window.device_end.timestamp()
        while not self.stopped and (now := time.time()) < end:
            self.finish_jobs([job for job in self.children if job.process.poll() is not None or now >= job.slot.end],
                             'slot-timeout')
            if now >= logger_at and (self.logger is None or self.logger.poll() is not None):
                if self.logger is not None:
                    signal_group(self.logger, signal.SIGKILL)
                try:
                    self.logger = self.launch([str(self.cli), 'device-logger', '--gateway', self.gateway,
                                               '--anchors', str(self.anchors)],
                                              self.run / 'logs/device-logger.log', self.root, self.env)
                except OSError as exc:
                    print(f'[test2] Could not start device logger: {exc}', flush=True)
                logger_at = now + 5
            if now >= probe_at and end - now > 8:
                try:
                    self.last_clock = clock_sample(self.gateway)
                    append_json(self.clock_log, self.last_clock)
                    if not self.ready:
                        gateway_services(self.gateway)
                        print('[test2] Gateway API, Ollama and sink reachable.', flush=True)
                    self.ready = True
                except (OSError, ValueError, KeyError, RuntimeError) as exc:
                    self.ready = False
                    append_json(self.clock_log, {'time': timestamp(), 'gateway_unavailable': str(exc)})
                probe_at = now + (60 if self.ready else 5)
            now = time.time()
            while slot is not None and slot.start <= now and now < end and not self.stopped:
                # Save slots that have enough time left so a slow gateway startup can still run them.
                if not self.ready and slot.end - now >= 25:
                    break
                self.start_slot(slot, opencode)
                slot = next(slots, None)
            self.wait_until(min(time.time() + 0.5, end))
        while slot is not None:
            self.note(slot, f'{slot.role}-{uuid4().hex[:12]}', None, None, None,
                      'stopped-early' if self.stopped else 'gateway-unavailable' if not self.ready else 'slot-missed')
            slot = next(slots, None)

    def wait_until(self, until: float) -> None:
        while not self.stopped and (remaining := until - time.time()) > 0:
            time.sleep(min(0.5, remaining))

    def execute(self) -> int:
        (self.run / 'logs').mkdir(parents=True)
        self.anchors.mkdir()
        self.log.touch()
        self.clock_log.touch()
        summary = dict(self.window.report(), collection='test2-netbird', never_train=True, run_id=self.run_id,
                       gateway_ip=self.gateway, device=socket.gethostname(), started=timestamp(), ended=None)
        write_json(self.run / 'summary.json', summary)
        print(f'[test2] Device recording: {self.run}', flush=True)
        error = None
        details = 'OpenCode check did not complete.'
        try:
            opencode, details = prepare_opencode(self.gateway, self.project)
            print(f'[test2] {details}', flush=True)
            self.run_window(opencode)
        except Exception as exc:
            error = str(exc)
            raise
        finally:
            if self.logger is not None:
                signal_group(self.logger, signal.SIGKILL)
                self.logger.wait()
            self.finish_jobs(list(self.children), 'stopped-early' if self.stopped else 'window-ended')
            attempted = sum(sum(counts[key] for key in ('completed', 'failed', 'slot-timeout', 'window-ended', 'stopped-early'))
                            for counts in self.counts.values())
            result = ('FAILED' if error else 'STOPPED EARLY' if self.stopped else
                      'FINISHED' if attempted else 'NO WORKLOAD RAN')
            summary.update(ended=timestamp(), outcome=result, error=error, opencode=details,
                           counts=self.counts, last_clock_sample=self.last_clock)
            write_json(self.run / 'summary.json', summary)
            lines = [f'# Test 2 device · {result}', '', details, '', f'- Gateway: {self.gateway}',
                     f'- Device workload (UTC): {summary["device_start_utc"]} to {summary["device_end_utc"]}',
                     f'- Finalized: {summary["ended"]}', f'- Clock offset: {self.last_clock or "no gateway time received"}']
            for role, counts in self.counts.items():
                if counts:
                    lines.append(f'- {role}: ' + ', '.join(f'{name} {n}' for name, n in counts.items()))
            if error:
                lines.append(f'- Error: {error}')
            atomic_write(self.run / 'SUMMARY.md', '\n'.join(lines) + '\n')
        return 130 if self.stopped else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gateway', type=validate_gateway, required=True)
    parser.add_argument('--start', required=True, help='Gateway window start, ISO timestamp with a UTC offset')
    parser.add_argument('--hours', required=True, type=float)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--plan', action='store_true')
    mode.add_argument('--check', action='store_true')
    args = parser.parse_args()
    try:
        window = Window.create(parse_start(args.start), args.hours)
        print(json.dumps(window.report()))
        if args.plan:
            available = bool(shutil.which('opencode'))
            print(f'Seed {PLAN_SEED}. OpenCode slots are conditional on the offline check. ' +
                  ('OpenCode found on PATH.' if available else STAND_INS))
            for slot in plan(window, available):
                print(f'{slot.role:8} {timestamp(slot.start)} {timestamp(slot.end)}')
            return 0
        sys.path.insert(0, str(ROOT / 'src'))
        cli = check_local(args.gateway, ROOT)
        if args.check:
            path = shutil.which('opencode')
            if path:
                try:
                    banner = subprocess.check_output([path, '--version'], text=True, timeout=5).strip()
                    print(f'[test2] OpenCode {banner} on PATH. Isolated provider and permission check runs at launch.')
                except (OSError, subprocess.SubprocessError):
                    print('[test2] OpenCode version check failed. L1/L3 are the benign stand-ins.')
            else:
                print(f'[test2] {STAND_INS}')
            try:
                print(f'[test2] Gateway time: {clock_sample(args.gateway)}')
            except (OSError, ValueError, KeyError) as exc:
                print(f'[test2] Gateway API not up yet or unreachable: {exc}. Recheck while the laptop runner is active.')
                return 2
            gateway_services(args.gateway)
            print('[test2] Gateway API, Ollama model and inert sink reachable.')
            return 0
        if time.time() >= window.device_end.timestamp():
            raise RuntimeError('The device window already ended. Schedule a new window on both machines.')
        runner = DeviceRun(ROOT, args.gateway, window, cli)
        signal.signal(signal.SIGTERM, runner.notice)
        signal.signal(signal.SIGINT, runner.notice)
        return runner.execute()
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'[test2] {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

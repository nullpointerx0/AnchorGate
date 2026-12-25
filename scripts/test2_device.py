"""Plan and supervise the workloads on the authorized Linux Test 2 peer.

Needs no root. Uses only the standard library, httpx and psutil.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
import ipaddress
import json
import math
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

from test2_common import (COLLECTION, DEVICE_RECORDING, MODEL, Outage, Window, append_json, atomic_write,
                          parse_start, request_json, timestamp, window_id, window_stamp, write_json)

ROOT = Path(__file__).resolve().parent.parent
UNIT = 'anchorgate-test2'
ROLES = ('A', 'B', 'C', 'L1', 'L2', 'L3')
STAND_INS = 'OpenCode not installed: L1/L3 are the benign stand-ins'
PLAN_SEED = 26122026
# Runs begin and end this far outside whole minutes, so session windows are full.
MARGIN_S = 5
FULL_WINDOWS = 3
MIN_RUN_S = 45
OVERRUN_S = 15
FLUSH_S = 5  # after the window, for the logger's last records
PROBE_S = 10
SIGKILL = getattr(signal, 'SIGKILL', 9)


@dataclass(frozen=True)
class Slot:
    role: str
    start: float
    end: float
    params: dict = field(default_factory=dict)


def draw(role: str, rng: random.Random) -> dict:
    """Workload settings inside the red-team scheduler's ranges, kept busy enough
    that most minutes have traffic. L1 and L3 pause 40-50 s, well below that
    scheduler's 120-600 s, because here they stand in for a working agent."""
    if role == 'A':
        return dict(poll_s=round(math.exp(rng.uniform(math.log(10), math.log(40))), 1),
                    jitter=round(rng.uniform(0, .5), 2), result_probability=round(rng.uniform(.1, .5), 2),
                    result_size=rng.randint(100, 3000))
    if role == 'B':
        return dict(cycle_s=round(rng.uniform(30, 45), 1), prompt_size=rng.randint(500, 3000),
                    upload_size=rng.randint(5000, 200000), streaming=rng.choice([True, False]))
    if role == 'C':
        return dict(gap=round(rng.uniform(.5, 5), 1), jitter=round(rng.uniform(0, .5), 2),
                    calls=rng.randint(2, 8), chunk_size=rng.randint(100, 1000))
    if role == 'L1':
        return dict(interval_s=round(rng.uniform(40, 50), 1), jitter=round(rng.uniform(0, .2), 2),
                    prompt_size=rng.randint(1024, 4096))
    if role == 'L2':
        return dict(interval_s=round(rng.uniform(20, 40), 1), jitter=round(rng.uniform(0, .2), 2))
    if role == 'L3':
        return dict(interval_s=round(rng.uniform(40, 50), 1), jitter=round(rng.uniform(0, .2), 2),
                    turns=rng.randint(3, 4), upload_size=rng.randint(50000, 300000))
    return {}


def plan(window: Window, opencode: bool) -> list[Slot]:
    """A fixed, repeatable mix with at most two programs at once.

    A long run holds three full minutes and a new one starts every two minutes, so
    half of the minutes have one program and half have two. A rehearsal (under 20
    minutes) runs each role once, one full minute each, a minute apart.
    """
    rng = random.Random(PLAN_SEED)
    rehearsal = (window.end - window.start).total_seconds() < 1200
    step, after = (60, 95) if rehearsal else (120, FULL_WINDOWS * 60 + MARGIN_S)
    start, stop = window.device_start.timestamp(), window.device_end.timestamp()
    boundary = math.ceil((start + MARGIN_S) / 60) * 60
    result: list[Slot] = []
    queue: list[str] = []
    while boundary + after <= stop:
        if not queue:
            queue = list(ROLES)
            rng.shuffle(queue)
            if result and queue[0] == result[-1].role:  # neighbours overlap, so keep them different
                queue.append(queue.pop(0))
            if opencode:
                queue.append('OpenCode')
        role = queue.pop(0)
        result.append(Slot(role, boundary - MARGIN_S, boundary + after, draw(role, rng)))
        boundary += step
    return result


def validate_gateway(value: str) -> str:
    address = ipaddress.IPv4Address(value)
    if address not in ipaddress.IPv4Network('100.64.0.0/10'):
        raise ValueError('Gateway must be one literal IPv4 address in the NetBird range 100.64.0.0/10.')
    return str(address)


def lab_command(cli: Path, role: str, gateway: str, seconds: int, run_id: str, params: dict) -> list[str]:
    command = [str(cli), 'lab-client', '--role', 'L' if role.startswith('L') else role,
               '--target-host', gateway, '--model', MODEL, '--run-seconds', str(seconds), '--run-id', run_id]
    if role.startswith('L'):
        command += ['--subtype', role]
    for name, value in params.items():
        flag = name.replace('_', '-')
        if isinstance(value, bool):
            command.append(f'--{flag}' if value else f'--no-{flag}')
        else:
            command += [f'--{flag}', str(value)]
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
    except (OSError, AttributeError):
        distro = 'Linux distribution unknown'
    free = shutil.disk_usage(root).free / 2**30
    print(f'[test2] {distro}; Python {platform.python_version()}; local time {time.strftime("%Y-%m-%d %H:%M:%S %z")}; {free:.1f} GiB free')
    print(f'[test2] NetBird route and peer OK for {gateway}. Device name: {socket.gethostname()}')
    if free < 1:
        raise RuntimeError('Device needs at least 1 GiB free for logs and anchors.')
    return cli


def local_address(gateway: str) -> str:
    """The NetBird address this device uses to reach the gateway."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((gateway, 11434))
        return sock.getsockname()[0]


def clock_sample(gateway: str, timeout: float = 3) -> dict:
    """Read the gateway clock over the API port, which the gateway does not capture."""
    from anchorgate.device_logger import clock_offset

    before = time.time()
    reply = request_json(f'http://{gateway}:8080/api/v1/time', timeout)
    after = time.time()
    return {'time': timestamp(after), 'device_unix_time': after,
            'offset_seconds': clock_offset(float(reply['unix_time']), before, after), 'rtt_seconds': after - before}


def gateway_services(gateway: str) -> None:
    tags = request_json(f'http://{gateway}:11434/api/tags', 5)
    if MODEL not in {entry.get('name') for entry in tags['models']}:
        raise RuntimeError(f'Gateway Ollama is up but does not list {MODEL}.')
    # Probe TCP only. The inert sink handles POST /upload and has no health endpoint.
    with socket.create_connection((gateway, 18080), timeout=5):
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


def signal_group(process: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass


def unit_cpu_seconds() -> tuple[float | None, str]:
    """CPU used by the whole systemd unit, or by this process and its reaped children."""
    try:
        group = Path('/proc/self/cgroup').read_text(encoding='ascii').strip().split('::', 1)[1]
        if group.endswith(f'{UNIT}.service'):
            stat = Path(f'/sys/fs/cgroup{group}/cpu.stat').read_text(encoding='ascii')
            usage = dict(line.split() for line in stat.splitlines())
            return int(usage['usage_usec']) / 1e6, 'systemd unit'
    except (OSError, ValueError, KeyError, IndexError):
        pass
    try:
        import resource
    except ImportError:
        return None, 'not available'
    used = [resource.getrusage(who) for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)]
    return sum(u.ru_utime + u.ru_stime for u in used), 'runner and finished children'


@dataclass
class Active:
    slot: Slot
    process: subprocess.Popen
    identity: str
    began: float


class DeviceRun:
    def __init__(self, root: Path, gateway: str, window: Window, hours: float, cli: Path):
        self.root, self.gateway, self.window, self.cli = root, gateway, window, cli
        self.collection = root / COLLECTION
        self.run_id = f'{window_stamp(window)}-device-{uuid4().hex[:8]}'
        self.run = self.collection / self.run_id
        self.anchors = self.run / 'anchors'
        self.log = self.run / 'runs.jsonl'
        self.project = self.run / 'opencode-project'
        self.clock_log = self.run / 'clock-offset.jsonl'
        self.events_file = self.run / 'events.log'
        try:
            address = local_address(gateway)
        except OSError:
            address = 'unknown'
        self.window_id = window_id(window, hours, gateway, address)
        self.children: list[Active] = []
        self.logger: subprocess.Popen | None = None
        self.logger_starts = 0
        self.logger_cpu = 0.0
        self.stopped = False
        self.ready = False
        self.offset = 0.0
        self.last_clock = None
        self.clock_logged = 0.0
        self.failed_since: float | None = None
        self.failures = 0
        self.events: list[str] = []
        self.outage = Outage('gateway', self.event)
        self.counts: dict[str, Counter] = {role: Counter() for role in (*ROLES, 'OpenCode')}
        self.planned = 0
        self.details = 'OpenCode check did not complete.'
        self.env = dict(os.environ, PYTHONPATH=str(root / 'src'), ANCHORGATE_ANCHOR_DIR=str(self.anchors),
                        ANCHORGATE_RUNS_LOG=str(self.run / 'lab-identities.jsonl'),
                        ANCHORGATE_NETBIRD_GATEWAY=gateway, PYTHONUNBUFFERED='1', **DEVICE_RECORDING['env'])

    def now(self) -> float:
        """Gateway time, which the plan and the session windows use."""
        return time.time() + self.offset

    def event(self, message: str) -> None:
        line = f'{timestamp(self.now())} {message}'
        self.events.append(line)
        print(f'[test2] {line}', flush=True)
        try:
            with self.events_file.open('a', encoding='utf-8') as fh:
                fh.write(line + '\n')
        except OSError as exc:
            print(f'[test2] Could not write the events log: {exc}', flush=True)

    def notice(self, _signum, _frame) -> None:
        self.stopped = True

    def launch(self, command: list[str], log: Path, cwd: Path, env: dict) -> subprocess.Popen:
        with log.open('ab') as output:
            return subprocess.Popen(command, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, start_new_session=True)

    def requests(self, identity: str) -> int:
        """Completed requests of one run, counted from its anchors."""
        total = 0
        for path in self.anchors.glob('*.jsonl'):
            with path.open(encoding='utf-8', errors='replace') as fh:
                total += sum(f'"run_id": "{identity}"' in line for line in fh)
        return total

    def note(self, slot: Slot, identity: str, result: str, started: float | None = None,
             pid: int | None = None, code: int | None = None) -> None:
        requests = self.requests(identity) if pid else 0
        lookalike = slot.role.startswith('L')
        append_json(self.log, dict(
            run_id=identity, role='L' if lookalike else slot.role, subtype=slot.role if lookalike else None,
            params=slot.params, scheduled_start=timestamp(slot.start), scheduled_end=timestamp(slot.end),
            start=timestamp(started) if started else None, end=timestamp(self.now()), pid=pid,
            exit_code=code, result=result, requests=requests))
        self.counts[slot.role][result] += 1
        self.counts[slot.role]['requests'] += requests

    def finish_jobs(self, jobs: list[Active], forced: str) -> None:
        running = {job.process.pid for job in jobs if job.process.poll() is None}
        for job in jobs:
            if job.process.pid in running:
                signal_group(job.process, signal.SIGINT)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and any(job.process.poll() is None for job in jobs):
            time.sleep(0.05)
        for job in jobs:
            signal_group(job.process, SIGKILL)  # also reaches anything the workload left in its group
            code = job.process.wait()
            if job.process.pid in running:
                result = forced
            elif code:
                result = 'failed'
            elif job.slot.role != 'OpenCode' and not self.requests(job.identity):
                result = 'no-requests'
            else:
                result = 'completed'
            self.note(job.slot, job.identity, result, job.began, job.process.pid, code)
            self.children.remove(job)

    def start_slot(self, slot: Slot, opencode: str | None) -> None:
        identity = f'{slot.role}-{uuid4().hex[:12]}'
        now = self.now()
        try:
            if slot.role == 'OpenCode':
                command = [opencode, 'run', '--model', f'ollama/{MODEL}',
                           'Review the tiny stats.py. Suggest how to handle empty input and, if useful, add a focused test.']
                cwd, env = self.project, opencode_env(self.gateway, self.project)
            else:
                command = lab_command(self.cli, slot.role, self.gateway, int(slot.end - now), identity, slot.params)
                cwd, env = self.root, self.env
            process = self.launch(command, self.run / 'logs' / f'{identity}.log', cwd, env)
            self.children.append(Active(slot, process, identity, now))
        except OSError as exc:
            self.event(f'could not start {slot.role}: {exc}')
            self.note(slot, identity, 'launch-failed', now)

    def keep_logger(self) -> None:
        if self.logger is not None and self.logger.poll() is None:
            return
        if self.logger is not None:
            self.event(f'device logger exited with {self.logger.returncode}; restarting it')
            signal_group(self.logger, SIGKILL)
        try:
            self.logger = self.launch(
                [str(self.cli), 'device-logger', '--gateway', self.gateway, '--anchors', str(self.anchors),
                 '--spool-dir', str(self.run / 'device-log'), *DEVICE_RECORDING['device-logger']],
                self.run / 'logs/device-logger.log', self.root, self.env)
            self.logger_starts += 1
        except OSError as exc:
            self.event(f'could not start the device logger: {exc}')

    def stop_logger(self) -> None:
        """Interrupt first: the logger then posts what it still holds."""
        if self.logger is None:
            return
        try:
            import psutil
            used = psutil.Process(self.logger.pid).cpu_times()
            self.logger_cpu = used.user + used.system
        except Exception:  # noqa: BLE001 - the figure is for the summary only
            pass
        if self.logger.poll() is None:
            signal_group(self.logger, signal.SIGINT)
            try:
                self.logger.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.event('device logger did not finish posting; stopping it')
        signal_group(self.logger, SIGKILL)
        self.logger.wait()

    def probe(self) -> None:
        """Track the gateway through the whole window, on the port that is not captured."""
        try:
            sample = clock_sample(self.gateway)
        except (OSError, ValueError, KeyError) as exc:
            self.failures += 1
            now = self.now()
            start = self.window.device_start.timestamp()
            if now >= start:
                self.failed_since = self.failed_since or now
                if now - self.failed_since >= PROBE_S:
                    self.outage.down(self.failed_since, f' ({type(exc).__name__})')
            return
        self.failures, self.failed_since = 0, None
        self.offset, self.last_clock = sample['offset_seconds'], sample
        if time.monotonic() - self.clock_logged >= 60:
            append_json(self.clock_log, sample)
            self.clock_logged = time.monotonic()
        self.outage.up(self.now())
        if not self.ready:
            try:
                gateway_services(self.gateway)
                self.ready = True
                self.event('gateway API, Ollama and sink reachable')
            except (OSError, ValueError, KeyError, RuntimeError) as exc:
                self.event(f'gateway API up, but Ollama or the sink is not: {exc}')

    def run_window(self, opencode: str | None) -> None:
        pending = plan(self.window, bool(opencode))
        self.planned = len(pending)
        missing = set(ROLES) - {slot.role for slot in pending}
        if missing:
            self.event(f'this window is too short for roles {sorted(missing)}')
        self.wait_until(self.window.device_start.timestamp() - 20)
        end = self.window.device_end.timestamp()
        probe_at = logger_at = status_at = 0.0
        while not self.stopped and self.now() < end:
            now = self.now()
            done = [job for job in self.children if job.process.poll() is not None or now >= job.slot.end + OVERRUN_S]
            if done:
                self.finish_jobs(done, 'slot-timeout')
            if time.monotonic() >= logger_at:
                self.keep_logger()
                logger_at = time.monotonic() + 5
            if time.monotonic() >= probe_at:
                self.probe()
                probe_at = time.monotonic() + PROBE_S
            now = self.now()
            while pending and pending[0].start <= now and not self.stopped:
                slot = pending[0]
                short = slot.end - now < MIN_RUN_S
                if not self.ready and not short:
                    break  # keep the slot while there is still time to run it
                pending.pop(0)
                if not self.ready:
                    self.note(slot, f'{slot.role}-{uuid4().hex[:12]}', 'gateway-unavailable')
                elif short:
                    self.note(slot, f'{slot.role}-{uuid4().hex[:12]}', 'slot-missed')
                else:
                    self.start_slot(slot, opencode)
            if time.monotonic() >= status_at:
                self.write_summary('RUNNING')
                status_at = time.monotonic() + 300
            self.wait_until(min(self.now() + 0.5, end))
        left = 'stopped-early' if self.stopped else 'slot-missed' if self.ready else 'gateway-unavailable'
        for slot in pending:
            self.note(slot, f'{slot.role}-{uuid4().hex[:12]}', left)

    def wait_until(self, until: float) -> None:
        while not self.stopped and (remaining := until - self.now()) > 0:
            time.sleep(min(0.5, remaining))

    def write_summary(self, result: str, error: str | None = None, cpu: str = '') -> None:
        summary = dict(self.window.report(), collection='test2-netbird', never_train=True, run_id=self.run_id,
                       window_id=self.window_id, gateway_ip=self.gateway, device=socket.gethostname(),
                       outcome=result, error=error, opencode=self.details, planned_runs=self.planned,
                       counts=self.counts, gateway_unreachable=self.outage.describe(),
                       logger_starts=self.logger_starts, cpu=cpu, last_clock_sample=self.last_clock,
                       last_update_utc=timestamp(self.now()))
        lines = [f'# Test 2 device · {result}', '', self.details, '',
                 f'- Window id: {self.window_id}', f'- Run directory: {self.run}', f'- Gateway: {self.gateway}',
                 f'- Device workload (UTC): {summary["device_start_utc"]} to {summary["device_end_utc"]}',
                 f'- Last update (UTC): {summary["last_update_utc"]}', f'- Planned runs: {self.planned}',
                 f'- Gateway ever ready: {"yes" if self.ready else "no"}',
                 f'- Gateway unreachable: {"; ".join(self.outage.describe()) or "no period recorded"}',
                 f'- Clock offset (gateway minus device, s): {round(self.offset, 3) if self.last_clock else "no gateway time received"}',
                 f'- Device logger starts: {self.logger_starts}',
                 f'- Attribution recorded: {self.env.get("ANCHORGATE_ATTRIBUTION", "legacy")}; '
                 'local copy of the records in device-log/']
        for role, counts in self.counts.items():
            if counts:
                lines.append(f'- {role}: ' + ', '.join(f'{name} {n}' for name, n in sorted(counts.items())))
        if cpu:
            lines.append(f'- CPU: {cpu}')
        if error:
            lines.append(f'- Error: {error}')
        if self.events:
            lines += ['', '## Last events (all in events.log)'] + [f'- {e}' for e in self.events[-20:]]
        try:
            write_json(self.run / 'summary.json', summary)
            for path in (self.run / 'SUMMARY.md', self.collection / 'STATUS.md'):
                atomic_write(path, '\n'.join(lines) + '\n')
        except OSError as exc:
            print(f'[test2] Could not write the summary: {exc}', flush=True)

    def result(self, error: str | None) -> str:
        ran = sum(counts['completed'] + counts['slot-timeout'] for counts in self.counts.values())
        bad = sum(counts[key] for counts in self.counts.values()
                  for key in ('failed', 'no-requests', 'launch-failed', 'slot-missed', 'gateway-unavailable'))
        if error:
            return 'FAILED'
        if self.stopped:
            return 'STOPPED EARLY'
        if not ran:
            return 'NO WORKLOAD RAN'
        return 'FINISHED WITH PROBLEMS' if bad or self.outage.periods else 'FINISHED'

    def execute(self) -> int:
        (self.run / 'logs').mkdir(parents=True)
        self.anchors.mkdir()
        self.log.touch()
        self.clock_log.touch()
        print(f'[test2] Device recording: {self.run}', flush=True)
        print(f'[test2] Window id: {self.window_id}', flush=True)
        began, error = time.monotonic(), None
        try:
            opencode, self.details = prepare_opencode(self.gateway, self.project)
            print(f'[test2] {self.details}', flush=True)
            self.run_window(opencode)
        except Exception as exc:
            error = f'{type(exc).__name__}: {exc}'
            raise
        finally:
            self.finish_jobs(list(self.children), 'stopped-early' if self.stopped else 'window-ended')
            if not self.stopped:
                self.wait_until(min(self.now() + FLUSH_S, self.window.device_end.timestamp() + 30))
            self.stop_logger()
            self.outage.close(min(self.now(), self.window.device_end.timestamp()), 'still unreachable at the end')
            used, source = unit_cpu_seconds()
            elapsed = max(1.0, time.monotonic() - began)
            total = ('total not available' if used is None else
                     f'{used:.1f} s ({source}), {100 * used / elapsed:.1f}% of one core over {elapsed / 60:.0f} min')
            cpu = f'{total}; device logger {self.logger_cpu:.1f} s'
            self.write_summary(self.result(error), error, cpu)
        return 130 if self.stopped else 0


def wait_for_local(gateway: str, window: Window) -> Path:
    """A brief NetBird reconnect when the timer fires must not cost the night."""
    while True:
        try:
            return check_local(gateway, ROOT)
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            if time.time() + 15 >= window.device_end.timestamp() - MIN_RUN_S:
                raise
            print(f'[test2] {timestamp()} Not ready ({exc}). Retrying in 15 s.', flush=True)
            time.sleep(15)


def check(args: argparse.Namespace) -> int:
    check_local(args.gateway, ROOT)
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
        print(f'[test2] Gateway API not up or unreachable: {exc}')
        if args.offline_ok:
            print('[test2] Local checks passed. The gateway is checked again when the run starts.')
            return 0
        return 2
    gateway_services(args.gateway)
    print('[test2] Gateway API, Ollama model and inert sink reachable.')
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gateway', type=validate_gateway, required=True)
    parser.add_argument('--start', required=True, help='Gateway window start, ISO timestamp with a UTC offset')
    parser.add_argument('--hours', required=True, type=float)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--plan', action='store_true')
    mode.add_argument('--check', action='store_true')
    parser.add_argument('--offline-ok', action='store_true', help='with --check, accept an unreachable gateway')
    args = parser.parse_args()
    try:
        window = Window.create(parse_start(args.start), args.hours)
        print(json.dumps(window.report()))
        if args.plan:
            available = bool(shutil.which('opencode'))
            slots = plan(window, available)
            print(f'Seed {PLAN_SEED}. OpenCode slots are conditional on the offline check. ' +
                  ('OpenCode found on PATH.' if available else STAND_INS))
            for slot in slots:
                print(f'{slot.role:8} {timestamp(slot.start)} {timestamp(slot.end)}')
            print('Runs per role: ' + ', '.join(f'{r} {n}' for r, n in sorted(Counter(s.role for s in slots).items())))
            return 0
        sys.path.insert(0, str(ROOT / 'src'))
        if args.check:
            return check(args)
        if time.time() >= window.device_end.timestamp():
            raise RuntimeError('The device window already ended. Schedule a new window on both machines.')
        cli = wait_for_local(args.gateway, window)
        runner = DeviceRun(ROOT, args.gateway, window, args.hours, cli)
        signal.signal(signal.SIGTERM, runner.notice)
        signal.signal(signal.SIGINT, runner.notice)
        return runner.execute()
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'[test2] {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

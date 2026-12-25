"""Set, show and cancel the one-time user timer for the nebula Test 2 run.

Everything is a `systemd --user` unit, so no root is needed. The timer fires from
its own unit: the SSH session that installs it can close.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta
import getpass
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from test2_common import COLLECTION, UTC, Window, parse_start

ROOT = Path(__file__).resolve().parent.parent
UNIT = 'anchorgate-test2'
BASE_PATH = ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin']
# The timer fires this long before the window, so the runner is waiting when it opens.
HEAD_START_S = 60


def unit_dir() -> Path:
    return Path.home() / '.config/systemd/user'


def fire_time(start: datetime, now: datetime) -> datetime:
    return max(start - timedelta(seconds=HEAD_START_S), now + timedelta(seconds=10))


def unit_texts(root: Path, gateway: str, start: datetime, hours: float, fire: datetime,
               path: str) -> tuple[str, str]:
    log = root / COLLECTION / 'timer.log'
    command = (f'/bin/sh "{root.as_posix()}/scripts/test2-device.sh" --gateway {gateway} '
               f'--start {start.astimezone().isoformat()} --hours {hours:g}')
    service = f"""[Unit]
Description=AnchorGate Test 2 workloads for the window at {start.isoformat()}

[Service]
Type=exec
WorkingDirectory={root.as_posix()}
Environment="PATH={path}"
Environment=PYTHONUNBUFFERED=1
ExecStart={command}
# Low priority: other work on this machine comes first.
Nice=10
IOSchedulingClass=idle
CPUWeight=20
CPUAccounting=yes
# Only the runner is signalled, so it can end its workloads and flush the logger.
KillMode=mixed
TimeoutStopSec=60
RuntimeMaxSec={int(hours * 3600) + 900}
StandardOutput=append:{log.as_posix()}
StandardError=append:{log.as_posix()}
"""
    timer = f"""[Unit]
Description=One-time start of AnchorGate Test 2

[Timer]
OnCalendar={fire.astimezone(UTC).strftime('%Y-%m-%d %H:%M:%S')} UTC
AccuracySec=1s
Persistent=false
Unit={UNIT}.service

[Install]
WantedBy=timers.target
"""
    return service, timer


def user_env() -> dict:
    """A non-interactive SSH session may not say where the user's systemd listens."""
    env = dict(os.environ)
    if 'XDG_RUNTIME_DIR' not in env and hasattr(os, 'getuid'):
        env['XDG_RUNTIME_DIR'] = f'/run/user/{os.getuid()}'
    return env


def systemctl(*args: str, check: bool = True) -> str:
    result = subprocess.run(['systemctl', '--user', *args], capture_output=True, text=True, timeout=30,
                            env=user_env())
    if check and result.returncode:
        raise RuntimeError(f'systemctl --user {" ".join(args)} failed: {result.stderr.strip()}')
    return result.stdout.strip()


def state(unit: str, prop: str) -> str:
    return systemctl('show', unit, '-p', prop, '--value', check=False)


def scheduled() -> str:
    try:
        text = (unit_dir() / f'{UNIT}.timer').read_text(encoding='utf-8')
    except OSError:
        return 'unknown time'
    found = re.search(r'^OnCalendar=(.+)$', text, re.M)
    return found.group(1) if found else 'unknown time'


def install(args: argparse.Namespace, root: Path = ROOT, now: datetime | None = None) -> int:
    now = now or datetime.now(UTC)
    start = parse_start(args.start)
    Window.create(start, args.hours)
    if start <= now + timedelta(seconds=HEAD_START_S):
        raise ValueError(f'The start {start.astimezone().isoformat()} is in the past or less than a minute away.')
    if state(f'{UNIT}.service', 'ActiveState') in ('active', 'activating', 'deactivating'):
        raise RuntimeError(f'A Test 2 run is in progress. Stop it first: sh scripts/test2-schedule.sh cancel')
    if state(f'{UNIT}.timer', 'SubState') == 'waiting':
        print(f'WARNING: a timer already exists for {scheduled()}.')
        if not args.replace:
            raise RuntimeError('Nothing changed. Add --replace to overwrite it.')
    check = subprocess.run([sys.executable, str(root / 'scripts/test2_device.py'), '--check', '--offline-ok',
                            '--gateway', args.gateway, '--start', args.start, '--hours', str(args.hours)],
                           cwd=root)
    if check.returncode:
        raise RuntimeError('The device check failed, so no timer was set.')
    linger = subprocess.run(['loginctl', 'show-user', getpass.getuser(), '-p', 'Linger', '--value'],
                            capture_output=True, text=True, timeout=30).stdout.strip()
    if linger != 'yes':
        raise RuntimeError('Lingering is off, so the timer would not fire after logout. It needs, once: '
                           f'sudo loginctl enable-linger {getpass.getuser()}')
    extra = [str(Path(found).parent) for name in ('ip', 'netbird', 'opencode') if (found := shutil.which(name))]
    path = ':'.join(dict.fromkeys(BASE_PATH + extra))
    fire = fire_time(start, now)
    service, timer = unit_texts(root, args.gateway, start, args.hours, fire, path)
    (root / COLLECTION).mkdir(parents=True, exist_ok=True)
    unit_dir().mkdir(parents=True, exist_ok=True)
    for suffix, text in (('service', service), ('timer', timer)):
        (unit_dir() / f'{UNIT}.{suffix}').write_text(text, encoding='utf-8', newline='\n')
    systemctl('daemon-reload')
    systemctl('enable', f'{UNIT}.timer')
    systemctl('restart', f'{UNIT}.timer')
    if state(f'{UNIT}.timer', 'SubState') != 'waiting':
        raise RuntimeError('The timer is not waiting after install. Check: systemctl --user status anchorgate-test2.timer')
    print(f'TIMER SET. It fires at {fire.astimezone().isoformat()} (device local time).')
    print(f'Window: {start.astimezone().isoformat()} for {args.hours:g} h. You can close this session.')
    print(systemctl('list-timers', f'{UNIT}.timer', '--no-pager', check=False))
    return 0


def show() -> int:
    print(systemctl('list-timers', f'{UNIT}.timer', '--all', '--no-pager', check=False))
    print(f'timer: {state(f"{UNIT}.timer", "SubState") or "not installed"}; '
          f'service: {state(f"{UNIT}.service", "ActiveState") or "not installed"}; scheduled: {scheduled()}')
    return 0


def cancel() -> int:
    systemctl('disable', '--now', f'{UNIT}.timer', check=False)
    systemctl('stop', f'{UNIT}.service', check=False)
    for suffix in ('service', 'timer'):
        (unit_dir() / f'{UNIT}.{suffix}').unlink(missing_ok=True)
    systemctl('daemon-reload')
    print('Timer and unit files removed. Recordings are kept.')
    return 0


def logs(root: Path = ROOT) -> int:
    for name, count in (('STATUS.md', 60), ('timer.log', 40)):
        path = root / COLLECTION / name
        print(f'--- {path}')
        if path.is_file():
            print('\n'.join(path.read_text(encoding='utf-8', errors='replace').splitlines()[-count:]))
        else:
            print('(not written yet)')
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    add = sub.add_parser('install', help='set the one-time timer')
    add.add_argument('--gateway', required=True)
    add.add_argument('--start', required=True, help='gateway window start, ISO with offset')
    add.add_argument('--hours', required=True, type=float)
    add.add_argument('--replace', action='store_true', help='overwrite a waiting timer')
    for name in ('show', 'list', 'cancel', 'logs'):
        sub.add_parser(name)
    args = parser.parse_args(argv)
    try:
        if args.command == 'logs':
            return logs()
        if sys.platform != 'linux':
            raise RuntimeError('This runs on the Linux device.')
        if args.command == 'install':
            return install(args)
        return cancel() if args.command == 'cancel' else show()
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'[test2] {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

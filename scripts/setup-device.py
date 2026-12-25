"""Resume installation from the main ref in a local teammate kit."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tomllib


def checkout(kit: Path) -> Path:
    bundle = kit / 'p5-demo.bundle'
    if not bundle.is_file():
        raise SystemExit('FAIL: put p5-demo.bundle beside the setup script.')
    target = kit / 'AnchorGate-device'
    target.mkdir(exist_ok=True)

    def git(*args: str, check: bool = True) -> str:
        return subprocess.run(['git', *args], cwd=target, check=check,
                              stdout=subprocess.PIPE, text=True).stdout.strip()

    if not (target / '.git' / 'HEAD').is_file():
        git('init')
    ref = git('bundle', 'list-heads', str(bundle), 'refs/heads/main')
    if not ref:
        raise SystemExit('FAIL: kit bundle has no main branch.')
    desired = ref.split()[0]
    current = git('rev-parse', '--verify', '--quiet', 'HEAD', check=False)
    if git('status', '--porcelain', '--untracked-files=no'):
        raise SystemExit('FAIL: AnchorGate-device has local edits. Save them and restore a clean checkout before retrying.')
    if current != desired:
        git('fetch', '--no-tags', str(bundle), 'refs/heads/main')
        if current and subprocess.run(['git', 'merge-base', '--is-ancestor', current, desired], cwd=target).returncode:
            raise SystemExit('FAIL: AnchorGate-device has commits outside the bundle. Preserve this folder and use a new kit folder.')
        # Refuse collisions with untracked files, even ignored ones.
        git('checkout', '--no-overwrite-ignore', '--detach', desired)
    return target


def probe(*args: str | Path) -> bool:
    try:
        return subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except OSError:
        return False


def install(target: Path) -> None:
    env = target / '.venv'
    python = env / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    cli = python.with_name('anchorgate.exe' if os.name == 'nt' else 'anchorgate')
    valid_env = ('import sys, pathlib; assert sys.version_info[:3] == (3,13,9); '
                 'assert pathlib.Path(sys.prefix) == pathlib.Path(sys.argv[1])')
    if not probe(python, '-I', '-c', valid_env, env) or not probe(python, '-I', '-m', 'pip', '--version'):
        subprocess.run([sys.executable, '-I', '-m', 'venv', env], check=True)
        if not probe(python, '-I', '-c', valid_env, env):
            raise SystemExit('FAIL: could not repair the Python 3.13.9 virtual environment.')
    with (target / 'pyproject.toml').open('rb') as fh:
        deps = tomllib.load(fh)['project']['optional-dependencies']['device']
    pip = [python, '-I', '-m', 'pip', 'install', '--retries', '10', '--timeout', '60']
    # Check installed versions offline, including transitive dependencies.
    if not probe(*pip, '--dry-run', '--no-index', *deps):
        subprocess.run([*pip, *deps], check=True)
    elif not probe(python, '-I', '-c', 'import httpx, psutil'):
        subprocess.run([*pip, '--force-reinstall', *deps], check=True)
    check_package = ('import anchorgate, pathlib, sys; '
                     'assert pathlib.Path(anchorgate.__file__).resolve().parent == pathlib.Path(sys.argv[1])')
    if not cli.is_file() or not probe(python, '-I', '-c', check_package, target/'src'/'anchorgate'):
        subprocess.run([*pip, '--no-deps', '-e', target], check=True)


if __name__ == '__main__':
    if sys.version_info[:3] != (3, 13, 9):
        raise SystemExit('FAIL: install Python 3.13.9 from python.org.')
    try:
        install(checkout(Path(__file__).resolve().parent))
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f'FAIL: {exc}. Correct the error above and rerun setup to resume.') from exc
    print('OK: setup complete. Run the device check with Wi-Fi off.')

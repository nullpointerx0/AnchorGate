"""Offline package and OpenCode checks for both device platforms."""
from __future__ import annotations

import re
import shutil
import subprocess
import sys


def check_opencode(required: bool) -> None:
    exe = shutil.which('opencode')
    if not exe:
        if required:
            raise SystemExit('FAIL: install OpenCode 1.19.5 or newer.')
        return
    try:
        result = subprocess.run([exe, '--version'], check=True, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit('FAIL: OpenCode could not start. Check opencode --version (need 1.19.5 or newer).') from exc
    version = (result.stdout.strip() or result.stderr.strip())
    match = re.fullmatch(r'(?:opencode\s+)?v?(\d+)\.(\d+)\.(\d+)(?:\+[\w.-]+)?', version, re.I)
    if not match:
        raise SystemExit('FAIL: cannot parse opencode --version. Install a stable OpenCode release (1.19.5 or newer).')
    if tuple(map(int, match.groups())) < (1, 19, 5):
        raise SystemExit(f'FAIL: OpenCode {version} is too old. Upgrade to 1.19.5 or newer to avoid SQLite errors.')
    print(f'OK OpenCode {version}')


if __name__ == '__main__':
    if sys.version_info[:3] != (3,13,9):
        raise SystemExit('FAIL: Python 3.13.9 is required')
    import anchorgate.device_logger  # noqa: F401
    import anchorgate.lab.clients  # noqa: F401
    import httpx  # noqa: F401
    import psutil  # noqa: F401
    print('OK Python 3.13.9 and device package')
    check_opencode('--require-opencode' in sys.argv)

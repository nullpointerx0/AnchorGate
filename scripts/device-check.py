"""Offline imports used on both device platforms."""
import sys
if sys.version_info[:3] != (3,13,9):
    raise SystemExit('FAIL: Python 3.13.9 is required')
import anchorgate  # noqa: F401
import httpx  # noqa: F401
import psutil  # noqa: F401
import anchorgate.device_logger  # noqa: F401
import anchorgate.lab.clients  # noqa: F401
print('OK Python 3.13.9 and device package')

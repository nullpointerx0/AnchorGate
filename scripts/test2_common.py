"""Time windows, reporting and direct HTTP for the Test 2 scripts."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import re
import tempfile
from urllib.request import ProxyHandler, Request, build_opener

UTC = timezone.utc
MODEL = 'qwen3:4b'
COLLECTION = Path('data/collection/test2-netbird')
ISO = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d{1,6})?)?(?:Z|[+-]\d\d:\d\d)')


def timestamp(epoch: float | None = None) -> str:
    time = datetime.now(UTC) if epoch is None else datetime.fromtimestamp(epoch, UTC)
    return time.isoformat(timespec='seconds')


def parse_start(value: str, now: datetime | None = None, *, local_time: bool = False) -> datetime:
    if ISO.fullmatch(value):
        return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(UTC)
    if local_time and re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', value):
        zone = now.tzinfo if now is not None else None
        now = now or datetime.now().astimezone()
        hour, minute = map(int, value.split(':'))
        wall = now.replace(hour=hour, minute=minute, second=0, microsecond=0, tzinfo=None)
        return local_occurrence(wall, now, zone)
    raise ValueError('Use a full ISO time with offset (e.g. 2026-12-26T23:30:00+05:30)'
                     + (' or a local HH:mm' if local_time else ''))


def local_occurrence(wall: datetime, now: datetime, zone=None) -> datetime:
    """Use the machine's local rules separately for each day if no zone is injected."""
    local = wall.replace(tzinfo=zone) if zone else wall.astimezone()
    if local.astimezone(UTC) <= now.astimezone(UTC):
        wall += timedelta(days=1)
        local = wall.replace(tzinfo=zone) if zone else wall.astimezone()
    if local.astimezone(UTC).astimezone(zone).replace(tzinfo=None) != wall:
        raise ValueError('Local start falls in a clock change. Use an ISO time with explicit offset.')
    return local.astimezone(UTC)


@dataclass(frozen=True)
class Window:
    start: datetime
    end: datetime
    device_start: datetime
    device_end: datetime

    @classmethod
    def create(cls, start: datetime, hours: float) -> Window:
        if not math.isfinite(hours) or not 0.15 <= hours <= 24:
            raise ValueError('Hours must be between 0.15 and 24.')
        duration = timedelta(hours=hours)
        lead, tail = (30, 20) if duration < timedelta(minutes=20) else (240, 180)
        return cls(start, start + duration, start + timedelta(seconds=lead),
                   start + duration - timedelta(seconds=tail))

    def report(self) -> dict:
        return {f'{key}_utc': value.isoformat() for key, value in vars(self).items()}


def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, prefix=f'.{path.name}.',
                                     encoding='utf-8', newline='\n', delete=False) as file:
        file.write(content)
    try:
        os.replace(file.name, path)
    finally:
        Path(file.name).unlink(missing_ok=True)


def write_json(path: Path, value: dict) -> None:
    atomic_write(path, json.dumps(value, indent=2) + '\n')


def append_json(path: Path, value: dict) -> None:
    with path.open('a', encoding='utf-8') as log:
        log.write(json.dumps(value) + '\n')


_DIRECT_HTTP = build_opener(ProxyHandler({}))


def request_json(url: str, timeout: float, body: dict | None = None):
    request = Request(url, json.dumps(body).encode() if body is not None else None,
                      {'Content-Type': 'application/json'})
    with _DIRECT_HTTP.open(request, timeout=timeout) as response:
        return json.load(response)

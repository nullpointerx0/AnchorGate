"""Time windows, recording settings, reachability events and direct HTTP for Test 2.

Both machines import this file, so it uses the standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time
from urllib.request import ProxyHandler, Request, build_opener

UTC = timezone.utc
MODEL = 'qwen3:4b'
COLLECTION = Path('data/collection/test2-netbird')
ISO = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d{1,6})?)?(?:Z|[+-]\d\d:\d\d)')

# Recording settings: the one place per side that changes what is recorded.
# Laptop: 'env' reaches every gateway job; 'proclog' and 'serve' add command flags.
# "both" records what the legacy and the lifetime sampler see; the night is scored under each.
LAPTOP_RECORDING: dict = {'env': {'ANCHORGATE_ATTRIBUTION': 'both'}, 'proclog': [], 'serve': []}
# Nebula: 'env' reaches the logger and workloads; 'device-logger' adds command flags.
# In "both" mode the legacy sampler runs and posts every --interval seconds, and the
# demo model was recorded at 1 s. The 25 ms poll is the lifetime sampler's default.
DEVICE_RECORDING: dict = {'env': {'ANCHORGATE_ATTRIBUTION': 'both'},
                          'device-logger': ['--poll-interval', '0.025', '--interval', '1']}


def timestamp(epoch: float | None = None) -> str:
    time_ = datetime.now(UTC) if epoch is None else datetime.fromtimestamp(epoch, UTC)
    return time_.isoformat(timespec='seconds')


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
        # The gateway needs up to about a minute to start; the tail collects late device reports.
        lead, tail = (90, 20) if duration < timedelta(minutes=20) else (240, 180)
        return cls(start, start + duration, start + timedelta(seconds=lead),
                   start + duration - timedelta(seconds=tail))

    def report(self) -> dict:
        return {f'{key}_utc': value.isoformat() for key, value in vars(self).items()}


def window_stamp(window: Window) -> str:
    return window.start.strftime('%Y%m%dT%H%M%SZ')


def window_id(window: Window, hours: float, gateway: str, peer: str) -> str:
    """The same value on both machines for the same scheduled run."""
    return f'{window_stamp(window)}_{hours:g}h_{gateway}_{peer}'


class Outage:
    """Turn reachable and unreachable samples into "unreachable from X to Y" events."""

    def __init__(self, what: str, emit) -> None:
        self.what, self.emit = what, emit
        self.since: float | None = None
        self.periods: list[tuple[float, float]] = []

    def down(self, since: float, detail: str = '') -> None:
        if self.since is None:
            self.since = since
            self.emit(f'{self.what} unreachable from {timestamp(since)}{detail}')

    def up(self, at: float, detail: str = '') -> None:
        if self.since is not None:
            self.periods.append((self.since, at))
            self.emit(f'{self.what} unreachable from {timestamp(self.since)} to {timestamp(at)}{detail}')
            self.since = None

    def close(self, at: float, note: str) -> None:
        self.up(max(at, self.since or at), f' ({note})')

    def describe(self) -> list[str]:
        done = [f'{timestamp(a)} to {timestamp(b)}' for a, b in self.periods]
        return done + ([f'{timestamp(self.since)} until now'] if self.since is not None else [])


def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, prefix=f'.{path.name}.',
                                     encoding='utf-8', newline='\n', delete=False) as file:
        file.write(content)
    try:
        for attempt in range(10):
            try:
                os.replace(file.name, path)
                return
            except PermissionError:
                # Windows refuses the swap while a file viewer has the target open.
                if attempt == 9:
                    raise
                time.sleep(0.3)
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

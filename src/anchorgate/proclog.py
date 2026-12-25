"""Host TCP ownership observation, using connection metadata."""
from __future__ import annotations

import json
import math
import os
import platform
import threading
import time
from pathlib import Path

from anchorgate.tcp_observation import ConnectionHistory, TcpSnapshots, is_named, process_name


DEFAULT_PROCESSES = "codex,codex.exe,opencode,opencode.exe,claude,claude.exe,node.exe,python.exe,ollama.exe,ollama app.exe"


def configured_ports() -> set[int]:
    from anchorgate.config import Settings
    ports = {11434, 18080}
    for endpoint in Settings().ai_endpoints:
        try:
            ports.add(int(endpoint.rsplit(":", 1)[1]))
        except (IndexError, ValueError):
            continue
    return ports


# The samplers of a "both" recording append to the same hourly file.
_APPEND_LOCK = threading.Lock()
# How often the legacy sampler sleeps: the cadence the demo model was recorded with.
LEGACY_INTERVAL = 0.25


def _append(out: Path, now: float, rows: list[dict], tag: str | None = None) -> None:
    if rows:
        if tag:
            rows = [dict(row, observer=tag) for row in rows]
        out.mkdir(parents=True, exist_ok=True)
        with _APPEND_LOCK:
            with (out / (time.strftime("%Y%m%dT%H", time.gmtime(now)) + ".jsonl")).open("a", encoding="utf-8") as fh:
                for row in rows:
                    fh.write(json.dumps(row) + "\n")


class Poller:
    DEFAULT_DELAYS = (0.05, 0.1)

    def __init__(self, interval: float | None = None, *, system: str | None = None,
                 native_delays: tuple[float, float] = DEFAULT_DELAYS, tag: str | None = None) -> None:
        if interval is not None and (not math.isfinite(interval) or interval <= 0):
            raise ValueError("interval must be finite and positive")
        self.interval = interval
        self.tag = tag
        self.native_delays = native_delays
        self.hot_until = 0.0
        self.ports = configured_ports()
        self.names = {name.strip().casefold() for name in
                      os.environ.get("ANCHORGATE_PROCLOG_PROCESSES", DEFAULT_PROCESSES).split(",")}
        self.snapshots = TcpSnapshots(system or platform.system())
        self.history = ConnectionHistory()
        self.snapshot_seconds = 0.0

    @property
    def backend(self) -> str:
        return self.snapshots.backend

    def delay(self) -> float:
        if self.interval is not None:
            return self.interval
        active, idle = self.native_delays if self.backend == "GetExtendedTcpTable" else self.DEFAULT_DELAYS
        return active if time.monotonic() < self.hot_until else idle

    def poll(self, out: Path) -> None:
        now = time.time()
        started = time.perf_counter()
        connections = self.snapshots.connections(self.ports | {443})
        self.snapshot_seconds = time.perf_counter() - started
        now = (now + time.time()) / 2
        rows = []
        for c in connections:
            if not c.pid or not c.laddr or not c.raddr or c.status in ("TIME_WAIT", "LISTEN", "CLOSE"):
                continue
            local, remote = c.laddr, c.raddr
            endpoint = local.port in self.ports or remote.port in self.ports
            if not endpoint and remote.port != 443:
                continue
            key = (c.pid, local.ip, local.port, remote.ip, remote.port)
            previous = self.history.active.get(key)
            name = previous["process_name"] if previous else process_name(c.pid)
            if not is_named(c.pid, name) or (not endpoint and name.casefold() not in self.names):
                continue
            if remote.port in self.ports:
                self.hot_until = time.monotonic() + 1
            rows.append(dict(ts=now, pid=c.pid, process_name=name, laddr=local.ip, lport=local.port,
                             raddr=remote.ip, rport=remote.port, status=c.status))
        _append(out, now, self.history.update(rows), self.tag)

    def flush(self, out: Path) -> None:
        _append(out, time.time(), self.history.update([]), self.tag)


def _legacy_loop(path: Path, interval: float, tag: str | None = None) -> None:
    from anchorgate import legacy_attribution

    previous: set[tuple] = set()
    while True:
        previous = legacy_attribution.poll(path, previous, tag, _APPEND_LOCK)
        time.sleep(interval)


def run(out: str, interval: float | None = None, attribution: str = "legacy") -> None:
    """Record owners as ``attribution`` reads them; "both" runs both samplers side by side.

    ``interval`` sets the legacy sleep in legacy mode and the lifetime sleep in
    the other two. The legacy sampler of a "both" recording keeps its own.
    """
    from anchorgate.config import join_mode

    join_mode(attribution)
    if interval is not None and (not math.isfinite(interval) or interval <= 0):
        raise ValueError("interval must be positive")
    path = Path(out)
    print(f"[proclog] attribution={attribution}", flush=True)
    if attribution == "legacy":
        try:
            _legacy_loop(path, LEGACY_INTERVAL if interval is None else interval)
        except KeyboardInterrupt:
            print("[proclog] stopped")
        return
    poller = Poller(interval, tag="lifetime" if attribution == "both" else None)
    failures: list[BaseException] = []

    def legacy_sampler() -> None:
        try:
            _legacy_loop(path, LEGACY_INTERVAL, "legacy")
        except BaseException as exc:  # reported by the main loop: a silent loss of one stream is worse
            failures.append(exc)

    if attribution == "both":
        threading.Thread(target=legacy_sampler, name="proclog-legacy", daemon=True).start()
    try:
        while True:
            if failures:
                raise RuntimeError("the legacy sampler stopped") from failures[0]
            poller.poll(path)
            time.sleep(poller.delay())
    except KeyboardInterrupt:
        print("[proclog] stopped")
    finally:
        poller.flush(path)

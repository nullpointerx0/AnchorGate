"""Windows process connection observation; records metadata only."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
import psutil


DEFAULT_PROCESSES = "codex,codex.exe,opencode,opencode.exe,claude,claude.exe,node.exe,python.exe,ollama.exe,ollama app.exe"


def allowed(lport: int, rport: int, name: str) -> bool:
    from anchorgate.config import Settings
    ports = {11434, 18080}
    for endpoint in Settings().ai_endpoints:
        try:
            ports.add(int(endpoint.rsplit(":", 1)[1]))
        except (IndexError, ValueError):
            continue
    names = {n.strip().casefold() for n in os.environ.get("ANCHORGATE_PROCLOG_PROCESSES", DEFAULT_PROCESSES).split(",") if n.strip()}
    return lport in ports or rport in ports or (rport == 443 and name.casefold() in names)


def poll(out: Path, previous: set[tuple]) -> set[tuple]:
    now = time.time()
    current = set()
    rows = []
    for c in psutil.net_connections(kind="tcp"):
        if not c.laddr or not c.raddr:
            continue
        key = (c.pid, c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port, c.status)
        current.add(key)
        if key in previous:
            continue
        try:
            name = psutil.Process(c.pid).name() if c.pid is not None else ""
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            name = ""
        if not allowed(c.laddr.port, c.raddr.port, name):
            continue
        rows.append(dict(ts=now, pid=c.pid, process_name=name, laddr=c.laddr.ip, lport=c.laddr.port,
                         raddr=c.raddr.ip, rport=c.raddr.port, status=c.status))
    if rows:
        out.mkdir(parents=True, exist_ok=True)
        with (out / (time.strftime("%Y%m%dT%H", time.gmtime(now)) + ".jsonl")).open("a", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")
    return current


def run(out: str, interval: float = 0.25) -> None:
    if interval <= 0:
        raise ValueError("interval must be positive")
    previous: set[tuple] = set()
    try:
        while True:
            previous = poll(Path(out), previous)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("[proclog] stopped")

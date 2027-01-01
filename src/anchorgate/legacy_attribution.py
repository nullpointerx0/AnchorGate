"""Process attribution as it was at commit 5b45eed, which trained and demonstrated the model.

``ANCHORGATE_ATTRIBUTION=legacy`` (the default) uses these functions. The join and
the two samplers are copied from that commit and must stay verdict-identical to
it, including choices a newer design would make differently: do not improve them
here. ``tests/test_attribution_modes.py`` compares them with the commit. The only
addition is ``poll``'s optional ``tag`` and ``lock``, used when both samplers run.
"""
from __future__ import annotations

import contextlib
import getpass
import ipaddress
import json
import os
import re
import time
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING

import psutil

from anchorgate.config import device_target, extra_device_gateways
from anchorgate.proclog import DEFAULT_PROCESSES

if TYPE_CHECKING:  # the device logger runs where pandas is not installed
    import pandas as pd

def attribute_flows(flows: pd.DataFrame, anchors: pd.DataFrame, records: list[dict]) -> pd.DataFrame:
    """Choose the latest matching local process observation; ignore anchors.

    A bounded history helps with keep-alive connections while limiting stale
    matches when a client port is reused.
    """
    out = flows.copy()
    rows = []
    for flow in flows.to_dict('records'):
        matches = [r for r in records if r.get('lport') not in (11434, 18080)
                   and r.get('lport') == flow['client_port'] and r.get('rport') == flow['server_port']
                   and flow['start_ts'] - 3600 <= r.get('ts', 0) <= flow['start_ts'] + 2
                   and r.get('raddr') == flow['server_ip']]
        match = max(matches, key=lambda r: r['ts'], default={})
        rows.append((int(match.get('pid') or 0), match.get('process_name') or 'unknown', '', '', 0))
    for i, name in enumerate(('pid', 'process_name', 'anchor_label', 'anchor_actor', 'n_anchors')):
        out[name] = [row[i] for row in rows]
    return out


def attribute_device_packets(packets: pd.DataFrame, records: list[dict], devices: list[dict], gateway_id: str) -> pd.DataFrame:
    """Attribute each packet using corrected device observations and the latest tuple match.

    The join uses client IP and port plus remote IP and port, with timestamps
    already corrected to gateway time. Packet-level lookup helps distinguish
    port reuse; local packets retain host-process attribution.
    """
    out = packets.copy()
    index = {}
    device_by_ip = {}
    for device in devices:
        device_by_ip.setdefault(device['ip'], set()).add(device['device_id'])
    for record in records:
        key = (record['laddr'], int(record['lport']), record['raddr'], int(record['rport']))
        index.setdefault(key, []).append(record)
    timestamps = {}
    for key, values in index.items():
        values.sort(key=lambda value: value['ts'])
        timestamps[key] = [value['ts'] for value in values]
    identities = []
    for row in out.itertuples(index=False):
        ids = device_by_ip.get(row.client_ip, set())
        if not ids:
            identities.append((gateway_id, row.pid, row.process_name))
            continue
        key = (row.client_ip, int(row.client_port), row.server_ip, int(row.server_port))
        values = index.get(key, [])
        # Prefer the latest eligible observation so an older owner does not
        # win when the same connection tuple is reused.
        i = bisect_right(timestamps.get(key, []), row.ts + 2) - 1
        match = values[i] if i >= 0 and values[i]['ts'] >= row.ts - 3600 else None
        if match and match['device_id'] in ids:
            identities.append((match['device_id'], match['pid'], match['process_name']))
        else:
            identities.append((next(iter(ids)) if len(ids) == 1 else 'unknown-device', 0, 'unknown'))
    out['device_id'] = [r[0] for r in identities]
    out['pid'] = [r[1] for r in identities]
    out['process_name'] = [r[2] for r in identities]
    return out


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


def poll(out: Path, previous: set[tuple], tag: str | None = None,
         lock: contextlib.AbstractContextManager | None = None) -> set[tuple]:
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
        if tag:
            rows = [dict(row, observer=tag) for row in rows]
        out.mkdir(parents=True, exist_ok=True)
        with lock or contextlib.nullcontext():
            with (out / (time.strftime("%Y%m%dT%H", time.gmtime(now)) + ".jsonl")).open("a", encoding="utf-8") as fh:
                for row in rows:
                    fh.write(json.dumps(row) + "\n")
    return current


def _connections(system: str):
    """Inspect accessible current-user allow-listed processes on macOS without sudo.

    Access-denied or exited processes can be missed.
    """
    if system != 'Darwin':
        for connection in psutil.net_connections(kind='tcp'):
            if connection.pid is None:
                continue
            try:
                yield connection, psutil.Process(connection.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return
    user = getpass.getuser()
    allowed = {x.strip().casefold() for x in os.environ.get('ANCHORGATE_PROCLOG_PROCESSES', DEFAULT_PROCESSES+',python,python3,node,opencode').split(',')}
    for proc in psutil.process_iter(['pid','name','username']):
        try:
            name = str(proc.info.get('name') or '').casefold()
            python_allowed = bool({'python', 'python3', 'python.exe'} & allowed)
            versioned_python = python_allowed and re.fullmatch(r'python(?:3(?:\.\d+)?)?(?:\.exe)?', name)
            if proc.info.get('username') != user or (name not in allowed and not versioned_python):
                continue
            for connection in proc.net_connections(kind='tcp'):
                yield SimpleNamespace(pid=proc.info['pid'], laddr=connection.laddr, raddr=connection.raddr), proc.info['name']
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue


def batches(gateway: str, now: float, connections) -> dict[str, list[dict]]:
    """Keep the configured gateway connections as sampled by the legacy logger."""
    target = str(ipaddress.ip_address(gateway)); by_ip = defaultdict(list)
    extras = extra_device_gateways()
    for connection, name in connections:
        if not connection.laddr or not connection.raddr or not connection.pid or not name:
            continue
        try:
            local = str(ipaddress.ip_address(connection.laddr.ip))
            remote = str(ipaddress.ip_address(connection.raddr.ip))
        except ValueError:
            continue
        if not device_target(remote, connection.raddr.port, target, extras):
            continue
        by_ip[local].append(dict(ts=now,pid=connection.pid,process_name=name,laddr=local,
                                 lport=connection.laddr.port,raddr=remote,rport=connection.raddr.port))
    return dict(by_ip)

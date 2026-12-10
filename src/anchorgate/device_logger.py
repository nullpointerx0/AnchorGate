"""Send device connection ownership to the gateway before session building.

The logger sends filtered connection metadata and, when configured, expected
run markers, not message content. The gateway joins observations to packets.
"""
from __future__ import annotations
import getpass
import ipaddress
import os
import platform
import re
import socket
import time
import json
from pathlib import Path
from collections import defaultdict
from types import SimpleNamespace
import httpx
import psutil

from anchorgate.proclog import DEFAULT_PROCESSES

PORTS = {11434, 18080}


def clock_offset(server_time: float, sent: float, received: float) -> float:
    """Gateway clock minus device clock, estimated at the RTT midpoint."""
    return server_time - (sent + received) / 2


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
    """Keep only connections directed to the configured gateway's two demo ports."""
    target = str(ipaddress.ip_address(gateway)); by_ip = defaultdict(list)
    for connection, name in connections:
        if not connection.laddr or not connection.raddr or not connection.pid or not name:
            continue
        try:
            local = str(ipaddress.ip_address(connection.laddr.ip))
            remote = str(ipaddress.ip_address(connection.raddr.ip))
        except ValueError:
            continue
        if remote != target or connection.raddr.port not in PORTS:
            continue
        by_ip[local].append(dict(ts=now,pid=connection.pid,process_name=name,laddr=local,
                                 lport=connection.laddr.port,raddr=remote,rport=connection.raddr.port))
    return dict(by_ip)


def source_ip(gateway: str) -> str:
    address = ipaddress.ip_address(gateway)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.connect((str(address),11434))
        return sock.getsockname()[0]


def demo_runs(anchor_dir: str, device: str, now: float) -> list[dict]:
    """Send run-window metadata only; anchors never affect detection or features."""
    runs = {}
    for path in Path(anchor_dir).glob('*.jsonl'):
        try:
            with path.open(encoding='utf-8') as fh:
                for line in fh:
                    try:
                        row=json.loads(line)
                        actor=str(row.get('actor','')); role=actor.removeprefix('lab-')
                        if row.get('device_id')!=device or role not in ('A','B','C','L') or not row.get('pid') or not row.get('run_id'):
                            continue
                        key=(str(row['run_id']),int(row['pid']),role)
                        start,end=float(row['ts_start']),float(row['ts_end'])
                        if key not in runs: runs[key]=[start,end]
                        else: runs[key]=[min(runs[key][0],start),max(runs[key][1],end)]
                    except (ValueError,TypeError,KeyError):
                        continue
        except OSError:
            continue
    result=[]
    for (run_id,pid,role),(start,end) in runs.items():
        try:
            proc=psutil.Process(pid)
            if proc.is_running() and proc.create_time() <= start:
                start=proc.create_time(); end=max(end,now)
        except (psutil.NoSuchProcess,psutil.AccessDenied):
            pass
        result.append(dict(run_id=run_id,pid=pid,role=role,start=start,end=end))
    return result


def run(gateway: str, api_port: int = 8080, interval: float = 1.0, anchors_dir: str | None = None) -> None:
    """Periodically send filtered owners and estimate clock offset for the join."""
    ip = ipaddress.ip_address(gateway)
    if interval <= 0: raise ValueError('interval must be positive')
    endpoint = f'http://[{ip}]:{api_port}' if ip.version == 6 else f'http://{ip}:{api_port}'
    device = socket.gethostname(); system = platform.system(); offset = None; last_sync = 0.0
    with httpx.Client(timeout=5.0,trust_env=False) as client:
        while True:
            try:
                if offset is None or time.monotonic() - last_sync >= 60:
                    # The request midpoint estimates clock offset; asymmetric
                    # network delays can still introduce error.
                    before = time.time(); response = client.get(endpoint+'/api/v1/time'); after = time.time()
                    response.raise_for_status(); offset = clock_offset(float(response.json()['unix_time']), before, after)
                    last_sync = time.monotonic()
                now=time.time()
                observed = batches(str(ip),now,_connections(system))
                if not observed: observed = {source_ip(str(ip)): []}
                runs = demo_runs(anchors_dir,device,now) if anchors_dir else []
                for local_ip, records in observed.items():
                    response=client.post(f'{endpoint}/api/v1/devices/{device}/proclog',json={'os':system,'device_ip':local_ip,'clock_offset':offset,'records':records,'runs':runs})
                    response.raise_for_status()
            except (httpx.HTTPError,OSError,ValueError) as exc:
                print(f'[device-logger] {type(exc).__name__}: {exc}',flush=True)
            time.sleep(interval)

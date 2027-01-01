"""Send device connection ownership to the gateway before session building.

The logger sends filtered connection metadata and, when configured, expected
run markers, not message content. The gateway joins observations to packets.
"""
from __future__ import annotations
import getpass
import ipaddress
import math
import os
import platform
import re
import socket
import time
import json
import threading
from pathlib import Path
from collections import defaultdict
from types import SimpleNamespace
import httpx
import psutil

from anchorgate import legacy_attribution
from anchorgate.config import DEVICE_PORTS, device_target, extra_device_gateways, join_mode
from anchorgate.proclog import DEFAULT_PROCESSES
from anchorgate.linux_tcp import LinuxTcpOwners
from anchorgate.tcp_observation import ConnectionHistory, TcpSnapshots, is_named, process_name

POLL_INTERVAL = 0.025
POST_CHUNK = 500


def clock_offset(server_time: float, sent: float, received: float) -> float:
    """Gateway clock minus device clock, estimated at the RTT midpoint."""
    return server_time - (sent + received) / 2


def _connections(system: str):
    """Inspect accessible current-user allow-listed processes on macOS without sudo.

    Access-denied or exited processes can be missed.
    """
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


def batches(gateway: str, now: float, connections, extra_gateways: frozenset[str] | None = None) -> dict[str, list[dict]]:
    """Keep the configured gateway connections with known owners."""
    target = str(ipaddress.ip_address(gateway)); by_ip = defaultdict(list)
    if extra_gateways is None:
        extra_gateways = extra_device_gateways()
    for connection, name in connections:
        if not connection.laddr or not connection.raddr or not is_named(connection.pid, name):
            continue
        try:
            local = str(ipaddress.ip_address(connection.laddr.ip))
            remote = str(ipaddress.ip_address(connection.raddr.ip))
        except ValueError:
            continue
        if not device_target(remote, connection.raddr.port, target, extra_gateways):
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


class DeviceObserver:
    """Poll independently of the HTTP sender and retain closed TCP owners."""

    def __init__(self, gateway: str, system: str, poll_interval: float = POLL_INTERVAL) -> None:
        self.gateway = gateway
        self.system = system
        self.extra_gateways = extra_device_gateways()
        self.ports = set(DEVICE_PORTS) | ({443} if self.extra_gateways else set())
        self.snapshots = TcpSnapshots(system)
        self.linux = LinuxTcpOwners(gateway, set(DEVICE_PORTS), extra_gateways=self.extra_gateways) if system == "Linux" else None
        self.history = ConnectionHistory(max(0.5, 2 * poll_interval))

    def _owners(self):
        if self.system == "Darwin":
            return list(_connections(self.system))
        if self.linux is not None:
            try:
                return list(self.linux.connections())
            except (OSError, ValueError) as exc:
                print(f"[device-logger] /proc TCP unavailable ({exc}); using psutil", flush=True)
                self.linux = None
        owners = []
        for c in self.snapshots.connections(self.ports):
            if (not c.pid or not c.laddr or not c.raddr or c.status in ("TIME_WAIT", "LISTEN", "CLOSE")
                    or not device_target(c.raddr.ip, c.raddr.port, self.gateway, self.extra_gateways)):
                continue
            key = (c.pid, c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port)
            previous = self.history.active.get(key)
            name = previous["process_name"] if previous else process_name(c.pid)
            owners.append((c, name))
        return owners

    def poll(self) -> list[dict]:
        start = time.time()
        owners = self._owners()
        by_ip = batches(self.gateway, (start + time.time()) / 2, owners, self.extra_gateways)
        return self.history.update(row for records in by_ip.values() for row in records)


class PendingObservations:
    """Coalesce lifetime updates until a POST carrying them succeeds."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.records: dict[tuple, dict] = {}

    def add(self, records: list[dict]) -> None:
        with self.lock:
            for row in records:
                key = tuple(row.get(field) for field in ("ts", "pid", "laddr", "lport", "raddr", "rport", "observer"))
                self.records[key] = row

    def snapshot(self) -> dict[str, list[tuple]]:
        grouped = defaultdict(list)
        with self.lock:
            items = list(self.records.items())
        for key, row in items:
            grouped[row["laddr"]].append((key, row))
        return grouped

    def acknowledge(self, sent: list[tuple]) -> None:
        with self.lock:
            for key, row in sent:
                if self.records.get(key) is row:
                    del self.records[key]


class Spool:
    """Local copy of a "both" recording, so observations survive a gateway that never acknowledged them.

    Times are in this device's clock; the clock lines give the offset to add.
    """

    def __init__(self, directory: str | Path, device: str, system: str) -> None:
        folder = Path(directory)
        folder.mkdir(parents=True, exist_ok=True)
        self.path = folder / f"{device}-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}.jsonl"
        self.lock = threading.Lock()
        # Line buffered: the launchers end the logger without warning.
        self.file = self.path.open("a", encoding="utf-8", buffering=1)
        self.write([{"type": "device", "device_id": device, "os": system}])

    def write(self, lines: list[dict]) -> None:
        if lines:
            with self.lock:
                self.file.write("".join(json.dumps(line) + "\n" for line in lines))

    def records(self, rows: list[dict]) -> None:
        self.write([dict(row, type="record") for row in rows])

    def clock(self, offset: float) -> None:
        self.write([{"type": "clock", "offset": offset, "at": time.time()}])


class DeviceReporter:
    def __init__(self, gateway: str, api_port: int, device: str, system: str, anchors_dir: str | None,
                 on_offset=None):
        self.on_offset = on_offset
        ip = ipaddress.ip_address(gateway)
        host = f"[{ip}]" if ip.version == 6 else str(ip)
        self.gateway = gateway
        self.endpoint = f"http://{host}:{api_port}"
        self.device = device
        self.system = system
        self.anchors_dir = anchors_dir
        self.offset = None
        self.last_sync = 0.0

    def send(self, client: httpx.Client, pending: PendingObservations) -> None:
        if self.offset is None or time.monotonic() - self.last_sync >= 60:
            before = time.time()
            response = client.get(self.endpoint + "/api/v1/time")
            after = time.time()
            response.raise_for_status()
            self.offset = clock_offset(float(response.json()["unix_time"]), before, after)
            self.last_sync = time.monotonic()
            if self.on_offset:
                self.on_offset(self.offset)
        observed = pending.snapshot() or {source_ip(self.gateway): []}
        runs = demo_runs(self.anchors_dir, self.device, time.time()) if self.anchors_dir else []
        for local_ip, records in observed.items():
            for start in range(0, max(1, len(records), len(runs)), POST_CHUNK):
                chunk = records[start:start + POST_CHUNK]
                response = client.post(f"{self.endpoint}/api/v1/devices/{self.device}/proclog", json={
                    "os": self.system, "device_ip": local_ip, "clock_offset": self.offset,
                    "records": [row for _, row in chunk], "runs": runs[start:start + POST_CHUNK],
                })
                response.raise_for_status()
                pending.acknowledge(chunk)


def _run_legacy(gateway: str, api_port: int, interval: float, anchors_dir: str | None) -> None:
    """The logger of commit 5b45eed: sample, post, sleep. A failed post loses that sample."""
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
                observed = legacy_attribution.batches(str(ip),now,legacy_attribution._connections(system))
                if not observed: observed = {source_ip(str(ip)): []}
                runs = demo_runs(anchors_dir,device,now) if anchors_dir else []
                for local_ip, records in observed.items():
                    response=client.post(f'{endpoint}/api/v1/devices/{device}/proclog',json={'os':system,'device_ip':local_ip,'clock_offset':offset,'records':records,'runs':runs})
                    response.raise_for_status()
            except (httpx.HTTPError,OSError,ValueError) as exc:
                print(f'[device-logger] {type(exc).__name__}: {exc}',flush=True)
            time.sleep(interval)


def legacy_sample(gateway: str, system: str) -> list[dict]:
    """One sample as the legacy logger takes it, tagged for a "both" recording."""
    now = time.time()
    observed = legacy_attribution.batches(gateway, now, legacy_attribution._connections(system))
    return [dict(row, observer="legacy") for rows in observed.values() for row in rows]


def run(gateway: str, api_port: int = 8080, interval: float = 1.0, anchors_dir: str | None = None,
        poll_interval: float | None = None, attribution: str = "legacy",
        spool_dir: str | Path = "data/device-log") -> None:
    """Send this device's connection owners to the gateway, as ``attribution`` reads them.

    "legacy" samples and posts every ``interval`` seconds. "lifetime" records at
    TCP snapshot cadence and posts batches separately. "both" does the second and
    also takes the legacy samples every ``interval`` seconds, tags each record,
    and keeps a local copy under ``spool_dir``.
    """
    join_mode(attribution)
    gateway = str(ipaddress.ip_address(gateway))
    system = platform.system()
    print(f"[device-logger] attribution={attribution}", flush=True)
    if attribution == "legacy":
        return _run_legacy(gateway, api_port, interval, anchors_dir)
    if poll_interval is None:
        poll_interval = interval if system == "Darwin" else POLL_INTERVAL
    if any(not math.isfinite(value) or value <= 0 for value in (interval, poll_interval)):
        raise ValueError("intervals must be finite and positive")
    observer = DeviceObserver(gateway, system, poll_interval)
    pending = PendingObservations()
    spool = Spool(spool_dir, socket.gethostname(), system) if attribution == "both" else None
    if spool:
        print(f"[device-logger] local copy: {spool.path}", flush=True)
    reporter = DeviceReporter(gateway, api_port, socket.gethostname(), system, anchors_dir,
                              on_offset=spool.clock if spool else None)
    stop = threading.Event()

    def keep(rows: list[dict]) -> None:
        if spool:
            rows = [dict(row) for row in rows]
            for row in rows:
                row.setdefault("observer", "lifetime")
            spool.records(rows)
        pending.add(rows)

    def legacy_loop() -> None:
        while not stop.is_set():
            try:
                keep(legacy_sample(gateway, system))
            except (OSError, ValueError, psutil.Error) as exc:
                print(f"[device-logger] {type(exc).__name__}: {exc}", flush=True)
            stop.wait(interval)

    def post_loop():
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            def post():
                try:
                    reporter.send(client, pending)
                except (httpx.HTTPError, OSError, ValueError, KeyError) as exc:
                    print(f"[device-logger] {type(exc).__name__}: {exc}", flush=True)
            while not stop.is_set():
                post()
                stop.wait(interval)
            if pending.snapshot():
                post()

    sender = threading.Thread(target=post_loop, name="device-log-poster", daemon=True)
    sender.start()
    legacy = threading.Thread(target=legacy_loop, name="device-log-legacy", daemon=True)
    if spool:
        legacy.start()
    try:
        while not stop.is_set():
            if spool and not legacy.is_alive():
                raise RuntimeError("the legacy sampler stopped")
            try:
                keep(observer.poll())
            except (OSError, ValueError, psutil.Error) as exc:
                print(f"[device-logger] {type(exc).__name__}: {exc}", flush=True)
            stop.wait(poll_interval)
    finally:
        keep(observer.history.update([]))
        stop.set()
        sender.join()

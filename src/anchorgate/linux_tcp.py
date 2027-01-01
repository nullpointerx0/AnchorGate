"""Read only the Linux TCP owners relevant to the device logger."""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import sys
import time

from anchorgate.tcp_observation import Address, Connection, process_name


OWNER_RETRY_DELAYS_S = (0.025, 0.1, 0.25)


def _address(encoded: str, version: int) -> Address:
    address, port = encoded.split(":")
    raw = b"".join(int(address[i:i + 8], 16).to_bytes(4, sys.byteorder)
                   for i in range(0, len(address), 8))
    convert = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    ip = convert(raw)
    return Address(str(getattr(ip, "ipv4_mapped", None) or ip), int(port, 16))


def matching_sockets(text: str, version: int, gateway: str, ports: set[int],
                     extra_gateways: frozenset[str] = frozenset()) -> dict:
    sockets = {}
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10 or fields[3] in ("06", "07", "0A") or fields[9] == "0":
            continue  # TIME_WAIT, CLOSE, LISTEN, or no socket inode
        port = int(fields[2].rsplit(":", 1)[1], 16)
        if port not in ports and (port != 443 or not extra_gateways):
            continue
        remote = _address(fields[2], version)
        if (remote.ip == gateway and port in ports) or (port == 443 and remote.ip in extra_gateways):
            sockets[(int(fields[9]), _address(fields[1], version), remote)] = fields[3]
    return sockets


class LinuxTcpOwners:
    def __init__(self, gateway: str, ports: set[int], proc: Path = Path("/proc"),
                 *, extra_gateways: frozenset[str] = frozenset()) -> None:
        self.gateway = gateway
        self.ports = ports
        self.extra_gateways = extra_gateways
        self.proc = proc
        self.version = ipaddress.ip_address(gateway).version
        self.cached: dict[tuple, tuple[int, str] | None] = {}
        self.retries: dict[tuple, tuple[int, float]] = {}

    def _find_owners(self, inodes: set[int]) -> dict[int, set[int]]:
        sockets = {f"socket:[{inode}]": inode for inode in inodes}
        owners: dict[int, set[int]] = {}
        for proc in self.proc.iterdir():
            if not proc.name.isdecimal():
                continue
            try:
                for fd in (proc / "fd").iterdir():
                    try:
                        inode = sockets.get(os.readlink(fd))
                    except OSError:
                        continue
                    if inode is not None:
                        owners.setdefault(inode, set()).add(int(proc.name))
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
        return owners

    def connections(self):
        table = "tcp" if self.version == 4 else "tcp6"
        rows = matching_sockets((self.proc / "net" / table).read_text(encoding="ascii"),
                                self.version, self.gateway, self.ports, self.extra_gateways)
        if self.version == 6 and self.extra_gateways:
            ipv4 = (self.proc / "net" / "tcp").read_text(encoding="ascii")
            rows.update(matching_sockets(ipv4, 4, self.gateway, self.ports, self.extra_gateways))
        if self.version == 4:
            try:
                mapped = (self.proc / "net" / "tcp6").read_text(encoding="ascii")
            except FileNotFoundError:
                pass
            else:
                rows.update(matching_sockets(mapped, 6, self.gateway, self.ports, self.extra_gateways))
        now = time.monotonic()
        due = {key for key, (_, retry_at) in self.retries.items() if key in rows and now >= retry_at}
        lookups = (rows.keys() - self.cached.keys()) | due
        if lookups:
            owners = self._find_owners({key[0] for key in lookups})
            looked_up_at = time.monotonic()
            for key in lookups:
                attempt, _ = self.retries.pop(key, (0, 0.0))
                pids = owners.get(key[0], set())
                if len(pids) == 1:
                    pid = next(iter(pids))
                    name = process_name(pid)
                    self.cached[key] = (pid, name) if name else None
                else:
                    self.cached[key] = None
                if self.cached[key] is None and attempt < len(OWNER_RETRY_DELAYS_S):
                    self.retries[key] = (attempt + 1, looked_up_at + OWNER_RETRY_DELAYS_S[attempt])
        self.cached = {key: self.cached[key] for key in rows}
        self.retries = {key: retry for key, retry in self.retries.items() if key in rows}
        for (inode, local, remote), state in rows.items():
            owner = self.cached[(inode, local, remote)]
            if owner is not None:
                pid, name = owner
                yield Connection(pid, local, remote, state), name

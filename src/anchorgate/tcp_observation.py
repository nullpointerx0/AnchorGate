"""TCP owner snapshots and compact observed lifetime records."""
from __future__ import annotations

import ctypes
import socket
import struct
from collections.abc import Iterable
from typing import NamedTuple

import psutil


class Address(NamedTuple):
    ip: str
    port: int


class Connection(NamedTuple):
    pid: int
    laddr: Address
    raddr: Address
    status: str


class WindowsTcpTable:
    """Read connected IPv4/IPv6 rows without materializing listening sockets."""

    _V4 = struct.Struct("<I4sI4sII")
    _V6 = struct.Struct("<16sII16sIIII")
    _STATES = ("", "CLOSE", "LISTEN", "SYN_SENT", "SYN_RECV", "ESTABLISHED",
               "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB")

    def __init__(self) -> None:
        self._read = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
        self._read.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int,
                               ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32)
        self._read.restype = ctypes.c_uint32
        self._buffers = {family: ctypes.create_string_buffer(65536)
                         for family in (socket.AF_INET, socket.AF_INET6)}

    def _rows(self, family: int, layout: struct.Struct):
        buffer = self._buffers[family]
        while True:
            size = ctypes.c_uint32(len(buffer))
            rc = self._read(buffer, ctypes.byref(size), 0, family, 4, 0)  # TCP_TABLE_OWNER_PID_CONNECTIONS
            if rc != 122:  # ERROR_INSUFFICIENT_BUFFER
                break
            buffer = self._buffers[family] = ctypes.create_string_buffer(size.value)
        if rc:
            raise OSError(rc, "GetExtendedTcpTable")
        count = struct.unpack_from("<I", buffer)[0]
        for offset in range(4, 4 + count * layout.size, layout.size):
            yield layout.unpack_from(buffer, offset)

    def connections(self, ports: set[int]) -> list[Connection]:
        result = []
        for family, layout in ((socket.AF_INET, self._V4), (socket.AF_INET6, self._V6)):
            for row in self._rows(family, layout):
                if family == socket.AF_INET:
                    state, local, lp, remote, rp, pid = row
                else:
                    local, _, lp, remote, _, rp, state, pid = row
                if not pid or not lp or not rp or state in (1, 2, 11, 12):
                    continue
                lp, rp = socket.ntohs(lp & 0xffff), socket.ntohs(rp & 0xffff)
                if lp not in ports and rp not in ports:
                    continue
                if state < len(self._STATES):
                    result.append(Connection(pid, Address(socket.inet_ntop(family, local), lp),
                                             Address(socket.inet_ntop(family, remote), rp),
                                             self._STATES[state]))
        return result


class TcpSnapshots:
    def __init__(self, system: str):
        self.backend = "psutil"
        self.table = None
        if system == "Windows":
            try:
                self.table = WindowsTcpTable()
                self.backend = "GetExtendedTcpTable"
            except (AttributeError, OSError):
                pass

    def connections(self, ports: set[int]):
        if self.table is not None:
            try:
                return self.table.connections(ports)
            except OSError as exc:
                print(f"[tcp-observation] {exc}; using psutil", flush=True)
                self.table = None
                self.backend = "psutil"
        return psutil.net_connections(kind="tcp")


def is_named(pid: int | None, name: str | None) -> bool:
    return bool(pid and pid > 0 and name and name.strip().casefold() not in
                ("", "unknown", "system idle process", "unattributed"))


def process_name(pid: int) -> str:
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return ""


class ConnectionHistory:
    """Emit first sightings, periodic checkpoints, and final seen timestamps."""

    def __init__(self, max_gap: float = 0.5) -> None:
        self.active: dict[tuple, dict] = {}
        self.saved: dict[tuple, float] = {}
        self.max_gap = max_gap

    def update(self, records: Iterable[dict]) -> list[dict]:
        current, updates = {}, []
        for row in records:
            key = tuple(row[field] for field in ("pid", "laddr", "lport", "raddr", "rport"))
            now = row["ts"]
            previous = self.active.get(key)
            if previous is None or not 0 <= now - previous["seen_until"] <= self.max_gap:
                if previous is not None and previous["seen_until"] != self.saved[key]:
                    updates.append(previous)
                row = dict(row, seen_until=now)
                self.saved[key] = now
                updates.append(row)
            else:
                row = dict(previous, seen_until=now)
                if now - self.saved[key] >= 1:
                    self.saved[key] = now
                    updates.append(row)
            current[key] = row
        for key in self.active.keys() - current.keys():
            row = self.active[key]
            if row["seen_until"] != self.saved.pop(key):
                updates.append(row)
        self.active = current
        return updates

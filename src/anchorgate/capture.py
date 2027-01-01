"""Packet capture to rotating pcap files using a raw AF_PACKET socket (Linux only).

No tcpdump or libpcap needed, so the same code runs in Docker and on the Pi.
Privacy and storage: TLS handshake packets (first payload byte 0x16) are kept
in full so the SNI can be read; every other packet is truncated to its headers.
Payloads are encrypted anyway, and the original length is always recorded.

Files are written as <name>.pcap.part and renamed to <name>.pcap when rotated,
so readers only ever see complete files. Rotation is aligned to multiples of
rotate_s since the Unix epoch, so a session window that divides rotate_s
(e.g. 20 s or 60 s windows with 60 s files) never spans two files.
"""

from __future__ import annotations

import ctypes
import math
import os
import signal
import socket
import struct
import time
from collections.abc import Callable
from pathlib import Path

from anchorgate.config import DEMO_CLAUDE_CLIENT, DEMO_CLAUDE_HOSTS
from anchorgate.winpcap import _sanitize_network_frame

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
HEADER_SNAP = 96  # eth(14) + ip(<=60) + tcp(<=60) worst case is larger, 96 covers common cases
FULL_SNAP = 2048
DEMO_SNAP = 14 + 60 + 60
CLAUDE_SNAP = 14 + 65535  # Ethernet plus the largest IPv4 datagram
_SOL_PACKET = 263
_PACKET_STATISTICS = 6
_PACKET_AUXDATA = 8
_SO_TIMESTAMPNS_NEW = 64


def _global_header(snaplen: int = FULL_SNAP, linktype: int = 1) -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype)


def _is_tls_handshake(frame: bytes) -> bool:
    """True if the frame is IPv4/TCP and the TCP payload starts with a TLS handshake record."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return False
    ihl = (frame[14] & 0x0F) * 4
    if frame[23] != 6:  # protocol TCP
        return False
    tcp = 14 + ihl
    if len(frame) < tcp + 13:
        return False
    off = (frame[tcp + 12] >> 4) * 4
    p = tcp + off
    return len(frame) > p + 1 and frame[p] == 0x16 and frame[p + 1] == 0x03


class RotatingPcapWriter:
    snaplen = FULL_SNAP

    def __init__(self, out_dir: str | Path, rotate_s: float = 60.0, prefix: str = "cap"):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.rotate_s = rotate_s
        self.prefix = prefix
        self._fh = None
        self._path: Path | None = None
        self._opened = 0.0
        self._slot = -1

    def _filename(self, now: float) -> str:
        stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime(now))
        return f"{self.prefix}-{stamp}-{int((now % 1) * 1000):03d}.pcap.part"

    def _open(self, now: float) -> None:
        self._path = self.out_dir / self._filename(now)
        self._fh = open(self._path, "wb")
        self._fh.write(_global_header(self.snaplen))
        self._opened = now
        self._slot = int(now // self.rotate_s)

    def close(self) -> Path | None:
        if not self._fh:
            return None
        self._fh.close()
        final = self._path.with_suffix("")  # drop .part
        os.replace(self._path, final)
        self._fh = None
        return final

    def write(self, ts: float, frame: bytes, orig_len: int) -> None:
        if self._fh is None:
            self._open(ts)
        elif int(ts // self.rotate_s) != self._slot:
            self.close()
            self._open(ts)
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        self._write_record(sec, usec, frame, orig_len)

    def _write_record(self, sec: int, usec: int, frame: bytes, orig_len: int) -> None:
        self._fh.write(struct.pack("<IIII", sec, usec, len(frame), orig_len))
        self._fh.write(frame)

    def due(self, now: float) -> bool:
        """True if the open file's time slot has ended (used to close idle files)."""
        return self._fh is not None and int(now // self.rotate_s) != self._slot

    def flush(self) -> None:
        if self._fh:
            self._fh.flush()


class DemoPcapWriter(RotatingPcapWriter):
    snaplen = DEMO_SNAP
    prefix_name = "demo-ipv4"

    def __init__(self, out_dir: str | Path):
        super().__init__(out_dir, rotate_s=60.0)

    def _filename(self, now: float) -> str:
        # A restarted process or a late packet can open another file in the same slot.
        return f"{self.prefix_name}_{time.time_ns()}.pcap.part"

    def write_header(self, ts_ns: int, frame: bytes, orig_len: int) -> None:
        sec, ns = divmod(ts_ns, 1_000_000_000)
        if self.due(sec):
            self.close()
        if self._fh is None:
            self._open(sec)
        self._write_record(sec, ns // 1000, frame, orig_len)


class ClaudePcapWriter(DemoPcapWriter):
    snaplen = CLAUDE_SNAP
    prefix_name = "demo-claude"


def demo_tcp_header(frame: bytes, original_length: int) -> bytes | None:
    """Validate an Ethernet IPv4 demo packet and return only its TCP headers."""
    if (len(frame) < 54 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4
            or frame[23] != 6 or int.from_bytes(frame[20:22], "big") & 0x1fff):
        return None
    ip_length = int.from_bytes(frame[16:18], "big")
    ihl = (frame[14] & 15) * 4
    tcp = 14 + ihl
    if ihl < 20 or len(frame) < tcp + 20 or original_length < 14 + ip_length:
        return None
    source, dest = struct.unpack_from("!HH", frame, tcp)
    tcp_length = (frame[tcp + 12] >> 4) * 4
    end = tcp + tcp_length
    if (tcp_length < 20 or end > len(frame) or end > 14 + ip_length
            or not ({source, dest} & {11434, 18080})):
        return None
    return frame[:end]


def _attach_filter(sock: socket.socket, ops: list) -> None:
    class Instruction(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]

    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(Instruction))]

    labels = {}
    steps = []
    for op in ops:
        if isinstance(op, str):
            labels[op] = len(steps)
        else:
            steps.append(op)
    instructions = (Instruction * len(steps))()
    for i, (code, value, *branches) in enumerate(steps):
        jumps = [labels[label] - i - 1 if label else 0 for label in branches or (None, None)]
        instructions[i] = Instruction(code, *jumps, value)
    program = Program(len(instructions), instructions)
    sock.setsockopt(socket.SOL_SOCKET, 26, bytes(program))  # Linux SO_ATTACH_FILTER


def _attach_demo_filter(sock: socket.socket) -> None:
    """Attach classic BPF that returns the Ethernet + IPv4 + TCP header length."""

    # Linux classic BPF opcodes. X holds the IP header length until the final check.
    ld_byte, ld_half, ld_ind_byte, ld_ind_half, ldx_ihl = 0x30, 0x28, 0x50, 0x48, 0xb1
    jeq, jge, jset, and_k, rsh_k, add_x, add_k = 0x15, 0x35, 0x45, 0x54, 0x74, 0x0c, 0x04
    tax, txa, jge_x, ret_a, ret_k = 0x07, 0x87, 0x3d, 0x16, 0x06
    # Branch destinations can name the next stage or reject the packet. None falls through.
    ops = [
        (ld_half, 12), (jeq, 0x0800, None, "reject"),
        (ld_byte, 14), (and_k, 0xf0), (jeq, 0x40, None, "reject"),
        (ld_byte, 14), (and_k, 0x0f), (jge, 5, None, "reject"),
        (ld_byte, 23), (jeq, 6, None, "reject"),
        (ld_half, 20), (jset, 0x1fff, "reject", None),
        (ldx_ihl, 14),
        (ld_ind_half, 14), (jeq, 11434, "tcp", None), (jeq, 18080, "tcp", None),
        (ld_ind_half, 16), (jeq, 11434, "tcp", None), (jeq, 18080, None, "reject"),
        "tcp",
        (ld_ind_byte, 26), (and_k, 0xf0), (rsh_k, 2), (jge, 20, None, "reject"),
        (add_x, 0), (add_k, 14), (tax, 0),
        (ld_half, 16), (add_k, 14), (jge_x, 0, None, "reject"),
        (txa, 0), (ret_a, 0),
        "reject",
        (ret_k, 0),
    ]
    _attach_filter(sock, ops)


def _attach_claude_filter(sock: socket.socket) -> None:
    """Copy only the lab-side IPv4 TCP packets between Claude and its aliases."""
    client = int.from_bytes(socket.inet_aton(DEMO_CLAUDE_CLIENT), "big")
    aliases = [int.from_bytes(socket.inet_aton(ip), "big") for ip in DEMO_CLAUDE_HOSTS]
    ld_word, ld_half, ld_byte, ldx_ihl, ld_ind_half = 0x20, 0x28, 0x30, 0xb1, 0x48
    jeq, jge, jset, and_k, ret_k = 0x15, 0x35, 0x45, 0x54, 0x06
    _attach_filter(sock, [
        (ld_half, 12), (jeq, 0x0800, None, "reject"),
        (ld_byte, 14), (and_k, 15), (jge, 5, None, "reject"),
        (ld_byte, 23), (jeq, 6, None, "reject"),
        (ld_half, 20), (jset, 0x1fff, "reject", None),
        (ld_word, 26), (jeq, client, "to_alias", None),
        *((jeq, ip, "to_client", None) for ip in aliases),
        (ret_k, 0),
        "to_alias",
        (ld_word, 30),
        *((jeq, ip, "check_dport", None) for ip in aliases),
        (ret_k, 0),
        "check_dport",
        (ldx_ihl, 14), (ld_ind_half, 16), (jeq, 443, "accept", "reject"),
        "to_client",
        (ld_word, 30), (jeq, client, None, "reject"),
        (ldx_ihl, 14), (ld_ind_half, 14), (jeq, 443, "accept", "reject"),
        "accept", (ret_k, CLAUDE_SNAP),
        "reject", (ret_k, 0),
    ])


def _receive_demo_frame(sock: socket.socket, snaplen: int = DEMO_SNAP,
                        sanitize: Callable[[bytes, int], bytes | None] = demo_tcp_header) -> tuple[int, bytes, int] | None:
    # The filter limits copied data. PACKET_AUXDATA preserves the pre-filter frame
    # length, which can be larger than the interface MTU for offloaded traffic.
    frame, ancillary, flags, _ = sock.recvmsg(snaplen, socket.CMSG_SPACE(20) + socket.CMSG_SPACE(16))
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise RuntimeError("truncated header or metadata from the demo capture socket")
    timestamp = original_length = None
    for level, kind, data in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, _SO_TIMESTAMPNS_NEW):
            sec, nsec = struct.unpack("=qq", data)
            timestamp = sec * 1_000_000_000 + nsec
        elif (level, kind) == (_SOL_PACKET, _PACKET_AUXDATA):
            original_length = struct.unpack_from("=I", data, 4)[0]
    if timestamp is None or original_length is None:
        raise RuntimeError("missing kernel timestamp or original frame length")
    header = sanitize(frame, original_length)
    return (timestamp, header, original_length) if header is not None else None


def _capture_demo_loop(
    sock: socket.socket, writer: DemoPcapWriter, stopped: Callable[[], bool], deadline: float,
    receive: Callable[[socket.socket], tuple[int, bytes, int] | None] = _receive_demo_frame,
) -> None:
    while not stopped():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        # Wake at the wall-clock slot boundary even if the last packet was minutes ago.
        now = time.time()
        slot_remaining = writer.rotate_s - now % writer.rotate_s
        sock.settimeout(min(0.25, remaining, slot_remaining))
        try:
            packet = receive(sock)
        except socket.timeout:
            if writer.due(time.time()):
                writer.close()
            continue
        if packet is not None:
            writer.write_header(*packet)
        elif writer.due(time.time()):
            writer.close()


def capture_demo(iface: str, out_dir: str | Path, duration_s: float | None = None) -> None:
    """Capture only IPv4 TCP headers for the one-laptop Docker demo."""
    _capture_scoped(iface, DemoPcapWriter(out_dir), duration_s, _attach_demo_filter,
                    _receive_demo_frame, "header-only")


def capture_claude(iface: str, out_dir: str | Path, duration_s: float | None = None) -> None:
    """Sanitize Claude HTTPS in memory before writing the first capture byte."""
    def receive(sock: socket.socket) -> tuple[int, bytes, int] | None:
        return _receive_demo_frame(sock, CLAUDE_SNAP, _sanitize_network_frame)

    _capture_scoped(iface, ClaudePcapWriter(out_dir), duration_s, _attach_claude_filter,
                    receive, "claude-https")


def _capture_scoped(iface: str, writer: DemoPcapWriter, duration_s: float | None,
                    attach_filter: Callable[[socket.socket], None],
                    receive: Callable[[socket.socket], tuple[int, bytes, int] | None], label: str) -> None:
    stopped = False

    def stop(*_: object) -> None:
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    # Create with protocol 0 so nothing can be queued before the filter is installed.
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as sock:
        attach_filter(sock)
        sock.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMPNS_NEW, 1)
        sock.setsockopt(_SOL_PACKET, _PACKET_AUXDATA, 1)
        sock.bind((iface, ETH_P_ALL))
        deadline = math.inf if duration_s is None else time.monotonic() + duration_s
        print(f"[capture] {label} ready iface={iface} out={writer.out_dir} rotate=60s", flush=True)
        try:
            _capture_demo_loop(sock, writer, lambda: stopped, deadline, receive)
        finally:
            done = writer.close()
            packets, drops = struct.unpack("=II", sock.getsockopt(_SOL_PACKET, _PACKET_STATISTICS, 8))
            warning = "warning: " if drops else ""
            print(f"[capture] {warning}kernel packets={packets} drops={drops}; last file {done}", flush=True)


def capture(iface: str, out_dir: str | Path, rotate_s: float = 60.0, duration_s: float | None = None) -> None:
    """Capture all frames on iface until SIGTERM/SIGINT or duration_s elapses."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    sock.settimeout(1.0)
    writer = RotatingPcapWriter(out_dir, rotate_s, prefix=iface)
    stop = {"flag": False}

    def _stop(*_):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    start = time.time()
    print(f"[capture] iface={iface} out={out_dir} rotate={rotate_s}s", flush=True)
    try:
        while not stop["flag"]:
            if duration_s is not None and time.time() - start >= duration_s:
                break
            try:
                frame, addr = sock.recvfrom(65535)
            except socket.timeout:
                if writer.due(time.time()):
                    writer.close()
                continue
            # On loopback every packet is seen twice (outgoing + incoming); keep one copy.
            if iface == "lo" and addr[2] == PACKET_OUTGOING:
                continue
            ts = time.time()
            snap = FULL_SNAP if _is_tls_handshake(frame) else HEADER_SNAP
            writer.write(ts, frame[:snap], len(frame))
            writer.flush()
    finally:
        done = writer.close()
        sock.close()
        print(f"[capture] stopped, last file {done}", flush=True)

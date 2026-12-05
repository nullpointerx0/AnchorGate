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

import os
import signal
import socket
import struct
import time
from pathlib import Path

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
HEADER_SNAP = 96  # eth(14) + ip(<=60) + tcp(<=60) worst case is larger, 96 covers common cases
FULL_SNAP = 2048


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
    def __init__(self, out_dir: str | Path, rotate_s: float = 60.0, prefix: str = "cap"):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.rotate_s = rotate_s
        self.prefix = prefix
        self._fh = None
        self._path: Path | None = None
        self._opened = 0.0
        self._slot = -1

    def _open(self, now: float) -> None:
        stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime(now))
        self._path = self.out_dir / f"{self.prefix}-{stamp}-{int((now % 1) * 1000):03d}.pcap.part"
        self._fh = open(self._path, "wb")
        self._fh.write(_global_header())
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
        self._fh.write(struct.pack("<IIII", sec, usec, len(frame), orig_len))
        self._fh.write(frame)

    def due(self, now: float) -> bool:
        """True if the open file's time slot has ended (used to close idle files)."""
        return self._fh is not None and int(now // self.rotate_s) != self._slot

    def flush(self) -> None:
        if self._fh:
            self._fh.flush()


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

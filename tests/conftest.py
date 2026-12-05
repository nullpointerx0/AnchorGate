"""Shared test helpers: synthetic pcaps built with dpkt, so tests need no network or root."""

from __future__ import annotations

import socket
import ssl
import struct
from pathlib import Path

import dpkt
import pytest


def client_hello(sni: str) -> bytes:
    """Produce a real TLS ClientHello carrying `sni`, using Python's ssl module in memory."""
    ctx = ssl.create_default_context()
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=sni)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def _frame(src: str, dst: str, sport: int, dport: int, payload: bytes, flags: int = dpkt.tcp.TH_ACK) -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, data=payload)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(ip)
    eth = dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    return bytes(eth)


def write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    with open(path, "wb") as fh:
        w = dpkt.pcap.Writer(fh)
        for ts, frame in packets:
            w.writepkt(frame, ts=ts)
    return path


def synthetic_session(client: str, start: float, n_req: int, gap: float, req: int, resp: int, sni: str = "api.mockllm.test", sport: int = 40000) -> list[tuple[float, bytes]]:
    """One keep-alive TLS connection: ClientHello, then n_req request/response exchanges."""
    server = "10.0.0.10"
    pk = [(start, _frame(client, server, sport, 443, b"", dpkt.tcp.TH_SYN)), (start + 0.001, _frame(client, server, sport, 443, client_hello(sni)))]
    t = start + 0.05
    for _ in range(n_req):
        pk.append((t, _frame(client, server, sport, 443, b"\x17" * req)))
        for j in range(3):
            pk.append((t + 0.05 + 0.02 * j, _frame(server, client, 443, sport, b"\x17" * (resp // 3))))
        t += gap
    return pk


@pytest.fixture
def make_pcap(tmp_path):
    def _make(packets, name="t.pcap"):
        return write_pcap(tmp_path / name, packets)

    return _make


__all__ = ["client_hello", "synthetic_session", "write_pcap", "struct"]

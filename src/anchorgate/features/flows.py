"""pcap -> packet table -> flow table.

Only metadata is used: timestamps, addresses, ports, payload sizes, direction,
and the SNI from the ClientHello. Column definitions live in docs/DATA_SPEC.md.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import dpkt
import numpy as np
import pandas as pd

from anchorgate.features.tls import parse_sni
from anchorgate.winpcap import RAW_IP_LINK, is_netbird_capture, netbird_pcap_version, raw_demo_tcp_boundary

FIRST_N = 32  # number of leading non-empty packets kept per flow for sequence models

PACKET_COLUMNS = ["ts", "flow_key", "client_ip", "server_ip", "client_port", "server_port", "dir", "size", "pcap_file"]


def _ip(b: bytes) -> str:
    return socket.inet_ntoa(b)


def read_packets(pcap_path: str | Path, tls_ports: list[int]) -> tuple[pd.DataFrame, dict[str, str]]:
    """Return (packets, sni_by_flow).

    packets: one row per TCP packet with payload > 0 on a TLS port.
    dir = +1 client->server (up), -1 server->client (down).
    The client is the side that is not on a TLS port.
    """
    rows = []
    sni_by_flow: dict[str, str] = {}
    ports = set(tls_ports)
    name = Path(pcap_path).name
    with open(pcap_path, "rb") as fh:
        try:
            reader = dpkt.pcap.Reader(fh)
        except ValueError:
            return pd.DataFrame(columns=PACKET_COLUMNS), {}
        link = reader.datalink()
        raw_demo = link == RAW_IP_LINK and is_netbird_capture(name)
        if is_netbird_capture(name) and not raw_demo:
            return pd.DataFrame(columns=PACKET_COLUMNS), {}
        raw_version = netbird_pcap_version(Path(name)) if raw_demo else 0
        for ts, buf in reader:
            try:
                if raw_demo or link in (0, 108) or (link == 1 and name.startswith(('demo-ipv4_', 'demo-ipv6_'))):
                    if raw_demo:
                        boundary = raw_demo_tcp_boundary(buf, raw_version)
                        if len(buf) > boundary:
                            continue
                        raw = buf
                    else:
                        raw = buf[4:] if link in (0, 108) else buf[14:]
                    version = raw[0] >> 4
                    if version == 4:
                        ihl = (raw[0] & 15) * 4
                        if raw[9] != 6 or ihl < 20:
                            continue
                        src, dst = socket.inet_ntop(socket.AF_INET, raw[12:16]), socket.inet_ntop(socket.AF_INET, raw[16:20])
                        total = int.from_bytes(raw[2:4], "big")
                    elif version == 6:
                        ihl = 40
                        if raw[6] != 6:
                            continue
                        src, dst = socket.inet_ntop(socket.AF_INET6, raw[8:24]), socket.inet_ntop(socket.AF_INET6, raw[24:40])
                        total = 40 + int.from_bytes(raw[4:6], "big")
                    else:
                        continue
                    if len(raw) < ihl + 14:
                        continue
                    t = raw[ihl:]
                    source, dest = int.from_bytes(t[:2], "big"), int.from_bytes(t[2:4], "big")
                    tcp_hl = (t[12] >> 4) * 4
                    if tcp_hl < 20:
                        continue
                    payload_len = total - ihl - tcp_hl
                    payload = t[tcp_hl:]
                elif link == 1:
                    eth = dpkt.ethernet.Ethernet(buf)
                    ip = eth.data
                    if not isinstance(ip, dpkt.ip.IP) or ip.p != dpkt.ip.IP_PROTO_TCP or not isinstance(ip.data, dpkt.tcp.TCP):
                        continue
                    tcp = ip.data
                    src, dst = _ip(ip.src), _ip(ip.dst)
                    source, dest = tcp.sport, tcp.dport
                    payload_len = ip.len - ip.hl * 4 - tcp.off * 4
                    payload = bytes(tcp.data)
                else:
                    continue
            except (IndexError, ValueError, dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError):
                continue
            if dest in ports:
                client, server, cport, sport, d = src, dst, source, dest, 1
            elif source in ports:
                client, server, cport, sport, d = dst, src, dest, source, -1
            else:
                continue
            key = f"{client}:{cport}-{server}:{sport}"
            if d == 1 and key not in sni_by_flow and payload[:1] == b"\x16":
                sni = parse_sni(payload)
                if sni:
                    sni_by_flow[key] = sni
            if payload_len <= 0:
                continue
            rows.append((float(ts), key, client, server, cport, sport, d, int(payload_len), name))
    df = pd.DataFrame(rows, columns=PACKET_COLUMNS)
    return df, sni_by_flow


def attach_sni(packets: pd.DataFrame, sni_by_flow: dict[str, str]) -> pd.DataFrame:
    packets = packets.copy()
    packets["sni"] = packets["flow_key"].map(sni_by_flow).astype(object).fillna("")
    return packets


def build_flows(packets: pd.DataFrame) -> pd.DataFrame:
    """One row per TCP connection (flow_key) with summary stats and the first-N signed size sequence."""
    if packets.empty:
        return pd.DataFrame()
    out = []
    for key, g in packets.sort_values("ts").groupby("flow_key", sort=False):
        up = g[g["dir"] == 1]
        down = g[g["dir"] == -1]
        head = g.head(FIRST_N)
        iat = np.diff(head["ts"].to_numpy(), prepend=head["ts"].iloc[0])
        out.append(
            {
                "flow_key": key,
                "client_ip": g["client_ip"].iloc[0],
                "server_ip": g["server_ip"].iloc[0],
                "client_port": int(g["client_port"].iloc[0]),
                "server_port": int(g["server_port"].iloc[0]),
                "sni": g["sni"].iloc[0] if "sni" in g else "",
                "start_ts": float(g["ts"].min()),
                "end_ts": float(g["ts"].max()),
                "duration": float(g["ts"].max() - g["ts"].min()),
                "pkts_up": int(len(up)),
                "pkts_down": int(len(down)),
                "bytes_up": int(up["size"].sum()),
                "bytes_down": int(down["size"].sum()),
                "first_sizes": json.dumps((head["size"] * head["dir"]).astype(int).tolist()),
                "first_iats": json.dumps([round(float(x), 6) for x in iat]),
                "pcap_file": g["pcap_file"].iloc[0],
            }
        )
    return pd.DataFrame(out)


def load_pcaps(paths: list[Path], tls_ports: list[int]) -> pd.DataFrame:
    """Read several pcaps into one packet table with SNI attached.

    SNI is looked up across all files, because a long keep-alive connection can
    start in one file and continue in the next.
    """
    frames, sni_all = [], {}
    for p in sorted(paths):
        df, sni = read_packets(p, tls_ports)
        frames.append(df)
        sni_all.update(sni)
    packets = pd.concat(frames, ignore_index=True) if frames else pd.DataFrame(columns=PACKET_COLUMNS)
    return attach_sni(packets, sni_all)

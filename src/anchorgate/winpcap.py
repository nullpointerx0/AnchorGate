"""Sanitize and verify captured pcaps before flow and session extraction.

Sanitized hosted IPv4 output may retain the captured prefix of a first TLS
record identified as a client ClientHello, for SNI extraction. Other captured
TCP payload is removed; raw rotations exist temporarily before sanitization.
Loopback and demo-interface captures use other limits.
"""
from __future__ import annotations

import os
import struct
import time
from pathlib import Path
import dpkt


RAW_IP_LINK = 101  # LINKTYPE_RAW in classic pcap, observed on wt0 with Npcap.
NETBIRD_PCAP_PREFIXES = ('demo-netbird-ipv4_', 'demo-netbird-ipv6_')


def is_netbird_capture(path: str | Path) -> bool:
    return Path(path).name.startswith(NETBIRD_PCAP_PREFIXES)


def demo_snaplen(link_type: str, ip_version: int) -> int:
    """Length through the minimum TCP header; reject unverified link types."""
    link_headers = {'EN10MB': 14, 'RAW': 0}
    if link_type not in link_headers or ip_version not in (4, 6):
        raise ValueError('unsupported demo capture link type or IP version')
    return link_headers[link_type] + (20 if ip_version == 4 else 40) + 20


def raw_demo_tcp_boundary(frame: bytes, version: int) -> int:
    """Locate the minimum validated IP/TCP headers and the TCP payload boundary."""
    if not frame or frame[0] >> 4 != version:
        raise ValueError('demo_invalid_raw_ip_version')
    if version == 4:
        offset = (frame[0] & 15) * 4
        if (offset < 20 or len(frame) < offset or frame[9] != 6
                or int.from_bytes(frame[6:8], 'big') & 0x1fff):
            raise ValueError('demo_invalid_ipv4')
        total = int.from_bytes(frame[2:4], 'big')
    elif version == 6:
        offset = 40
        if len(frame) < offset or frame[6] != 6:
            raise ValueError('demo_invalid_ipv6')
        total = 40 + int.from_bytes(frame[4:6], 'big')
    else:
        raise ValueError('demo_invalid_raw_ip_version')
    if len(frame) < offset + 14:
        raise ValueError('demo_truncated_tcp_header')
    tcp_len = (frame[offset + 12] >> 4) * 4
    if tcp_len < 20 or (total != 0 and total < offset + tcp_len):
        raise ValueError('demo_invalid_tcp_header')
    return offset + tcp_len


def netbird_pcap_version(path: Path) -> int:
    return 4 if path.name.startswith(NETBIRD_PCAP_PREFIXES[0]) else 6


def _demo_failure(frame: bytes) -> str | None:
    """Demo pcaps must never contain TCP payload, including TLS handshakes."""
    if len(frame) < 14:
        return 'demo_truncated_link_header'
    if frame[12:14] == b'\x08\x00':
        if len(frame) < 34 or frame[14] >> 4 != 4 or frame[23] != 6:
            return 'demo_invalid_ipv4'
        ihl = (frame[14] & 15) * 4
        if ihl < 20 or len(frame) < 14 + ihl or int.from_bytes(frame[20:22], 'big') & 0x1fff:
            return 'demo_invalid_ipv4'
        offset = 14 + ihl
    elif frame[12:14] == b'\x86\xdd':
        if len(frame) < 54 or frame[14] >> 4 != 6 or frame[20] != 6:
            return 'demo_invalid_ipv6'
        offset = 54
    else:
        return 'demo_unsupported_link_protocol'
    if len(frame) < offset + 14:
        return 'demo_truncated_tcp_header'
    tcp_len = (frame[offset + 12] >> 4) * 4
    if tcp_len < 20:
        return 'demo_invalid_tcp_header'
    return 'demo_tcp_payload' if len(frame) > offset + tcp_len else None


def sanitize_file(source: Path, dest: Path, *, remove_source: bool = True) -> None:
    """Publish a complete sanitized copy before removing its raw source."""
    if source.resolve() == dest.resolve():
        raise ValueError("source and destination must differ")
    dest.parent.mkdir(parents=True, exist_ok=True)
    temporary = dest.with_suffix('.pcap.part')
    with source.open('rb') as src, temporary.open('wb') as out:
        header = src.read(24)
        if len(header) != 24 or header[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
            raise ValueError(f'invalid pcap: {source}')
        endian = '<' if header[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        link = struct.unpack(endian + 'I', header[20:24])[0]
        raw_demo = is_netbird_capture(source)
        if link != (RAW_IP_LINK if raw_demo else 1):
            raise ValueError(f'unsupported Wi-Fi link type: {source}')
        raw_version = netbird_pcap_version(source) if raw_demo else 0
        out.write(header)
        while record := src.read(16):
            if len(record) != 16:
                raise ValueError(f'incomplete record: {source}')
            sec, frac, caplen, origlen = struct.unpack(endian + 'IIII', record)
            frame = src.read(caplen)
            if len(frame) != caplen:
                raise ValueError(f'incomplete frame: {source}')
            if raw_demo:
                frame = frame[:raw_demo_tcp_boundary(frame, raw_version)]
            else:
                frame = _sanitize_network_frame(frame, origlen)
            out.write(struct.pack(endian + 'IIII', sec, frac, len(frame), origlen))
            out.write(frame)
    # A failed write must not leave a partial file looking ready for extraction.
    os.replace(temporary, dest)
    if remove_source:
        source.unlink()


def sanitize_directory(source: Path, dest: Path, include_newest: bool = False) -> int:
    """Sanitize closed rotations; include the newest only when requested."""
    files = sorted(source.glob('*.pcap'), key=lambda p: (p.stat().st_mtime_ns, p.name))
    if not include_newest:
        files = files[:-1]
    for file in files:
        sanitize_file(file, dest / file.name)
    return len(files)




def _network_header(frame: bytes) -> tuple[int, int | None, int | None, int | None]:
    """Return safe truncation boundary, IPv4 total length and TCP ports."""
    if len(frame) < 14:
        return len(frame), None, None, None
    if frame[12:14] != b'\x08\x00' or len(frame) < 34 or frame[14] >> 4 != 4:
        return 14, None, None, None
    ihl = (frame[14] & 15) * 4
    if ihl < 20 or len(frame) < 14 + ihl:
        return 14, None, None, None
    ip_total = int.from_bytes(frame[16:18], 'big')
    tcp = 14 + ihl
    if frame[23] != 6 or int.from_bytes(frame[20:22], 'big') & 0x1fff or len(frame) < tcp + 20:
        return tcp, ip_total, None, None
    tcp_len = (frame[tcp + 12] >> 4) * 4
    if tcp_len < 20 or tcp + tcp_len > len(frame):
        return tcp, ip_total, None, None
    return tcp + tcp_len, ip_total, int.from_bytes(frame[tcp:tcp+2], 'big'), int.from_bytes(frame[tcp+2:tcp+4], 'big')


def _sanitize_network_frame(frame: bytes, origlen: int) -> bytes:
    """Keep a captured ClientHello record prefix for SNI; truncate other data.

    A retained TLS record can contain additional handshake messages. Non-IPv4
    frames may be cut back to their Ethernet header.
    """
    boundary, ip_total, sport, dport = _network_header(frame)
    header = frame[:boundary]
    if ip_total is None or sport is None or dport is None:
        return header
    # Offload can make the IPv4 length unusable; captured record lengths still
    # bound a ClientHello prefix, although its SNI may be incomplete or absent.
    offload = ip_total == 0 or ip_total > origlen
    if not offload and ip_total < boundary - 14:
        return header
    payload = frame[boundary:]
    if dport != 443 or sport == 443 or len(payload) < 6:
        return header
    if payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
        return header
    length = int.from_bytes(payload[3:5], 'big')
    if length < 1:
        return header
    limit = min(len(frame), origlen, boundary + 5 + length)
    if not offload:
        limit = min(limit, 14 + ip_total)
    return frame[:limit]


def _network_failure(frame: bytes, origlen: int | None = None) -> str | None:
    """Fail unless payload is exclusively a captured client ClientHello record."""
    if len(frame) < 14:
        return 'truncated_ethernet_header'
    boundary, ip_total, sport, dport = _network_header(frame)
    if len(frame) <= boundary:
        return None
    if ip_total is None or sport is None or dport is None:
        return 'unverifiable_network_headers'
    if origlen is None:
        origlen = len(frame)
    offload = ip_total == 0 or ip_total > origlen
    if not offload and ip_total < boundary - 14:
        return 'invalid_ipv4_length'
    payload = frame[boundary:]
    if len(frame) > origlen or (not offload and len(frame) > 14 + ip_total):
        return 'payload_past_ipv4_length'
    if dport != 443 or sport == 443:
        return 'non_client_payload'
    if payload[0] == 0x17:
        return 'tls_application_data'
    if payload[0] != 0x16:
        return 'non_handshake_payload'
    if len(payload) < 6 or payload[1] != 0x03:
        return 'invalid_tls_header'
    if payload[5] != 0x01:
        return 'non_clienthello_handshake'
    length = int.from_bytes(payload[3:5], 'big')
    if length < 1:
        return 'invalid_tls_header'
    if len(payload) > 5 + length:
        return 'trailing_after_clienthello'
    return None


def _pcap_records(fh):
    header = fh.read(24)
    if len(header) != 24 or header[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
        raise ValueError('invalid pcap header')
    endian = '<' if header[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    link = struct.unpack(endian + 'I', header[20:24])[0]
    def records():
        while True:
            record = fh.read(16)
            if not record:
                break
            if len(record) != 16:
                raise ValueError('truncated pcap record')
            _, _, caplen, origlen = struct.unpack(endian + 'IIII', record)
            if caplen > 64 * 1024 * 1024:
                raise ValueError('invalid capture length')
            frame = fh.read(caplen)
            if len(frame) != caplen:
                raise ValueError('truncated pcap frame')
            yield frame, origlen
    return link, records()

def verify_details(directory: Path) -> dict:
    """Check capture limits before extraction and retain five failure locations.

    Hosted Ethernet files may contain a client ClientHello prefix. Demo and
    loopback captures use tighter limits, so each path is checked separately.
    """
    result = {'loopback_files': 0, 'loopback_frames': 0, 'network_files': 0,
              'network_frames': 0, 'failures': 0, 'failure_types': {}, 'examples': []}
    def fail(path, number, reason):
        result['failures'] += 1
        result['failure_types'][reason] = result['failure_types'].get(reason, 0) + 1
        if len(result['examples']) < 5:
            result['examples'].append({'file': str(path), 'frame': number, 'reason': reason})
    for path in sorted(directory.glob('*.pcap')):
        try:
            with path.open('rb') as fh:
                link, records = _pcap_records(fh)
                raw_demo = link == RAW_IP_LINK and is_netbird_capture(path)
                if (is_netbird_capture(path) and not raw_demo) or (link not in (0, 108, 1) and not raw_demo):
                    fail(path, 0, 'unsupported_link_type')
                    continue
                kind = 'network' if link == 1 or raw_demo else 'loopback'
                raw_version = netbird_pcap_version(path) if raw_demo else 0
                result[kind + '_files'] += 1
                for number, (frame, origlen) in enumerate(records, 1):
                    result[kind + '_frames'] += 1
                    if raw_demo:
                        try:
                            boundary = raw_demo_tcp_boundary(frame, raw_version)
                            reason = 'demo_tcp_payload' if len(frame) > boundary else None
                        except ValueError as exc:
                            reason = str(exc)
                    elif kind == 'network':
                        reason = _demo_failure(frame) if path.name.startswith(('demo-ipv4_', 'demo-ipv6_')) else _network_failure(frame, origlen)
                    else:
                        try:
                            raw = frame[4:]
                            v = raw[0] >> 4
                            if v == 4:
                                iplen = (raw[0] & 15) * 4
                                if iplen < 20 or len(raw) < iplen + 14 or raw[9] != 6:
                                    raise ValueError()
                            elif v == 6:
                                iplen = 40
                                if len(raw) < iplen + 14 or raw[6] != 6:
                                    raise ValueError()
                            else:
                                raise ValueError()
                            reason = 'loopback_payload_or_extra_bytes' if len(frame) > 4 + iplen + 14 else None
                        except (IndexError, ValueError):
                            reason = 'invalid_loopback_frame'
                    if reason:
                        fail(path, number, reason)
        except (OSError, ValueError, dpkt.dpkt.Error) as exc:
            fail(path, 0, 'unreadable_pcap')
    return result


def verify(directory: Path) -> tuple[int, int, int]:
    """Return total supported files, frames and failures (legacy interface)."""
    result = verify_details(directory)
    return (result['loopback_files'] + result['network_files'],
            result['loopback_frames'] + result['network_frames'], result['failures'])

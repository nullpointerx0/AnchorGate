"""Sanitize closed Wi-Fi pcaps and verify loopback capture limits."""
from __future__ import annotations

import os
import struct
import time
from pathlib import Path
import dpkt
from anchorgate.capture import _is_tls_handshake


def sanitize_file(source: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    temporary = dest.with_suffix('.pcap.part')
    with source.open('rb') as src, temporary.open('wb') as out:
        header = src.read(24)
        if len(header) != 24 or header[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
            raise ValueError(f'invalid pcap: {source}')
        endian = '<' if header[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        if struct.unpack(endian + 'I', header[20:24])[0] != 1:
            raise ValueError(f'unsupported Wi-Fi link type: {source}')
        out.write(header)
        while record := src.read(16):
            if len(record) != 16:
                raise ValueError(f'incomplete record: {source}')
            sec, frac, caplen, origlen = struct.unpack(endian + 'IIII', record)
            frame = src.read(caplen)
            if len(frame) != caplen:
                raise ValueError(f'incomplete frame: {source}')
            if not _is_tls_handshake(frame):
                # Preserve only actual headers; a fixed 96-byte snap can contain payload.
                if len(frame) < 34 or frame[12:14] != b'\x08\x00':
                    frame = frame[:14]
                else:
                    iplen = (frame[14] & 15) * 4
                    tcp = 14 + iplen
                    if frame[23] != 6 or len(frame) < tcp + 13:
                        frame = frame[:14 + iplen]
                    else:
                        frame = frame[:tcp + (frame[tcp + 12] >> 4) * 4]
            out.write(struct.pack(endian + 'IIII', sec, frac, len(frame), origlen))
            out.write(frame)
    os.replace(temporary, dest)
    source.unlink()


def sanitize_directory(source: Path, dest: Path, include_newest: bool = False) -> int:
    files = sorted(source.glob('*.pcap'), key=lambda p: (p.stat().st_mtime_ns, p.name))
    if not include_newest:
        files = files[:-1]
    for file in files:
        sanitize_file(file, dest / file.name)
    return len(files)


def verify(directory: Path) -> tuple[int, int, int]:
    files = frames = failures = 0
    for path in sorted(directory.glob('*.pcap')):
        with path.open('rb') as fh:
            reader = dpkt.pcap.Reader(fh)
            if reader.datalink() not in (0, 108):
                if path.name.startswith('loopback'):
                    failures += 1
                continue
            files += 1
            for _, frame in reader:
                frames += 1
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
                    if len(frame) > 4 + iplen + 14:
                        raise ValueError()
                except (IndexError, ValueError):
                    failures += 1
    return files, frames, failures

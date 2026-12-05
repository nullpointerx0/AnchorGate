"""Minimal TLS ClientHello parser: extracts the SNI (server name) and nothing else."""

from __future__ import annotations


def parse_sni(payload: bytes) -> str | None:
    """Return the server_name from a TLS ClientHello record, or None if absent or malformed."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        p = 5 + 4  # record header + handshake header
        p += 2 + 32  # client version + random
        sid_len = payload[p]
        p += 1 + sid_len
        cs_len = int.from_bytes(payload[p : p + 2], "big")
        p += 2 + cs_len
        comp_len = payload[p]
        p += 1 + comp_len
        ext_total = int.from_bytes(payload[p : p + 2], "big")
        p += 2
        end = min(len(payload), p + ext_total)
        while p + 4 <= end:
            etype = int.from_bytes(payload[p : p + 2], "big")
            elen = int.from_bytes(payload[p + 2 : p + 4], "big")
            p += 4
            if etype == 0x0000:  # server_name
                q = p + 2  # skip list length
                name_type = payload[q]
                name_len = int.from_bytes(payload[q + 1 : q + 3], "big")
                if name_type == 0:
                    return payload[q + 3 : q + 3 + name_len].decode("ascii", "ignore").lower()
                return None
            p += elen
    except (IndexError, ValueError):
        return None
    return None

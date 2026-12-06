"""Match anchor records to observed process connections."""
from __future__ import annotations


def match_anchors(anchors: list[dict], records: list[dict]) -> tuple[list[dict | None], int]:
    """Return matches and the number matched by the missing-local-port fallback."""
    matches = []
    fallback_count = 0
    for anchor in anchors:
        pid = anchor.get("pid", 0)
        lport = anchor.get("lport", 0)
        rport = anchor.get("rport", 0)
        lower = anchor["ts_start"] - (3600 if lport else 5)
        candidates = [row for row in records if pid and row.get("pid") == pid
                      and lower <= row.get("ts", 0) <= anchor["ts_end"] + 2
                      and (not rport or row.get("rport") == rport)
                      and ((lport and row.get("lport") == lport) or (not lport and rport))]
        match = (max(candidates, key=lambda r: r["ts"]) if lport else
                 min(candidates, key=lambda r: abs(r["ts"] - anchor["ts_start"]))) if candidates else None
        if match and not lport:
            fallback_count += 1
        matches.append(match)
    return matches, fallback_count

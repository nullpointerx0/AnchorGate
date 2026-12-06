"""Process-name coverage for captured flows."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import pandas as pd


def report(flows_path: str, proclog_path: str) -> None:
    flows = pd.read_csv(flows_path)
    records = []
    for path in Path(proclog_path).glob("*.jsonl"):
        with path.open(encoding="utf-8") as fh:
            records.extend(json.loads(line) for line in fh if line.strip())
    totals = {kind: [0, 0, 0, 0] for kind in ("local", "hosted")}
    for flow in flows.to_dict("records"):
        try:
            kind = "local" if ipaddress.ip_address(flow["server_ip"]).is_loopback else "hosted"
        except ValueError:
            kind = "hosted"
        matches = [r for r in records if r.get("lport") not in (11434, 18080)
                   and r.get("raddr") == flow["server_ip"]
                   and r.get("lport") == flow["client_port"] and r.get("rport") == flow["server_port"]
                   and flow["start_ts"] - 3600 <= r.get("ts", 0) <= flow["start_ts"] + 2]
        matched = max(matches, key=lambda r: r["ts"], default={})
        named = bool(matched.get("process_name"))
        size = int(flow["bytes_up"] + flow["bytes_down"])
        t = totals[kind]
        t[0] += 1
        t[1] += int(named)
        t[2] += size
        t[3] += size if named else 0
    for kind, (count, named, size, named_bytes) in totals.items():
        print(f"{kind}: flows={named}/{count} ({named / count:.1%}) bytes={named_bytes}/{size} ({named_bytes / size:.1%})" if count and size else f"{kind}: flows={named}/{count} bytes={named_bytes}/{size} (no denominator)")

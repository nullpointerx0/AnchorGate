"""Process-name coverage for captured flows."""
from __future__ import annotations

import ipaddress
import pandas as pd
from anchorgate.config import Settings
from anchorgate.host import attribute_flows, load_proclog


def report(flows_path: str, proclog_path: str) -> None:
    attribution = Settings().attribution
    flows = attribute_flows(pd.read_csv(flows_path), pd.DataFrame(), load_proclog(proclog_path), attribution)
    totals = {kind: [0, 0, 0, 0] for kind in ("local", "hosted")}
    for flow in flows.to_dict("records"):
        try:
            kind = "local" if ipaddress.ip_address(flow["server_ip"]).is_loopback else "hosted"
        except ValueError:
            kind = "hosted"
        named = flow["process_name"] != "unknown"
        size = int(flow["bytes_up"] + flow["bytes_down"])
        t = totals[kind]
        t[0] += 1
        t[1] += int(named)
        t[2] += size
        t[3] += size if named else 0
    for kind, (count, named, size, named_bytes) in totals.items():
        print(f"{kind}: flows={named}/{count} ({named / count:.1%}) bytes={named_bytes}/{size} ({named_bytes / size:.1%})" if count and size else f"{kind}: flows={named}/{count} bytes={named_bytes}/{size} (no denominator)")

"""Host flow attribution from lab anchors and local connection observations."""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd


def load_proclog(path: str | Path) -> list[dict]:
    records = []
    for file in sorted(Path(path).glob('*.jsonl')):
        with file.open(encoding='utf-8') as fh:
            for line in fh:
                if line.strip():
                    records.append(json.loads(line))
    return records


def attribute_flows(flows: pd.DataFrame, anchors: pd.DataFrame, records: list[dict]) -> pd.DataFrame:
    """Attribute anchors first, then client-side process observations."""
    out = flows.copy()
    rows = []
    for flow in flows.to_dict('records'):
        candidates = anchors[(anchors.lport == flow['client_port']) & (anchors.lport > 0)
                             & (anchors.rport == flow['server_port'])
                             & (anchors.ts_start <= flow['end_ts'] + 1)
                             & (anchors.ts_end >= flow['start_ts'] - 1)] if not anchors.empty else anchors
        identities = {(int(a.pid), a.actor, a.label) for a in candidates.itertuples() if a.pid}
        if len(identities) == 1:
            pid, actor, label = identities.pop()
            rows.append((pid, actor, label, actor, len(candidates)))
        elif len(identities) > 1:
            rows.append((0, 'unknown', '', '', 0))
        else:
            matches = [r for r in records if r.get('lport') not in (11434, 18080)
                       and r.get('lport') == flow['client_port'] and r.get('rport') == flow['server_port']
                       and flow['start_ts'] - 3600 <= r.get('ts', 0) <= flow['start_ts'] + 2
                       and r.get('raddr') == flow['server_ip']]
            match = max(matches, key=lambda r: r['ts'], default={})
            rows.append((int(match.get('pid') or 0), match.get('process_name') or 'unknown', '', '', 0))
    for i, name in enumerate(('pid', 'process_name', 'anchor_label', 'anchor_actor', 'n_anchors')):
        out[name] = [row[i] for row in rows]
    return out

"""Join captured traffic to process observations before session construction.

Local flows use the process log; demo packets can use a device's corrected
connection observations. Anchors are reserved for labeling, not attribution.
"""
from __future__ import annotations

import json
from bisect import bisect_right
from pathlib import Path

import pandas as pd


def load_proclog(path: str | Path) -> list[dict]:
    """Load observations that can identify owners of captured connections."""
    records = []
    for file in sorted(Path(path).glob('*.jsonl')):
        with file.open(encoding='utf-8') as fh:
            for line in fh:
                if line.strip():
                    records.append(json.loads(line))
    return records


def attribute_flows(flows: pd.DataFrame, anchors: pd.DataFrame, records: list[dict]) -> pd.DataFrame:
    """Choose the latest matching local process observation; ignore anchors.

    A bounded history helps with keep-alive connections while limiting stale
    matches when a client port is reused.
    """
    out = flows.copy()
    rows = []
    for flow in flows.to_dict('records'):
        matches = [r for r in records if r.get('lport') not in (11434, 18080)
                   and r.get('lport') == flow['client_port'] and r.get('rport') == flow['server_port']
                   and flow['start_ts'] - 3600 <= r.get('ts', 0) <= flow['start_ts'] + 2
                   and r.get('raddr') == flow['server_ip']]
        match = max(matches, key=lambda r: r['ts'], default={})
        rows.append((int(match.get('pid') or 0), match.get('process_name') or 'unknown', '', '', 0))
    for i, name in enumerate(('pid', 'process_name', 'anchor_label', 'anchor_actor', 'n_anchors')):
        out[name] = [row[i] for row in rows]
    return out


def attribute_device_packets(packets: pd.DataFrame, records: list[dict], devices: list[dict], gateway_id: str) -> pd.DataFrame:
    """Attribute each packet using corrected device observations and the latest tuple match.

    The join uses client IP and port plus remote IP and port, with timestamps
    already corrected to gateway time. Packet-level lookup helps distinguish
    port reuse; local packets retain host-process attribution.
    """
    out = packets.copy()
    index = {}
    device_by_ip = {}
    for device in devices:
        device_by_ip.setdefault(device['ip'], set()).add(device['device_id'])
    for record in records:
        key = (record['laddr'], int(record['lport']), record['raddr'], int(record['rport']))
        index.setdefault(key, []).append(record)
    timestamps = {}
    for key, values in index.items():
        values.sort(key=lambda value: value['ts'])
        timestamps[key] = [value['ts'] for value in values]
    identities = []
    for row in out.itertuples(index=False):
        ids = device_by_ip.get(row.client_ip, set())
        if not ids:
            identities.append((gateway_id, row.pid, row.process_name))
            continue
        key = (row.client_ip, int(row.client_port), row.server_ip, int(row.server_port))
        values = index.get(key, [])
        # Prefer the latest eligible observation so an older owner does not
        # win when the same connection tuple is reused.
        i = bisect_right(timestamps.get(key, []), row.ts + 2) - 1
        match = values[i] if i >= 0 and values[i]['ts'] >= row.ts - 3600 else None
        if match and match['device_id'] in ids:
            identities.append((match['device_id'], match['pid'], match['process_name']))
        else:
            identities.append((next(iter(ids)) if len(ids) == 1 else 'unknown-device', 0, 'unknown'))
    out['device_id'] = [r[0] for r in identities]
    out['pid'] = [r[1] for r in identities]
    out['process_name'] = [r[2] for r in identities]
    return out

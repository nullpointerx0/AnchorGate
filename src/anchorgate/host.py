"""Join captured traffic to process observations before session construction.

Local flows use the process log; demo packets can use a device's corrected
connection observations. Anchors are reserved for labeling, not attribution.
"""
from __future__ import annotations

import json
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path

import pandas as pd
from anchorgate.tcp_observation import is_named


def load_proclog(path: str | Path) -> list[dict]:
    """Load observations that can identify owners of captured connections."""
    records = []
    for file in sorted(Path(path).glob('*.jsonl')):
        with file.open(encoding='utf-8') as fh:
            for line in fh:
                if line.strip():
                    records.append(json.loads(line))
    return records


def _index(records: list[dict]) -> dict:
    legacy = defaultdict(list)
    bounded = defaultdict(dict)
    for record in records:
        if not is_named(record.get("pid"), record.get("process_name")):
            continue
        key = (record.get("laddr"), record.get("lport"), record.get("raddr"), record.get("rport"))
        if record.get("seen_until") is None:
            legacy[key].append(record)
        else:
            identity = (record.get("device_id"), record["ts"], record["pid"], record["process_name"])
            previous = bounded[key].get(identity)
            if previous is None or record["seen_until"] > previous["seen_until"]:
                bounded[key][identity] = record
    return {key: (list(bounded[key].values()), sorted(legacy[key], key=lambda r: r["ts"]))
            for key in legacy.keys() | bounded.keys()}


def _owners(records: list[dict], start: float, end: float) -> dict:
    return {(r.get("device_id"), r.get("pid"), r["process_name"]): r for r in records
            if r["ts"] <= end and r["seen_until"] >= start}


def _legacy_match(records: list[dict], ts: float) -> dict:
    i = bisect_right(records, ts + 2, key=lambda r: r["ts"]) - 1
    return records[i] if i >= 0 and records[i]["ts"] >= ts - 3600 else {}


def attribute_flows(flows: pd.DataFrame, anchors: pd.DataFrame, records: list[dict]) -> pd.DataFrame:
    """Use a named TCP owner observed during the flow, without consulting anchors.

    Legacy logs lack lifetime bounds and keep their historical time lookup.
    """
    out = flows.copy()
    index = _index(records)
    rows = []
    for flow in flows.to_dict('records'):
        port = flow['client_port']
        suffix = (port, flow['server_ip'], flow['server_port'])
        match = {}
        if port not in (11434, 18080):
            current, legacy = index.get((flow.get('client_ip'), *suffix), ([], []))
            start, end = flow['start_ts'], flow.get('end_ts', flow['start_ts'])
            if current:
                owners = _owners(current, start, end)
                if len(owners) == 1:
                    match = next(iter(owners.values()))
            if not current or end < min(r['ts'] for r in current):
                match = _legacy_match(legacy, start)
                if flow.get('client_ip') is not None:
                    missing_ip = _legacy_match(index.get((None, *suffix), ([], []))[1], start)
                    if missing_ip and (not match or missing_ip['ts'] > match['ts']):
                        match = missing_ip
        rows.append((int(match.get('pid') or 0), match.get('process_name') or 'unknown', '', '', 0))
    for i, name in enumerate(('pid', 'process_name', 'anchor_label', 'anchor_actor', 'n_anchors')):
        out[name] = [row[i] for row in rows]
    return out


def attribute_device_packets(packets: pd.DataFrame, records: list[dict], devices: list[dict], gateway_id: str) -> pd.DataFrame:
    """Attribute packets from clock-corrected device observations.

    When two owners overlap an aggregate flow, only packets within a single
    observed lifetime receive a device owner. Local packets keep host attribution.
    """
    out = packets.copy()
    index = _index(records)
    device_by_ip = {}
    for device in devices:
        device_by_ip.setdefault(device['ip'], set()).add(device['device_id'])
    flow_times = {}
    if 'flow_key' in out and any(r.get("seen_until") is not None for r in records):
        flow_times = out.groupby('flow_key')['ts'].agg(['min', 'max'])
        flow_times = {key: (start, end) for key, start, end in flow_times.itertuples()}
    flow_matches, device_records = {}, {}
    identities = []
    for row in out.itertuples(index=False):
        ids = device_by_ip.get(row.client_ip, set())
        if not ids:
            identities.append((gateway_id, row.pid, row.process_name))
            continue
        key = (row.client_ip, int(row.client_port), row.server_ip, int(row.server_port))
        if key not in device_records:
            current, legacy = index.get(key, ([], []))
            device_records[key] = ([r for r in current if r['device_id'] in ids],
                                   [r for r in legacy if r['device_id'] in ids])
        current, legacy = device_records[key]
        match = {}
        before_current = not current
        if current:
            flow_key = getattr(row, 'flow_key', None)
            bounds = flow_times.get(flow_key, (row.ts, row.ts))
            if flow_key is not None:
                if flow_key not in flow_matches:
                    flow_matches[flow_key] = _owners(current, *bounds)
                owners = flow_matches[flow_key]
            else:
                owners = _owners(current, *bounds)
            if len(owners) > 1:
                owners = _owners(current, row.ts, row.ts)
            match = next(iter(owners.values())) if len(owners) == 1 else {}
            before_current = bounds[1] < min(r['ts'] for r in current)
        if before_current:
            match = _legacy_match(legacy, row.ts)
        if match:
            identities.append((match['device_id'], match['pid'], match['process_name']))
        else:
            identities.append((next(iter(ids)) if len(ids) == 1 else 'unknown-device', 0, 'unknown'))
    out['device_id'] = [r[0] for r in identities]
    out['pid'] = [r[1] for r in identities]
    out['process_name'] = [r[2] for r in identities]
    return out

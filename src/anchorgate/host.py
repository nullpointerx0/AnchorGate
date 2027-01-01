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
from anchorgate import legacy_attribution
from anchorgate.config import join_mode
from anchorgate.tcp_observation import is_named


# Keep the historical two-second late allowance and apply it in both directions
# for capture clock drift and error in the device's midpoint offset estimate.
OWNERSHIP_TIME_TOLERANCE_S = 2.0


def load_proclog(path: str | Path) -> list[dict]:
    """Load observations that can identify owners of captured connections."""
    records = []
    for file in sorted(Path(path).glob('*.jsonl')):
        with file.open(encoding='utf-8') as fh:
            for line in fh:
                if line.strip():
                    records.append(json.loads(line))
    return records


def records_for(records: list[dict], attribution: str) -> list[dict]:
    """The records one attribution reads.

    A "both" recording tags each record with the sampler that made it. Untagged
    records come from a single logger: the older one writes no ``seen_until``.
    Lifetime attribution also reads untagged older records, as it always has.
    """
    if join_mode(attribution) == "legacy":
        return [r for r in records if r.get("observer") == "legacy"
                or (r.get("observer") is None and r.get("seen_until") is None)]
    return [r for r in records if r.get("observer") != "legacy"]


def has_stream(records: list[dict], attribution: str) -> bool:
    """Whether any record was made by that attribution's own sampler."""
    mode = join_mode(attribution)
    return any(r.get("observer") == mode
               or (r.get("observer") is None and (r.get("seen_until") is None) == (mode == "legacy"))
               for r in records)


def _index(records: list[dict]) -> tuple[dict, dict]:
    legacy = defaultdict(list)
    bounded = defaultdict(dict)
    bounded_since = {}
    for record in records:
        if not is_named(record.get("pid"), record.get("process_name")):
            continue
        key = (record.get("laddr"), record.get("lport"), record.get("raddr"), record.get("rport"))
        if record.get("seen_until") is None:
            legacy[key].append(record)
        else:
            device, ts = record.get("device_id"), record["ts"]
            bounded_since[device] = min(ts, bounded_since.get(device, ts))
            identity = (device, ts, record["pid"], record["process_name"])
            previous = bounded[key].get(identity)
            if previous is None or record["seen_until"] > previous["seen_until"]:
                bounded[key][identity] = record
    index = {key: (list(bounded[key].values()), sorted(legacy[key], key=lambda r: r["ts"]))
             for key in legacy.keys() | bounded.keys()}
    return index, bounded_since


def _owners(records: list[dict], start: float, end: float) -> tuple[dict, bool]:
    exact, nearby = {}, {}
    for record in records:
        distance = max(record["ts"] - end, start - record["seen_until"], 0)
        if distance > OWNERSHIP_TIME_TOLERANCE_S:
            continue
        owner = (record.get("device_id"), record["pid"], record["process_name"])
        if distance == 0:
            exact[owner] = record
        elif owner not in nearby or distance < nearby[owner][0]:
            nearby[owner] = (distance, record)
    if exact:
        return exact, True
    return {owner: record for owner, (_, record) in nearby.items()}, False


def _legacy_match(records: list[dict], start: float, end: float, bounded_since: dict) -> dict:
    latest = bisect_right(records, start + OWNERSHIP_TIME_TOLERANCE_S, key=lambda r: r["ts"])
    for i in range(latest - 1, -1, -1):
        record = records[i]
        if record["ts"] < start - 3600:
            break
        cutoff = bounded_since.get(record.get("device_id"), float("inf"))
        if end + OWNERSHIP_TIME_TOLERANCE_S < cutoff:
            return record
    return {}


def attribute_flows(flows: pd.DataFrame, anchors: pd.DataFrame, records: list[dict],
                    attribution: str = "legacy") -> pd.DataFrame:
    """Give each flow a process owner from the process log; anchors are ignored."""
    records = records_for(records, attribution)
    if join_mode(attribution) == "legacy":
        return legacy_attribution.attribute_flows(flows, anchors, records)
    return _lifetime_flows(flows, records)


def _lifetime_flows(flows: pd.DataFrame, records: list[dict]) -> pd.DataFrame:
    """Match a unique named TCP owner, preferring exact lifetime overlap."""
    out = flows.copy()
    index, bounded_since = _index(records)
    rows = []
    for flow in flows.to_dict('records'):
        port = flow['client_port']
        suffix = (port, flow['server_ip'], flow['server_port'])
        match = {}
        if port not in (11434, 18080):
            current, legacy = index.get((flow.get('client_ip'), *suffix), ([], []))
            start, end = flow['start_ts'], flow.get('end_ts', flow['start_ts'])
            owners, _ = _owners(current, start, end)
            if len(owners) == 1:
                match = next(iter(owners.values()))
            elif not owners:
                match = _legacy_match(legacy, start, end, bounded_since)
                if flow.get('client_ip') is not None:
                    missing_ip = _legacy_match(index.get((None, *suffix), ([], []))[1],
                                               start, end, bounded_since)
                    if missing_ip and (not match or missing_ip['ts'] > match['ts']):
                        match = missing_ip
        rows.append((int(match.get('pid') or 0), match.get('process_name') or 'unknown', '', '', 0))
    for i, name in enumerate(('pid', 'process_name', 'anchor_label', 'anchor_actor', 'n_anchors')):
        out[name] = [row[i] for row in rows]
    return out


def attribute_device_packets(packets: pd.DataFrame, records: list[dict], devices: list[dict], gateway_id: str,
                             attribution: str = "legacy", *, extra_gateways: frozenset[str] = frozenset()) -> pd.DataFrame:
    """Give device packets an owner from clock-corrected device observations; local packets keep theirs."""
    records = records_for([r for r in records if r.get('rport') != 443 or r['raddr'] in extra_gateways], attribution)
    if join_mode(attribution) == "legacy":
        return legacy_attribution.attribute_device_packets(packets, records, devices, gateway_id)
    return _lifetime_device_packets(packets, records, devices, gateway_id)


def _lifetime_device_packets(packets: pd.DataFrame, records: list[dict], devices: list[dict], gateway_id: str) -> pd.DataFrame:
    """Attribute packets from clock-corrected device observations.

    When multiple owners overlap an aggregate flow, match each packet by time.
    Local packets keep host attribution.
    """
    out = packets.copy()
    index, bounded_since = _index(records)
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
        flow_key = getattr(row, 'flow_key', None)
        bounds = flow_times.get(flow_key, (row.ts, row.ts))
        if flow_key is not None and current:
            if flow_key not in flow_matches:
                flow_matches[flow_key] = _owners(current, *bounds)
            owners, exact = flow_matches[flow_key]
        else:
            owners, exact = _owners(current, *bounds)
        match = {}
        if owners:
            if exact and len(owners) > 1:
                owners, _ = _owners(current, row.ts, row.ts)
            if len(owners) == 1:
                match = next(iter(owners.values()))
        else:
            match = _legacy_match(legacy, row.ts, bounds[1], bounded_since)
        if match:
            identities.append((match['device_id'], match['pid'], match['process_name']))
        else:
            identities.append((next(iter(ids)) if len(ids) == 1 else 'unknown-device', 0, 'unknown'))
    out['device_id'] = [r[0] for r in identities]
    out['pid'] = [r[1] for r in identities]
    out['process_name'] = [r[2] for r in identities]
    return out

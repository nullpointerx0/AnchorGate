"""Rebuild and label archived Docker demo sessions for offline evaluation."""
from __future__ import annotations

import json
import re
import warnings
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import pandas as pd

from anchorgate.config import Settings, join_mode
from anchorgate.dashboard_data import group_packets, timeline
from anchorgate.features.flows import build_flows, load_pcaps
from anchorgate.features.sessions import build_sessions
from anchorgate.host import attribute_device_packets, attribute_flows, load_proclog, records_for
from anchorgate.labeling import load_anchors
from anchorgate.store import Store

CLIENTS = {
    "emulator-a": ("A", "172.30.0.13"), "emulator-b": ("B", "172.30.0.14"),
    "emulator-c": ("C", "172.30.0.15"), "lookalike-l1": ("L1", "172.30.0.18"),
    "lookalike-l2": ("L2", "172.30.0.16"), "lookalike-l3": ("L3", "172.30.0.19"),
    "opencode": ("OpenCode", "172.30.0.11"), "ollama-chat": ("plain prompts", "172.30.0.12"),
}
BENIGN_PROGRAMS = {"opencode": "opencode", "ollama-chat": "ollama"}
LABEL_COLUMNS = ("client", "label", "label_source", "subtype", "cycle", "run_id", "full_window")


@dataclass
class Cycle:
    path: Path
    runs: list[dict]
    packets: pd.DataFrame
    sessions: pd.DataFrame


def _cycle_key(path: Path) -> int | str:
    match = re.fullmatch(r"cycle-(\d+)", path.name)
    return int(match[1]) if match else path.name


def _runs_for(path: Path, runs: list[dict]) -> list[dict]:
    keys = (str(_cycle_key(path)), path.name)
    return [run for run in runs if str(run.get("cycle")) in keys]


def _settings(window_s: float, attribution: str = "legacy", records: tuple | list = ()) -> Settings:
    endpoints = {"172.30.0.2:11434"}
    endpoints.update(f"{row['raddr']}:11434" for row in records_for(records, attribution) if row["rport"] == 11434)
    return Settings(session_key="process", window_s=window_s, burst_gap_s=0.25,
                    attribution=attribution, ai_endpoints=sorted(endpoints))


def _archived_runs(path: Path, db_runs: list[dict], packets: pd.DataFrame) -> list[dict]:
    for log in (path / "runs.jsonl", path.parent / "runs.jsonl"):
        if log.is_file():
            return [json.loads(line) for line in log.read_text(encoding="utf-8-sig").splitlines() if line.strip()]
    key = _cycle_key(path)
    runs = []
    for run in db_runs:
        device = run["device_id"]
        if device in CLIENTS:
            client, _ = CLIENTS[device]
            runs.append(dict(run, cycle=key, client=client, label=client if client in ("A", "B", "C") else "benign",
                             subtype=client if client.startswith("L") else ""))
    # Older feasibility archives have no orchestrator log for the two benign clients.
    for device in BENIGN_PROGRAMS:
        observed = packets[packets.device_id == device]
        if not observed.empty:
            runs.append(dict(cycle=key, client=CLIENTS[device][0], device_id=device, label="benign",
                             start=float(observed.ts.min()), end=float(observed.ts.max()),
                             run_id=f"{key}:{device}", subtype=""))
    return runs


def _labels(cycle: Cycle, sessions: pd.DataFrame, offsets: dict) -> pd.DataFrame:
    runs_by_device = defaultdict(list)
    for run in _runs_for(cycle.path, cycle.runs):
        if run.get("start") is not None and run.get("end") is not None and run["start"] <= run["end"]:
            runs_by_device[run["device_id"]].append(run)
    anchors = {}
    for device in runs_by_device.keys() & (CLIENTS.keys() - BENIGN_PROGRAMS.keys()):
        frame = load_anchors(cycle.path / device / "anchors")
        offset = offsets.get(device, 0.0)
        frame["ts_start"] += offset
        frame["ts_end"] += offset
        anchors[device] = frame
    devices_by_ip = {ip: device for device, (_, ip) in CLIENTS.items()}
    indices, labels = [], []
    for index, row in enumerate(sessions.itertuples(index=False)):
        device = row.device_id if row.device_id in CLIENTS else devices_by_ip.get(row.client_ip)
        matches = [run for run in runs_by_device.get(device, ())
                   if row.window_start <= run["end"] and run["start"] < row.window_end]
        if len(matches) != 1:
            if matches:
                raise ValueError(f"multiple runs overlap session {row.session_id}")
            continue
        run = matches[0]
        full_window = run["start"] <= row.window_start and row.window_end <= run["end"] + 5
        label, source = "", ""
        subtype = run.get("subtype", "")
        frame = anchors.get(device)
        if frame is not None and not frame.empty:
            matching = frame[(frame.run_id == run["run_id"]) & (frame.src_ip == row.client_ip)
                             & (frame.ts_end >= row.window_start) & (frame.ts_start < row.window_end)]
            if not matching.empty:
                label = matching.label.value_counts(sort=True).index[0]
                source = "anchor"
                subtypes = matching.loc[(matching.label == label) & (matching.subtype != ""), "subtype"]
                if not subtypes.empty:
                    subtype = subtypes.value_counts().index[0]
        if not source and device in BENIGN_PROGRAMS:
            if row.device_id == device and row.process_name == BENIGN_PROGRAMS[device]:
                label, source = "benign", "process_name"
        elif not source and full_window and row.device_id == device and row.process_name == "python3":
            if row.pid and row.pid == run.get("pid"):
                label, source = run["label"], "run_window"
        indices.append(index)
        labels.append((run["client"], label, source, subtype, run["cycle"], run["run_id"], full_window))
    metadata = pd.DataFrame(labels, columns=LABEL_COLUMNS).astype({"full_window": bool})
    return pd.concat([sessions.iloc[indices].reset_index(drop=True), metadata], axis=1)


def sessions_from_packets(cycle: Cycle, packets: pd.DataFrame, window_s: float = 60.0) -> pd.DataFrame:
    """Rebuild features and reapply the original labels after packet sizes change."""
    attrs = cycle.packets.attrs
    settings = _settings(window_s)
    settings.ai_endpoints = attrs.get("ai_endpoints", settings.ai_endpoints)
    return _labels(cycle, build_sessions(packets, settings), attrs.get("clock_offsets", {}))


def _comparison(stored: pd.DataFrame, sessions: pd.DataFrame, packets: pd.DataFrame, window_s: float) -> list[str]:
    live = stored.set_index("session_id")
    replay = sessions.set_index("session_id")
    missing, new = live.index.difference(replay.index), replay.index.difference(live.index)
    groups = group_packets(packets, window_s)
    changed = 0
    for key in live.index.intersection(replay.index):
        row, original = replay.loc[key], live.loc[key]
        fields = ("device_id", "client_ip", "pid", "process_name", "window_start", "window_end")
        if (any(row[field] != original[field] for field in fields)
                or (original.packet_timeline and timeline(groups[key], row.window_start)
                    != json.loads(original.packet_timeline))):
            changed += 1
    if len(missing) or len(new) or changed:
        return [f"{len(missing)} live-only, {len(new)} replay-only, {changed} changed of {len(live)} live sessions"]
    return []


def load_cycle(cycle_dir: str | Path, runs: list[dict] | None = None, attribution: str = "legacy",
               window_s: float = 60.0) -> Cycle:
    """Read a stopped cycle without modifying the original database or captures."""
    path = Path(cycle_dir)
    databases = list(path.glob("demo-*.sqlite"))
    if len(databases) != 1:
        raise ValueError(f"expected one demo database in {path}")
    store = Store(databases[0], readonly=True)
    with closing(store.conn) as conn:
        stored = pd.read_sql_query("SELECT * FROM sessions", conn)
        processed = [row[0] for row in conn.execute("SELECT path FROM processed_files")]
        devices, records, db_runs = store.devices(), store.device_records(), store.device_runs()
    captures = sorted({path / "pcap" / PurePosixPath(name.replace("\\", "/")).name for name in processed})
    missing = [capture for capture in captures if not capture.is_file()]
    if missing:
        raise FileNotFoundError(f"missing {len(missing)} processed captures, first: {missing[0]}")
    settings = _settings(window_s, attribution, records)
    packets = load_pcaps(captures, settings.tls_ports)
    device_ids = {row["device_id"] for row in devices}
    gateway_ids = set(stored.device_id.dropna()) - device_ids
    if len(gateway_ids) > 1:
        raise ValueError(f"multiple gateway identities in {path}")
    if not packets.empty:
        flows = attribute_flows(build_flows(packets), pd.DataFrame(), load_proclog(path / "proclog"), attribution)
        packets = packets.merge(flows[["flow_key", "pid", "process_name"]], on="flow_key", validate="many_to_one")
        packets = attribute_device_packets(packets, records, devices, next(iter(gateway_ids), "gateway"), attribution)
    else:
        packets = packets.assign(device_id=pd.Series(dtype=str), pid=pd.Series(dtype=int), process_name=pd.Series(dtype=str))
    if runs is None:
        runs = _archived_runs(path, db_runs, packets)
    own_runs = _runs_for(path, runs)
    packets.attrs.update(clock_offsets={row["device_id"]: row["clock_offset"] for row in devices},
                         ai_endpoints=settings.ai_endpoints)
    sessions = build_sessions(packets, settings)
    if join_mode(attribution) == "legacy" and window_s == 60.0:
        mismatch = _comparison(stored, sessions, packets, window_s)
        if mismatch:
            warnings.warn(f"{path.name} session replay mismatch: {mismatch[0]}", RuntimeWarning, stacklevel=2)
    cycle = Cycle(path, own_runs, packets, sessions)
    cycle.sessions = _labels(cycle, sessions, packets.attrs["clock_offsets"])
    return cycle

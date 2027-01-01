"""Rebuild and score one recorded run under both attributions, side by side.

A recording made with ``ANCHORGATE_ATTRIBUTION=both`` holds what each sampler
saw, so the same captures give one set of sessions per attribution. Every packet
goes through the live detection path; anchors are read only afterwards, to name
the role of a session in the result tables.
"""
from __future__ import annotations

import ipaddress
import json
import socket
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path
from typing import Sequence

import pandas as pd

from anchorgate.config import DEVICE_PORTS, Settings, join_mode
from anchorgate.detect import Detector
from anchorgate.features.flows import load_pcaps
from anchorgate.host import has_stream, load_proclog
from anchorgate.labeling import load_anchors
from anchorgate.store import Store

# Two copies of one observation differ only by the clock offset in force when each was corrected.
SAME_OBSERVATION_S = 0.25
# A sampler counts as running only if it saw something this close to the captured packets.
RUNNING_MARGIN_S = 5.0
RECORD_FIELDS = ("device_id", "ts", "pid", "process_name", "laddr", "lport", "raddr", "rport",
                 "seen_until", "observer")
SESSION_FIELDS = ["session_id", "device_id", "client_ip", "process_name", "pid", "window_start",
                  "window_end", "decision", "top_label", "outlier_score"]
VERDICTS = ("benign", "A", "B", "C", "undecided", "unknown")


def _rows(store: Store, table: str) -> list[dict]:
    with store._lock:
        return [dict(row) for row in store.conn.execute(f"SELECT * FROM {table}")]


def _capture_paths(recording: Path, processed: list[dict]) -> list[Path]:
    """The captures a gateway recording says it processed; its paths are relative to the repo root."""
    paths, missing = [], []
    roots = [Path.cwd(), *recording.resolve().parents]
    for row in processed:
        stored = Path(row["path"].replace("\\", "/"))
        found = next((root / stored for root in roots if (root / stored).is_file()), None)
        if found is None:
            missing.append(row["path"])
        else:
            paths.append(found)
    if missing:
        raise FileNotFoundError(f"{len(missing)} captures of the recording are missing, first: {missing[0]}")
    return sorted(set(paths))


def _device_log_records(sources: Sequence[str | Path], offsets: dict[str, float]) -> tuple[list[dict], list[str]]:
    """Read loggers' local copies and put their times on the gateway clock."""
    records, notes = [], []
    files = []
    for source in map(Path, sources):
        found = sorted(source.glob("*.jsonl")) if source.is_dir() else [source]
        if not found or not all(f.is_file() for f in found):
            raise FileNotFoundError(f"no device log at {source}")
        files.extend(found)
    for file in files:
        device, offset, waiting, rows = "", None, [], []
        for line in file.read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
            except ValueError:  # a logger ended in the middle of a line
                continue
            kind = entry.pop("type", "")
            if kind == "device":
                device = entry["device_id"]
            elif kind == "clock":
                offset = float(entry["offset"])
                rows.extend((row, offset) for row in waiting)
                waiting = []
            elif kind == "record":
                if offset is None:
                    waiting.append(entry)
                else:
                    rows.append((entry, offset))
        if waiting:
            fallback = offsets.get(device)
            if fallback is None:
                notes.append(f"{file.name}: no clock offset for {device}; its times are uncorrected")
            rows.extend((row, fallback or 0.0) for row in waiting)
        for row, shift in rows:
            row = dict(row, device_id=device, ts=row["ts"] + shift)
            if row.get("seen_until") is not None:
                row["seen_until"] += shift
            records.append(row)
    return records, notes


def _merge(stored: list[dict], local: list[dict]) -> tuple[list[dict], int]:
    """Add the observations that only a device's local copy has."""
    merged = [{field: row.get(field) for field in RECORD_FIELDS} for row in stored]
    index: dict[tuple, list] = defaultdict(list)

    def key(row):
        return tuple(row[f] for f in ("device_id", "observer", "pid", "laddr", "lport", "raddr", "rport"))

    for row in merged:
        index[key(row)].append((row["ts"], row))
    for entries in index.values():
        entries.sort(key=lambda entry: entry[0])
    added = 0
    for raw in local:
        row = {field: raw.get(field) for field in RECORD_FIELDS}
        entries = index[key(row)]
        at = bisect_left(entries, row["ts"], key=lambda entry: entry[0])
        near = [e for e in entries[max(at - 1, 0):at + 1] if abs(e[0] - row["ts"]) <= SAME_OBSERVATION_S]
        if near:
            other = min(near, key=lambda e: abs(e[0] - row["ts"]))[1]
            if row["seen_until"] is not None and other["seen_until"] is not None:
                other["seen_until"] = max(other["seen_until"], row["seen_until"])
            continue
        entries.insert(at, (row["ts"], row))
        merged.append(row)
        added += 1
    return merged, added


def _device_clients(packets: pd.DataFrame, extra_gateways: frozenset[str]) -> set[str]:
    """Addresses that used the gateway's model, sink or configured HTTPS endpoints."""
    https = (packets.server_port == 443) & packets.server_ip.isin(extra_gateways)
    rows = packets[packets.server_port.isin(DEVICE_PORTS) | https]
    return {client for client, server in zip(rows.client_ip, rows.server_ip)
            if client != server and not ipaddress.ip_address(client).is_loopback}


def _check_streams(attributions: Sequence[str], process_records: list[dict], device_records: list[dict],
                   devices: list[dict], packets: pd.DataFrame, allow_missing: bool,
                   extra_gateways: frozenset[str] = frozenset()) -> list[str]:
    """Each attribution needs records its own sampler made while the captures ran."""
    start = float(packets.ts.min()) - RUNNING_MARGIN_S
    end = float(packets.ts.max()) + RUNNING_MARGIN_S

    def in_run(record):
        first = record.get("ts", 0)
        return first <= end and (record.get("seen_until") or first) >= start

    process_records = [r for r in process_records if in_run(r)]
    by_device = defaultdict(list)
    for record in filter(in_run, device_records):
        by_device[record["device_id"]].append(record)
    # A registered device that sent traffic must be checked even if it recorded nothing.
    clients = set(packets.client_ip)
    for device in devices:
        if device["ip"] in clients:
            by_device[device["device_id"]]
    addresses = {d["ip"] for d in devices} | {r["laddr"] for records in by_device.values() for r in records}
    unlogged = sorted(_device_clients(packets, extra_gateways) - addresses)
    missing = []
    for attribution in attributions:
        if not has_stream(process_records, attribution):
            missing.append(f"no {attribution} process-log records during the captures")
        for device, records in sorted(by_device.items()):
            if not has_stream(records, attribution):
                missing.append(f"no {attribution} records from device {device}")
        missing += [f"no {attribution} records from the client at {ip}" for ip in unlogged]
    if missing and not allow_missing:
        raise ValueError("; ".join(missing) + ". Record with ANCHORGATE_ATTRIBUTION=both, "
                         "or pass allow_missing_streams to score what is there.")
    return missing


def _load_anchor_tree(sources: Sequence[str | Path]) -> pd.DataFrame:
    folders = set()
    for source in map(Path, sources):
        found = {f.parent for f in source.rglob("*.jsonl")}
        if not found:
            raise FileNotFoundError(f"no anchors under {source}")
        folders |= found
    frames = [load_anchors(folder) for folder in sorted(folders)]
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


def _role_windows(anchors: pd.DataFrame, offsets: dict[str, float], window_s: float) -> dict[tuple, str]:
    """(device, pid, window start) -> the role its anchors name, on the gateway clock."""
    votes: dict[tuple, Counter] = defaultdict(Counter)
    for row in anchors.itertuples(index=False):
        offset = offsets.get(row.device_id, 0.0)
        start, end = row.ts_start + offset, row.ts_end + offset
        for window in range(int(start // window_s), int(end // window_s) + 1):
            votes[(row.device_id, int(row.pid), float(window * window_s))][row.subtype or row.label] += 1
    return {key: count.most_common(1)[0][0] for key, count in votes.items()}


def _table(counts: dict[str, dict[str, Counter]], attributions: Sequence[str]) -> list[str]:
    cells = " | ".join(f"{a} n | {a} " + "/".join(VERDICTS) for a in attributions)
    lines = [f"| role | {cells} |", "|---" * (1 + 2 * len(attributions)) + "|"]
    for role in sorted({role for a in attributions for role in counts[a]}):
        row = []
        for attribution in attributions:
            found = counts[attribution].get(role, Counter())
            row += [str(sum(found.values())), "/".join(str(found[v]) for v in VERDICTS)]
        lines.append(f"| {role} | " + " | ".join(row) + " |")
    return lines


def rebuild_both_attributions(
    model: str | Path,
    out: str | Path,
    *,
    proclog: str | Path,
    recording: str | Path | None = None,
    pcaps: Sequence[str | Path] | None = None,
    anchors: Sequence[str | Path] = (),
    device_logs: Sequence[str | Path] = (),
    gateway_id: str | None = None,
    settings: Settings | None = None,
    attributions: Sequence[str] = ("legacy", "lifetime"),
    allow_missing_streams: bool = False,
) -> dict[str, pd.DataFrame]:
    """Score a recorded run once per attribution and write the results under ``out``.

    ``recording`` is the gateway's stopped demo database: it supplies the device
    records, device addresses and, unless ``pcaps`` names them, the captures.
    ``device_logs`` are loggers' local copies (files or folders), for records
    that never reached the gateway. ``gateway_id`` names the gateway's own
    sessions (default: this machine). ``anchors`` are folders searched for
    anchor logs; they name roles in the tables and never affect a session.

    Writes ``<attribution>.sqlite`` (replayable) and ``.csv`` for each, plus
    ``comparison.csv`` and ``summary.md``. Returns the session table of each.
    Run it with the settings environment of the recording.
    """
    out = Path(out)
    attributions = tuple(attributions)
    for attribution in attributions:
        if join_mode(attribution) != attribution:
            raise ValueError("score under legacy and lifetime; both is only a recording mode")
    existing = [out / f"{a}.sqlite" for a in attributions if (out / f"{a}.sqlite").exists()]
    if existing:
        raise FileExistsError(f"{existing[0]} already exists; choose a new output folder")
    settings = replace(settings or Settings(), session_key="process")
    gateway_id = gateway_id or socket.gethostname()

    devices, stored, runs, processed, recorded_versions = [], [], [], [], set()
    if recording is not None:
        recording = Path(recording)
        source = Store(recording, readonly=True)
        try:
            devices, stored = source.devices(), source.device_records()
            runs, processed = source.device_runs(), _rows(source, "processed_files")
            recorded_versions = {row["model_version"] for row in _rows(source, "sessions")}
        finally:
            source.conn.close()
    if pcaps is None:
        if recording is None:
            raise ValueError("give a recording or the capture files")
        paths = _capture_paths(recording, processed)
    else:
        paths = sorted(Path(p) for p in pcaps)
    if not paths:
        raise ValueError("no captures to score")

    offsets = {d["device_id"]: d.get("clock_offset") or 0.0 for d in devices}
    local, notes = _device_log_records(device_logs, offsets)
    stored = [r for r in stored if r['rport'] != 443 or r['raddr'] in settings.extra_device_gateways]
    local = [r for r in local if r.get('rport') != 443 or r['raddr'] in settings.extra_device_gateways]
    records, added = _merge(stored, local)
    if device_logs:
        notes.append(f"{added} observations came only from device logs ({len(local)} read)")
    # A device that never reached the gateway has no registered address yet.
    known = {(d["ip"], d["device_id"]) for d in devices}
    for row in local:
        if (row["laddr"], row["device_id"]) not in known:
            known.add((row["laddr"], row["device_id"]))
            devices.append(dict(device_id=row["device_id"], os="", ip=row["laddr"],
                                last_seen=row["ts"], clock_offset=offsets.get(row["device_id"], 0.0)))

    packets = load_pcaps(paths, settings.tls_ports)
    if packets.empty:
        raise ValueError("the captures hold no packets")
    missing = _check_streams(attributions, load_proclog(proclog), records, devices, packets,
                             allow_missing_streams, settings.extra_device_gateways)
    notes += [f"MISSING STREAM: {m}" for m in missing]
    anchor_rows = _load_anchor_tree(anchors) if anchors else None

    out.mkdir(parents=True, exist_ok=True)
    tables, counts, coverage, unmatched = {}, {}, {}, {}
    for attribution in attributions:
        db = Store(out / f"{attribution}.sqlite")
        with db._lock:
            for table, rows in (("devices", devices), ("device_connections", records), ("device_runs", runs)):
                for row in rows:
                    names = [n for n in row if n != "id"]
                    db.conn.execute(f"INSERT OR REPLACE INTO {table} ({','.join(names)}) "
                                    f"VALUES ({','.join('?' * len(names))})", [row[n] for n in names])
            db.conn.commit()
        detector = Detector(model, db, replace(settings, attribution=attribution), str(proclog),
                            demo_mode=recording is not None or bool(records))
        detector.gateway_id = gateway_id
        detector._process_files(paths, paths)
        sessions = pd.DataFrame(_rows(db, "sessions"), columns=None)
        sessions = sessions.reindex(columns=SESSION_FIELDS).sort_values(["window_start", "session_id"])
        if recorded_versions - {detector.version} and attribution == attributions[0]:
            notes.append(f"the recording was scored live by {sorted(recorded_versions)}, "
                         f"this rebuild by {detector.version}")
        flows = detector.attributed.drop_duplicates("flow_key")
        coverage[attribution] = (len(flows), int((flows.process_name != "unknown").sum()))
        db.conn.close()

        roles = (_role_windows(anchor_rows, offsets, detector.settings.window_s)
                 if anchor_rows is not None else {})
        # A process whose anchors all name one role keeps it, marked, in windows without one.
        of_process = defaultdict(set)
        for (device, pid, _), role in roles.items():
            of_process[(device, pid)].add(role)
        found, names = set(), []
        for row in sessions.itertuples(index=False):
            key = (row.device_id or gateway_id, int(row.pid or 0), float(row.window_start))
            if key in roles:
                found.add(key)
                names.append(roles[key])
            elif key[1] and len(of_process.get(key[:2], ())) == 1:
                names.append(f"{next(iter(of_process[key[:2]]))} (no anchor in window)")
            else:
                names.append(f"no anchor: {row.process_name}")
        sessions["role"] = names
        sessions.to_csv(out / f"{attribution}.csv", index=False)
        tables[attribution] = sessions
        counts[attribution] = defaultdict(Counter)
        for role, decision in zip(sessions.role, sessions.decision):
            counts[attribution][role][decision] += 1
        unmatched[attribution] = Counter(role for key, role in roles.items() if key not in found)

    keys = ["session_id", "device_id", "process_name", "pid", "window_start"]
    comparison = None
    for attribution in attributions:
        part = tables[attribution][keys + ["role", "decision", "top_label", "outlier_score"]]
        part = part.rename(columns={c: f"{c}_{attribution}" for c in ("role", "decision", "top_label", "outlier_score")})
        comparison = part if comparison is None else comparison.merge(part, on=keys, how="outer")
    comparison.sort_values(["window_start", "session_id"]).to_csv(out / "comparison.csv", index=False)

    lines = ["# One recording under each attribution", "",
             f"Captures: {len(paths)}. Model: {detector.version}. Gateway: {gateway_id}.", "",
             "Counts are sessions per role; verdicts read " + "/".join(VERDICTS) + ".", ""]
    lines += _table(counts, attributions) + [""]
    for attribution in attributions:
        total, named = coverage[attribution]
        lines.append(f"- {attribution}: {named} of {total} flows have a program, {total - named} unknown.")
        if anchor_rows is not None:
            gaps = dict(sorted(unmatched[attribution].items()))
            lines.append(f"  Anchored windows with no session, by role: {gaps or 'none'}.")
    lines += [f"- {note}" for note in notes]
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return tables

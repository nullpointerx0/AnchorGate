"""Compare stopped demo recordings using the same metadata path as detection.

Run with the project installed or src on PYTHONPATH. See SOLO_BASELINE.md for
commands and report definitions.
"""
from __future__ import annotations

import argparse
import json
import math
import sqlite3
from collections.abc import Sequence
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd

from anchorgate.config import Settings
from anchorgate.dashboard_data import group_packets
from anchorgate.features.flows import build_flows, load_pcaps
from anchorgate.features.sessions import _bursts, build_sessions
from anchorgate.host import attribute_device_packets, attribute_flows, load_proclog, records_for
from anchorgate.labeling import load_anchors
from anchorgate.models import baseline
from anchorgate.rebuild import VERDICTS, _capture_paths
from anchorgate.store import Store

SOLO_ID = "20261210-220847"
LAN_ID = "20261211-140702"
DEMO_MODEL = Path("models/stage-i-hosted-candidate.joblib")
OLD_MODEL = Path("models/p5-demo-lightgbm.joblib")
ROLES = ("A", "B", "L2", "C", "OpenCode", "plain prompts")
CLIENT_ROLES = {
    "emulator-a": "A", "emulator-b": "B",
    "lookalike-l1": "L1", "lookalike-l2": "L2", "lookalike-l3": "L3",
    "emulator-c": "C", "opencode": "OpenCode", "ollama-chat": "plain prompts",
    "claude-code": "Claude Code",
}
SESSION_METRICS = ("n_packets", "bytes_up", "bytes_down", "active_frac",
                   "burst_down_dur_mean", "req_gap_mean")


def recording(path: Path) -> tuple[pd.DataFrame, list[dict], list[dict], list[dict], list[dict]]:
    store = Store(path, readonly=True)
    with closing(store.conn) as conn:
        sessions = pd.read_sql_query("SELECT * FROM sessions", conn)
        processed = [dict(row) for row in conn.execute("SELECT path FROM processed_files")]
        return sessions, store.devices(), store.device_records(), store.device_runs(), processed


def rebuild(packets: pd.DataFrame, process_records: list[dict], bundle: dict,
            gateway: str, devices: Sequence[dict] = (), records: Sequence[dict] = (),
            attribution: str = "legacy", docker: bool = False) -> tuple[pd.DataFrame, dict]:
    settings = Settings(session_key="process", attribution=attribution, burst_gap_s=0.25)
    endpoints = set(settings.ai_endpoints)
    devices, records = list(devices), list(records)
    endpoints.update(f"{row['raddr']}:11434" for row in records_for(records, attribution)
                     if row["rport"] == 11434)
    if docker:
        endpoints.add("172.30.0.2:11434")
    settings = replace(settings, window_s=float(bundle.get("window_s", settings.window_s)),
                       ai_endpoints=sorted(endpoints))
    if packets.empty:
        return build_sessions(packets, settings), {}
    flows = attribute_flows(build_flows(packets), pd.DataFrame(), process_records, attribution)
    packets = packets.merge(flows[["flow_key", "pid", "process_name"]],
                            on="flow_key", validate="many_to_one")
    packets = attribute_device_packets(packets, records, devices, gateway, attribution)
    return build_sessions(packets, settings), group_packets(packets, settings.window_s)


def verdicts(scores: pd.DataFrame) -> dict:
    counts = scores["decision"].value_counts()
    unexpected = set(counts.index) - set(VERDICTS)
    if unexpected:
        raise ValueError(f"unexpected verdicts: {sorted(unexpected)}")
    names = scores["process_name"].fillna("").astype(str).str.strip().str.casefold()
    named = int((~names.isin(("", "unknown"))).sum())
    return {"sessions": len(scores), "named": named, "unnamed": len(scores) - named,
            **{label: int(counts.get(label, 0)) for label in VERDICTS}}


def metrics(sessions: pd.DataFrame, packet_groups: dict) -> list[dict]:
    values = []

    def add(name, data, **reducers):
        row = {"metric": name, "n": len(data)}
        row.update({stat: float(fn(data)) if len(data) else None for stat, fn in reducers.items()})
        values.append(row)

    groups = []
    for session in sessions.itertuples(index=False):
        group = packet_groups[session.session_id].sort_values("ts")
        if len(group) != session.n_packets:
            raise ValueError("packet group size does not match the rebuilt session")
        groups.append(group)
    packets = pd.concat(groups, ignore_index=True) if groups else pd.DataFrame(columns=["dir", "size"])
    burst_groups = [_bursts(group, 0.25) for group in groups]
    bursts = pd.concat(burst_groups, ignore_index=True) if groups else pd.DataFrame(columns=["dir", "size"])
    counts = [_bursts(group.assign(size=1), 0.25)["size"] for group in groups]
    add("packets_per_burst", pd.concat(counts) if counts else [], median=np.median, mean=np.mean)
    add("bursts_per_session", [len(group) for group in burst_groups], median=np.median)
    for sign, direction in ((1, "up"), (-1, "down")):
        add(f"payload_bytes_per_packet_{direction}", packets.loc[packets.dir == sign, "size"],
            median=np.median, p90=lambda x: np.quantile(x, 0.9), max=np.max,
            share_above_1448=lambda x: (x > 1448).mean())
        add(f"burst_bytes_{direction}", bursts.loc[bursts.dir == sign, "size"],
            median=np.median, mean=np.mean)
    for name in SESSION_METRICS:
        add(name, sessions[name], median=np.median)
    return values


def score_match(stored: pd.DataFrame, preds: pd.DataFrame, tolerance: float) -> dict:
    joined = stored[["session_id", "outlier_score"]].merge(
        preds[["session_id", "outlier_score"]], on="session_id", how="outer",
        suffixes=("_stored", "_replay"), indicator=True, validate="one_to_one")
    difference = (joined.outlier_score_stored - joined.outlier_score_replay).abs()
    return {"stored": len(stored), "rebuilt": len(preds),
            "matched": int((difference <= tolerance).sum()),
            "largest_difference": float(difference.max()) if difference.notna().any() else None,
            "tolerance": tolerance}


def replay_reference(path: Path, process_records: list[dict], bundle: dict):
    stored, devices, records, _, processed = recording(path)
    local_ids = set(stored.device_id.dropna()) - {device["device_id"] for device in devices}
    if len(local_ids) != 1:
        raise ValueError("could not identify a single gateway in the stored sessions")
    gateway = local_ids.pop()
    if set(stored.model_version) != {bundle["version"]}:
        raise ValueError("the supplied model version differs from the recording")
    paths = _capture_paths(path, processed)
    if not paths:
        raise ValueError("the database lists no processed captures")
    packets = load_pcaps(paths, Settings().tls_ports)
    rebuilt, groups = rebuild(packets, process_records, bundle, gateway, devices, records)
    exact = score_match(stored, baseline.predict(bundle, rebuilt), 1e-10)
    if not (exact["stored"] == exact["rebuilt"] == exact["matched"]):
        raise ValueError(f"{exact['matched']}/{exact['stored']} stored scores matched "
                         f"({exact['rebuilt']} rebuilt sessions)")
    return stored, rebuilt, groups, exact, devices, gateway


def solo(args: argparse.Namespace) -> int:
    data = args.data
    process_records = load_proclog(data / "proclog")
    old = baseline.load(str(data / OLD_MODEL))
    demo = baseline.load(str(data / DEMO_MODEL))
    stored, rebuilt, groups, exact, _, _ = replay_reference(
        data / "demo-active" / f"demo-{SOLO_ID}.sqlite", process_records, old)
    print(f"Old-model exactness: {exact['matched']}/{exact['stored']}, "
          f"largest difference {exact['largest_difference']:.17g}")
    if demo.get("window_s", 60) != old.get("window_s", 60):
        raise ValueError("solo models use different window sizes")
    anchors = load_anchors(data / f"solo-anchors-{SOLO_ID}")
    anchors["role"] = anchors.subtype.where(anchors.subtype.ne(""), anchors.label)
    rescored = rebuilt.merge(baseline.predict(demo, rebuilt), on="session_id", validate="one_to_one")
    role_stats = {}
    for role in ROLES:
        if role not in {"A", "B", "L2"}:
            print(f"{role}: no solo baseline")
            continue
        pids = anchors.loc[anchors.role == role, "pid"].drop_duplicates()
        if len(pids) != 1:
            raise ValueError(f"expected exactly one anchored PID for solo {role}")
        part = rescored[rescored.pid.isin(pids) & rescored.process_name.str.casefold().eq("python.exe")]
        live = stored[stored.session_id.isin(part.session_id)]
        if part.empty:
            raise ValueError(f"no rebuilt named sessions for solo {role}")
        features = {}
        for feature in demo["features"]:
            x = part[feature]
            features[feature] = {"median": float(x.median()), "iqr": float(x.quantile(0.75) - x.quantile(0.25))}
        role_stats[role] = {"stored": verdicts(live), "rescored": verdicts(part),
                            "statistics": metrics(part, groups), "features": features}
        print(f"{role}: stored (old model) {verdicts(live)}, rescored (demo model) {verdicts(part)}")
    try:
        _, lan, lan_groups, lan_exact, devices, gateway = replay_reference(
            data / "demo-active" / f"demo-{LAN_ID}.sqlite", process_records, demo)
        # Stable aliases keep personal laptop names out of the committed artifact.
        labels = {gateway: "Gateway", **{d["device_id"]: f"Remote device {i}"
                  for i, d in enumerate(devices, 1)}}
        reference = {"name": "Three-laptop LAN", "exactness": lan_exact, "devices": {
            label: {"sessions": len(part), "statistics": metrics(part, lan_groups)}
            for device, label in labels.items() for part in [lan[lan.device_id == device]]}}
    except (OSError, ValueError, sqlite3.Error) as exc:
        reference = {"name": "Three-laptop LAN", "unavailable": str(exc)}
    print(f"{reference['name']}: {reference.get('unavailable', reference.get('exactness'))}")
    result = {"exactness": exact, "stored_model": old["version"], "rescored_model": demo["version"],
              "roles": role_stats, "no_solo_baseline": [role for role in ROLES if role not in role_stats],
              "reference": reference}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    return 0


def score(args: argparse.Namespace) -> int:
    paths = sorted(args.pcap_dir.glob("*.pcap")) if args.pcap_dir else args.pcap
    if not paths:
        raise ValueError("no captures to score")
    if not args.proclog.is_dir():
        raise ValueError("process-log directory does not exist")
    bundle = baseline.load(str(args.model))
    packets = load_pcaps(paths, Settings().tls_ports)
    sessions, _ = rebuild(packets, load_proclog(args.proclog), bundle, args.gateway_id)
    predictions = baseline.predict(bundle, sessions)
    if len(sessions):
        # baseline.predict rounds probabilities for the dashboard.
        probabilities = bundle["clf"].predict_proba(sessions[bundle["features"]].astype(float))
        predictions["probabilities"] = [
            json.dumps({c: float(p) for c, p in zip(bundle["classes"], row)}, sort_keys=True)
            for row in probabilities
        ]
    columns = ["session_id", "decision", "outlier_score", "probabilities"]
    table = predictions[columns].merge(sessions[["session_id", *bundle["features"]]],
                                       on="session_id", validate="one_to_one")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    table.sort_values("session_id").to_csv(args.out, index=False)
    print(f"Scored {len(table)} sessions")
    return 0


def diff(args: argparse.Namespace) -> int:
    first, second = (pd.read_csv(path, dtype=str, keep_default_na=False)
                     .set_index("session_id").sort_index()
                     for path in (args.first, args.second))
    fields = {"decision", "outlier_score", "probabilities"}
    if not first.index.is_unique or not second.index.is_unique:
        raise ValueError("score CSVs must contain unique session IDs")
    same_sessions = first.index.equals(second.index)
    same_columns = set(first) == set(second) and fields <= set(first)
    common = first.index.intersection(second.index)
    scores = (first.loc[common, "outlier_score"].astype(float)
              - second.loc[common, "outlier_score"].astype(float)).abs()
    maximum = f"{scores.max():.17g}" if len(scores) else "n/a"
    print(f"Largest outlier-score difference: {maximum} ({len(common)} shared sessions)")
    if not same_sessions or not same_columns:
        print(f"Session IDs agree: {same_sessions}. Columns agree: {same_columns}.")
        return 1
    features = sorted(set(first) - fields)
    decisions_agree = first.decision.equals(second.decision)
    features_agree = first[features].astype(float).equals(second[features].astype(float))
    scores_agree = bool((scores <= 1e-9).all())
    print(f"Decisions agree: {decisions_agree}. Features agree: {features_agree}. "
          f"Outlier scores within 1e-9: {scores_agree}.")
    return int(not (decisions_agree and features_agree and scores_agree))


def expected_role(folder: Path, device: str, runs: list[dict]) -> str:
    found = {row["role"] for row in runs if row["device_id"] == device and row["role"]}
    anchor_folders = {path.parent for path in folder.rglob("lab-*.jsonl")
                      if device in path.relative_to(folder).parts[:-1]}
    for source in sorted(anchor_folders):
        anchors = load_anchors(source)
        found.update(subtype or label for subtype, label in zip(anchors.subtype, anchors.label))
    device_role = CLIENT_ROLES.get(device)
    aliases = {"benign-L1": "L1", "benign-L2": "L2", "benign-L3": "L3",
               "L": device_role if device_role in {"L1", "L2", "L3"} else "L2",
               "C1": "C", "C2": "C", **CLIENT_ROLES}
    if len(found) > 1 and found & {"L1", "L2", "L3"}:
        found.discard("L")
    roles = {aliases.get(role, role) for role in found}
    if not roles or roles == {"benign"}:
        return device_role or ("benign" if roles else "n/a")
    return ", ".join(sorted(roles))


def display(value) -> str:
    if value is None or pd.isna(value):
        return "n/a"
    if isinstance(value, float):
        return f"{value:.6g}"
    return str(value).replace("|", "\\|")


def markdown_table(columns: list[str], rows: list[list]) -> list[str]:
    return ["| " + " | ".join(columns) + " |", "|" + "---|" * len(columns),
            *["| " + " | ".join(map(display, row)) + " |" for row in rows], ""]


def time_ranges(options: list[list[str]], devices: set[str]) -> dict[str, tuple[float, float]]:
    ranges = {}
    for device, first, last in options:
        if device not in devices or device in ranges:
            raise ValueError(f"unknown or repeated --time-range device: {device}")
        start, end = float(first), float(last)
        if not (math.isfinite(start) and math.isfinite(end) and start < end):
            raise ValueError("time range requires finite Unix seconds with start < end")
        ranges[device] = start, end
    return ranges


def in_range(sessions: pd.DataFrame, bounds: tuple[float, float] | None) -> dict:
    if bounds is None:
        return {"total": sessions}
    start, end = bounds
    overlaps = sessions[(sessions.window_end > start) & (sessions.window_start < end)]
    partial = overlaps[(overlaps.window_start < start) | (overlaps.window_end > end)]
    return {"total": overlaps, "partial": partial}


def compare(args: argparse.Namespace) -> int:
    folder = args.recording
    databases = sorted(folder.glob("demo-*.sqlite"))
    if len(databases) != 1:
        raise ValueError("recording folder must contain exactly one demo-*.sqlite")
    stored, devices, records, runs, _ = recording(databases[0])
    device_ids = {row["device_id"] for row in devices} | set(stored.device_id.dropna())
    if not device_ids:
        raise ValueError("the recording has no devices or sessions")
    local = device_ids - {row["device_id"] for row in devices} - {"unknown-device"}
    gateway = next(iter(local)) if len(local) == 1 else args.gateway_id
    ranges = time_ranges(args.time_range, device_ids)
    paths = sorted((folder / "pcap").glob("demo-ipv4_*.pcap"))
    if not paths:
        raise ValueError("recording contains no pcap/demo-ipv4_*.pcap captures")
    reference = json.loads(args.solo.read_text(encoding="utf-8"))
    bundle = baseline.load(str(args.model))
    if bundle["version"] != reference["rescored_model"]:
        raise ValueError("comparison model must match the model used to rescore the solo baseline")
    if len(stored) and set(stored.model_version) != {bundle["version"]}:
        raise ValueError("recording's live model differs from the solo rescore model")
    packets = load_pcaps(paths, Settings().tls_ports)
    process_records = load_proclog(folder / "proclog")
    replay, groups = rebuild(packets, process_records, bundle, gateway, devices, records, docker=True)
    streams = {row.get("observer") for row in records + process_records}
    sources = {"stored live": (stored, replay, groups)}
    if args.both or streams >= {"legacy", "lifetime"}:
        lifetime, lifetime_groups = rebuild(packets, process_records, bundle, gateway, devices, records,
                                            "lifetime", docker=True)
        if lifetime.empty and "device_id" not in lifetime:
            lifetime = lifetime.assign(device_id="", process_name="")
        sources["lifetime"] = (lifetime.merge(baseline.predict(bundle, lifetime), on="session_id",
                                             validate="one_to_one"), lifetime, lifetime_groups)
    count_rows, stats_rows, feature_rows = [], [], []
    for device in sorted(device_ids):
        role = expected_role(folder, device, runs)
        solo_role = reference["roles"].get(role)
        for attribution, (verdict_table, rebuilt, packet_groups) in sources.items():
            for scope, selected in in_range(verdict_table[verdict_table.device_id == device],
                                            ranges.get(device)).items():
                meta = {"device_id": device, "expected_role": role, "scope": scope, "source": attribution}
                measured = rebuilt[rebuilt.session_id.isin(selected.session_id)]
                count_rows.append({**meta, **verdicts(selected), "sessions_with_statistics": len(measured)})
                stats_rows.extend({**meta, **row} for row in metrics(measured, packet_groups))
                for feature in bundle["features"]:
                    median = float(measured[feature].median()) if len(measured) else None
                    solo_feature = solo_role["features"][feature] if solo_role else {}
                    solo_median, iqr = solo_feature.get("median"), solo_feature.get("iqr")
                    shift = (median - solo_median) / iqr if iqr and median is not None else None
                    feature_rows.append({**meta, "feature": feature, "docker_n": len(measured),
                                         "solo_n": solo_role["rescored"]["sessions"] if solo_role else 0,
                                         "docker_median": median, "solo_median": solo_median,
                                         "solo_iqr": iqr, "shift_in_solo_iqr": shift})
        if solo_role:
            for key, label in (("stored", "stored (old model)"), ("rescored", "rescored (demo model)")):
                count_rows.append({"device_id": device, "expected_role": role, "scope": "total",
                                   "source": label, **solo_role[key],
                                   "sessions_with_statistics": solo_role[key]["sessions"]})
        else:
            count_rows.append({"device_id": device, "expected_role": role, "scope": "total",
                               "source": "no solo baseline"})
    for role, solo_role in reference["roles"].items():
        stats_rows.extend({"device_id": "n/a", "expected_role": role, "scope": "total",
                           "source": "solo", **row} for row in solo_role["statistics"])
    lan = reference["reference"]
    for device, part in lan.get("devices", {}).items():
        stats_rows.extend({"device_id": device, "expected_role": "n/a", "scope": "total",
                           "source": lan["name"], **row} for row in part["statistics"])
    counts, stats, features = map(pd.DataFrame, (count_rows, stats_rows, feature_rows))
    features = features.sort_values(["device_id", "source", "scope", "shift_in_solo_iqr", "feature"],
                                    ascending=[True, True, True, False, True],
                                    key=lambda col: pd.to_numeric(col).abs()
                                    if col.name == "shift_in_solo_iqr" else col)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, frame in (("verdicts", counts), ("statistics", stats), ("feature_shifts", features)):
        frame.to_csv(args.out / f"{name}.csv", index=False, na_rep="n/a")
    lines = [
        "# Docker demo comparison", "",
        "Stored live verdicts come from the stopped database. When both samplers wrote records, "
        "stored live used legacy and lifetime is a separate replay.", "",
        "The sessions_with_statistics column counts sessions whose IDs appear in the capture replay. "
        "Packet and feature tables describe those rebuilt sessions.", "",
        "Totals include partial windows. An explicit time range selects overlapping sessions and "
        "flags windows that cross a boundary. Statistics use every captured packet belonging "
        "to the original session window.", "",
        "Payload statistics use TCP packets with positive payload length. The share above "
        "1448 bytes uses the packet count n shown in the same row. Bursts use a 0.25 s gap "
        "and split at direction changes.", "",
        "Feature shifts are Docker median minus solo median, divided by solo IQR and sorted "
        "by absolute magnitude within each group. A zero IQR gives n/a.", "",
    ]
    if "unavailable" in lan:
        lines += [f"{lan['name']} reference unavailable: {lan['unavailable']}", ""]
    lines += markdown_table(list(counts), counts.values.tolist())
    lines += ["## Packet, burst and session statistics", ""]
    lines += markdown_table(list(stats), stats.values.tolist())
    lines += ["## Feature shifts", ""]
    lines += markdown_table(list(features), features.values.tolist())
    (args.out / "summary.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(markdown_table(list(counts), counts.values.tolist())))
    print(f"Tables and summary written to {args.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("solo", help="validate and rescore the solo baseline and LAN reference")
    command.add_argument("--data", type=Path, default=Path("data"))
    command.add_argument("--out", type=Path, required=True)
    command.set_defaults(handler=solo)
    command = commands.add_parser("score", help="write full-precision predictions and model features")
    capture = command.add_mutually_exclusive_group(required=True)
    capture.add_argument("--pcap-dir", type=Path)
    capture.add_argument("--pcap", type=Path, nargs="+", action="extend")
    command.add_argument("--proclog", type=Path, required=True)
    command.add_argument("--model", type=Path, required=True)
    command.add_argument("--gateway-id", default="comparison-gateway")
    command.add_argument("--out", type=Path, required=True)
    command.set_defaults(handler=score)
    command = commands.add_parser("diff", help="check decisions, features and outlier scores")
    command.add_argument("first", type=Path)
    command.add_argument("second", type=Path)
    command.set_defaults(handler=diff)
    command = commands.add_parser("compare", help="compare the stopped Docker recording with solo")
    command.add_argument("--recording", type=Path, required=True)
    command.add_argument("--solo", type=Path, required=True)
    command.add_argument("--out", type=Path, required=True)
    command.add_argument("--model", type=Path, default=Path("data") / DEMO_MODEL)
    command.add_argument("--gateway-id", default="comparison-gateway")
    command.add_argument("--time-range", nargs=3, action="append", default=[],
                         metavar=("DEVICE", "START_UNIX", "END_UNIX"))
    command.add_argument("--both", action="store_true",
                         help="replay lifetime when both samplers ran but one left no tagged rows")
    command.set_defaults(handler=compare)
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"[docker-demo-compare] {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())

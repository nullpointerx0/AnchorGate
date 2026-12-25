"""Export the three verified windows from the trusted 10 December recording."""

from __future__ import annotations

import argparse
import json
import math
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from anchorgate.breakglass import recorded_config, verify_checksums, verify_pcaps
from anchorgate.config import CLASSES, Settings, endpoint_is_ai
from anchorgate.dashboard_data import timeline
from anchorgate.features.flows import load_pcaps
from anchorgate.features.sessions import FEATURE_COLUMNS, _bursts
from anchorgate.models.baseline import load

SITE_DATA = Path(__file__).resolve().parents[1] / "explainer" / "data.json"
RECORDING_DATE = "2026-12-10"
DISPLAY_FEATURES = (
    "n_packets", "n_flows", "bytes_up", "bytes_down", "n_bursts_up", "n_bursts_down",
    "burst_down_max", "req_gap_mean", "active_frac",
)


def read_json(path: Path) -> dict | list:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]


def find_role(records: list[dict], role: str) -> dict:
    matches = [record for record in records if record["role"] == role]
    if len(matches) != 1:
        raise ValueError(f"Expected one recording entry for {role}")
    return matches[0]


def find_session(root: Path, role: str, label: str, subtype: str,
                 labeled: pd.DataFrame, stored: pd.DataFrame, window_s: int) -> pd.Series:
    window = find_role(read_json(root / "windows.json"), role)
    candidates = labeled.loc[
        labeled.window_start.between(window["first_window"] * window_s, window["last_window"] * window_s)
        & (labeled.label == label) & (labeled.subtype == subtype) & (labeled.endpoint_kind == "local")
    ]
    if role == "opencode":
        event = find_role(read_jsonl(root / "events.jsonl"), role)
        candidates = candidates.loc[
            (candidates.process_name.str.casefold().str.removesuffix(".exe") == role)
            & (candidates.window_start >= event["start"]) & (candidates.window_end <= event["end"])
            & (candidates.n_bursts_up > 0) & (candidates.n_bursts_down > 0)
        ]
        candidates = candidates.loc[stored.loc[candidates.index, "decision"] == "benign"]
        if candidates.empty:
            raise ValueError("No complete benign OpenCode window with traffic in both directions")
        # Pick the most visible burst structure among complete interior windows.
        return candidates.loc[(candidates.n_bursts_up + candidates.n_bursts_down).idxmax()]

    run = find_role(read_jsonl(root / "runs.jsonl"), role)
    if not window["isolated"] or window["first_window"] != window["last_window"]:
        raise ValueError(f"Expected one isolated {role} window")
    if len(candidates) != 1:
        raise ValueError(f"Expected one labeled {role} session")
    row = candidates.iloc[0]
    if not row.window_start <= run["start"] < run["end"] <= row.window_end:
        raise ValueError(f"The {role} run does not fit in the recorded session window")
    return row


def export_session(role: str, session_id: str, features: pd.Series, stored: pd.Series,
                   packets: pd.DataFrame, flows: pd.DataFrame, settings: Settings,
                   burst_gap_s: float, model: dict, root: Path) -> dict:
    start, end = features.window_start, features.window_end
    if end - start != model["window_s"] or (start, end) != (stored.window_start, stored.window_end):
        raise ValueError(f"Window mismatch for {role}")

    owned = flows.loc[
        (flows.pid == features.pid) & (flows.process_name == features.process_name)
        & (flows.start_ts < end) & (flows.end_ts >= start)
    ]
    selected = packets.loc[packets.flow_key.isin(owned.flow_key) & (packets.ts >= start) & (packets.ts < end)]
    if len(selected) != features.n_packets or selected.flow_key.nunique() != features.n_flows:
        raise ValueError(f"Packet or flow count mismatch for {role}")
    if selected.empty or set(selected.dir) != {-1, 1} or features.n_sni:
        raise ValueError(f"Expected local traffic in both directions for {role}")
    if not all(endpoint_is_ai(ip, port, settings.ai_endpoints)
               for ip, port in selected[["server_ip", "server_port"]].drop_duplicates().itertuples(index=False, name=None)):
        raise ValueError(f"Unexpected destination for {role}")

    if role != "opencode":
        run = find_role(read_jsonl(root / "runs.jsonl"), role)
        anchors = [a for a in read_jsonl(root / "anchors" / f"lab-{role}.jsonl") if a["run_id"] == run["run_id"]]
        used_ports = set(owned.loc[owned.flow_key.isin(selected.flow_key), "client_port"])
        expected = ("C", "") if role == "C" else ("benign", "L2")
        if not anchors or any(
            (a["label"], a.get("subtype", "")) != expected or a["pid"] != features.pid
            or a["lport"] not in used_ports or not start <= a["ts_start"] <= a["ts_end"] < end
            for a in anchors
        ):
            raise ValueError(f"Anchor/run evidence did not match the selected {role} flows")

    if timeline(selected, start) != json.loads(stored.packet_timeline):
        raise ValueError(f"Packets differ from the saved timeline for {role}")
    selected = selected.sort_values("ts")
    bursts = _bursts(selected, burst_gap_s)
    for direction, sign in (("up", 1), ("down", -1)):
        if ((bursts.dir == sign).sum() != features[f"n_bursts_{direction}"]
                or selected.loc[selected.dir == sign, "size"].sum() != features[f"bytes_{direction}"]):
            raise ValueError(f"Burst or byte count mismatch for {role}")
    # Keep the full relative time so the browser applies the same gap rule.
    points = [[float(ts - start), "up" if direction == 1 else "down", int(size)]
              for ts, direction, size in selected[["ts", "dir", "size"]].itertuples(index=False, name=None)]

    probs = json.loads(stored.probabilities)
    prediction_set = json.loads(stored.prediction_set)
    if (set(probs) != set(CLASSES) or any(label not in probs for label in prediction_set)
            or stored.top_label not in probs or max(probs.values()) != probs[stored.top_label]
            or any(not 0 <= p <= 1 for p in probs.values())
            or not math.isclose(sum(probs.values()), 1, abs_tol=0.0002)):
        raise ValueError(f"Invalid stored scores for {role}")
    threshold = float(stored.iforest_threshold)
    score = float(stored.outlier_score)
    if threshold != model["iforest_threshold"]:
        raise ValueError(f"Isolation threshold differs from the recorded model for {role}")
    cutoff = 1 - model["qhat"]
    # A score rounded to four decimal places can lie on either side of the cutoff.
    for label, prob in probs.items():
        if abs(prob - cutoff) > 0.00005 and (label in prediction_set) != (prob >= cutoff):
            raise ValueError(f"Stored set differs from the recorded calibration for {role}")
    decision = "unknown" if score < threshold else prediction_set[0] if len(prediction_set) == 1 else "undecided"
    if decision != stored.decision or (role == "C" and decision != role):
        raise ValueError(f"Stored verdict differs from the decision rule for {role}")

    reasons = []
    for reason in json.loads(stored.explanation):
        feature = reason["feature"]
        if feature not in FEATURE_COLUMNS or not math.isclose(reason["value"], features[feature], abs_tol=1e-12):
            raise ValueError(f"Stored reason differs from recorded features for {role}")
        # Export structured numeric contributions. Never copy free-form source text.
        reasons.append({key: reason[key] for key in ("feature", "value", "contribution")})
    if len(reasons) != 3:
        raise ValueError(f"Expected three stored tree reasons for {role}")

    return {
        "id": session_id,
        "features": {key: float(features[key]) for key in DISPLAY_FEATURES},
        "packets": points,
        "isolation": {"score": score, "threshold": threshold},
        "tree": {"scores": probs, "top_label": stored.top_label, "reasons": reasons},
        "conformal_set": prediction_set,
        "verdict": stored.decision,
    }


def export(root: Path) -> dict:
    """Read only the recording and return an allowlisted, metadata-only document."""
    verify_checksums(root)
    verify_pcaps(root)
    manifest = read_json(root / "manifest.json")
    date = datetime.fromtimestamp(manifest["start"], tz=timezone.utc).date().isoformat()
    if date != RECORDING_DATE or datetime.fromtimestamp(manifest["end"], tz=timezone.utc).date().isoformat() != date:
        raise ValueError("Expected the 10 December 2026 recording")

    model = load(root / "model.joblib")
    window_s = int(model["window_s"])
    if window_s != 60 or model["window_s"] != window_s or model["version"] != manifest["model_version"]:
        raise ValueError("Unexpected model window or version")
    config = manifest["config"]
    with recorded_config(config):
        settings = Settings()
        packets = load_pcaps(list((root / "pcap").glob("*.pcap")), settings.tls_ports)
    # The package stores null for unset overrides. This is the recording-era default.
    burst_gap_s = float(config["ANCHORGATE_BURST_GAP_S"] or "0.25")

    source = root / "features"
    features = pd.read_csv(source / "sessions.csv", index_col="session_id")
    labeled = pd.read_csv(source / "labels.csv", index_col="session_id", keep_default_na=False)
    flows = pd.read_csv(source / "labeled-flows.csv", keep_default_na=False)
    uri = (root / "sessions.sqlite").resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        stored = pd.read_sql_query("SELECT * FROM sessions", db, index_col="session_id")
    if not (features.index.is_unique and labeled.index.is_unique and stored.index.is_unique):
        raise ValueError("Duplicate sessions in the recording")

    sessions = []
    for role, key, label, subtype in (
        ("opencode", "opencode", "benign", ""),
        ("C", "class-c", "C", ""),
        ("L", "l2", "benign", "L2"),
    ):
        chosen = find_session(root, role, label, subtype, labeled, stored, window_s)
        row = features.loc[chosen.name]
        if (row.process_name, row.pid) != (chosen.process_name, chosen.pid):
            raise ValueError(f"Session attribution mismatch for {role}")
        sessions.append(export_session(role, key, row, stored.loc[chosen.name],
                                       packets, flows, settings, burst_gap_s, model, root))

    return {
        "schema_version": 1,
        "recorded_date": date,
        "window_seconds": window_s,
        "burst_gap_seconds": burst_gap_s,
        "conformal_min_score": 1 - float(model["qhat"]),
        "sessions": sessions,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recording", type=Path, help="extracted, trusted break-glass package")
    args = parser.parse_args()
    document = export(args.recording)
    SITE_DATA.write_text(json.dumps(document, separators=(",", ":"), allow_nan=False) + "\n", encoding="utf-8")
    print(f"Exported {len(document['sessions'])} verified windows to {SITE_DATA}")


if __name__ == "__main__":
    main()

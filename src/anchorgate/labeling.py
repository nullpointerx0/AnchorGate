"""Join lab anchor logs to sessions and flows ("learn from anchors").

Anchors exist only in the lab. They give exact ground truth: which program made
which request, when, and with which label. At deploy time there are no anchors;
the model must decide from metadata alone.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pandas as pd

from anchorgate.schemas import Anchor

ANCHOR_COLUMNS = list(Anchor.model_fields.keys())


def load_anchors(anchor_dir: str | Path) -> pd.DataFrame:
    rows = []
    for f in sorted(Path(anchor_dir).glob("*.jsonl")):
        for line in f.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(Anchor.model_validate(json.loads(line)).model_dump())
            except Exception:  # noqa: BLE001 - skip malformed lines, they are counted below
                continue
    return pd.DataFrame(rows, columns=ANCHOR_COLUMNS)


def label_sessions(sessions: pd.DataFrame, anchors: pd.DataFrame, slack_s: float = 1.0) -> pd.DataFrame:
    """Add label, n_anchors and label_purity columns.

    A session gets the majority label of anchors from the same src_ip whose
    [ts_start, ts_end] overlaps the session window (with slack). Sessions with
    no matching anchor get label "" and are excluded from training.
    """
    out = sessions.copy()
    labels, counts, purity = [], [], []
    by_ip = {ip: g for ip, g in anchors.groupby("src_ip")} if not anchors.empty else {}
    for row in out.itertuples(index=False):
        a = by_ip.get(row.client_ip)
        if a is None:
            labels.append("")
            counts.append(0)
            purity.append(0.0)
            continue
        m = a[(a["ts_end"] >= row.window_start - slack_s) & (a["ts_start"] <= row.window_end + slack_s)]
        if m.empty:
            labels.append("")
            counts.append(0)
            purity.append(0.0)
            continue
        c = Counter(m["label"])
        lab, n = c.most_common(1)[0]
        labels.append(lab)
        counts.append(int(len(m)))
        purity.append(n / len(m))
    out["label"] = labels
    out["n_anchors"] = counts
    out["label_purity"] = purity
    out["subtype"] = [_subtype(by_ip.get(row.client_ip), row.window_start, row.window_end, label, slack_s) for row, label in zip(out.itertuples(index=False), labels)]
    return out


def _subtype(anchors: pd.DataFrame | None, start: float, end: float, label: str, slack: float) -> str:
    if anchors is None or anchors.empty or "subtype" not in anchors or not label:
        return ""
    matched = anchors[(anchors["label"] == label) & (anchors["ts_end"] >= start - slack) & (anchors["ts_start"] <= end + slack)]
    values = matched.loc[matched["subtype"] != "", "subtype"]
    return Counter(values).most_common(1)[0][0] if not values.empty else ""


def label_flows(flows: pd.DataFrame, anchors: pd.DataFrame, slack_s: float = 1.0) -> pd.DataFrame:
    """Flow-level labels: anchors from the same client whose time range overlaps the flow."""
    out = flows.copy()
    labels = []
    by_ip = {ip: g for ip, g in anchors.groupby("src_ip")} if not anchors.empty else {}
    for row in out.itertuples(index=False):
        a = by_ip.get(row.client_ip)
        if a is None:
            labels.append("")
            continue
        m = a[(a["ts_end"] >= row.start_ts - slack_s) & (a["ts_start"] <= row.end_ts + slack_s)]
        labels.append(Counter(m["label"]).most_common(1)[0][0] if not m.empty else "")
    out["label"] = labels
    out["subtype"] = [_subtype(by_ip.get(row.client_ip), row.start_ts, row.end_ts, label, slack_s) for row, label in zip(out.itertuples(index=False), labels)]
    return out

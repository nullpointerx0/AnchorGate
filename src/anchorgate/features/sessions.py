"""Build sessions and their features from attributed packet metadata.

After capture, sanitization and flow attribution, process mode groups packets by
program and PID in fixed windows, normally 60 seconds. Demo mode also separates
devices; IP mode is available for gateway use. These rows feed the models.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from anchorgate.config import Settings, domain_is_ai, endpoint_is_ai

# Full-feature models use these 23 columns. Raw addresses and ports are not
# feature columns, although endpoint matching can affect AI-byte share; session
# metadata is stored separately.
FEATURE_COLUMNS = [
    "n_packets",
    "n_flows",
    "n_sni",
    "ai_bytes_frac",
    "bytes_up",
    "bytes_down",
    "down_up_ratio",
    "n_bursts_up",
    "n_bursts_down",
    "burst_up_mean",
    "burst_up_std",
    "burst_up_max",
    "burst_down_mean",
    "burst_down_std",
    "burst_down_max",
    "burst_down_dur_mean",
    "req_gap_mean",
    "req_gap_std",
    "req_gap_cv",
    "req_gap_min",
    "req_gap_max",
    "req_size_slope",
    "active_frac",
]

META_COLUMNS = ["session_id", "client_ip", "window_start", "window_end", "pcap_files"]


def _bursts(g: pd.DataFrame, gap: float) -> pd.DataFrame:
    """Group nearby same-direction packets as a proxy for request and response patterns."""
    ts = g["ts"].to_numpy()
    d = g["dir"].to_numpy()
    size = g["size"].to_numpy()
    new = np.ones(len(g), dtype=bool)
    new[1:] = (d[1:] != d[:-1]) | (np.diff(ts) >= gap)
    bid = np.cumsum(new) - 1
    b = pd.DataFrame({"bid": bid, "ts": ts, "dir": d, "size": size})
    agg = b.groupby("bid").agg(start=("ts", "min"), end=("ts", "max"), dir=("dir", "first"), size=("size", "sum"))
    return agg.reset_index(drop=True)


def _stats(x: np.ndarray) -> tuple[float, float, float]:
    """Return zeros for an empty input instead of undefined aggregates."""
    if len(x) == 0:
        return 0.0, 0.0, 0.0
    return float(np.mean(x)), float(np.std(x)), float(np.max(x))


def _ai_mask(g: pd.DataFrame, settings: Settings) -> pd.Series:
    """Identify AI traffic from configured SNI patterns or explicit endpoints."""
    return g.apply(lambda row: domain_is_ai(row["sni"], settings.ai_domains) or endpoint_is_ai(row["server_ip"], row["server_port"], settings.ai_endpoints), axis=1)


def _session_features(g: pd.DataFrame, settings: Settings, window_s: float) -> dict:
    """Summarize volume, bursts and timing without reading message content."""
    g = g.sort_values("ts")
    b = _bursts(g, settings.burst_gap_s)
    up = b[b["dir"] == 1]
    down = b[b["dir"] == -1]
    is_ai = _ai_mask(g, settings)
    total = g["size"].sum()
    req_starts = up["start"].to_numpy()
    gaps = np.diff(req_starts) if len(req_starts) > 1 else np.array([])
    gm, gs, gmax = _stats(gaps)
    # Fit a request-size trend only when at least three bursts are available;
    # otherwise use zero rather than a trend based on fewer observations.
    slope = 0.0
    if len(up) >= 3:
        slope = float(np.polyfit(np.arange(len(up)), up["size"].to_numpy(dtype=float), 1)[0])
    bu = _stats(up["size"].to_numpy(dtype=float))
    bd = _stats(down["size"].to_numpy(dtype=float))
    # Burst durations estimate activity inside the window, not total wall time.
    active = float((b["end"] - b["start"]).sum() + 0.0)
    return {
        # Counts and AI-byte share omit raw addresses from the feature columns.
        "n_packets": int(len(g)),
        "n_flows": int(g["flow_key"].nunique()),
        "n_sni": int(g.loc[g["sni"] != "", "sni"].nunique()),
        "ai_bytes_frac": float(g.loc[is_ai, "size"].sum() / total) if total else 0.0,
        "bytes_up": int(g.loc[g["dir"] == 1, "size"].sum()),
        "bytes_down": int(g.loc[g["dir"] == -1, "size"].sum()),
        "down_up_ratio": float(g.loc[g["dir"] == -1, "size"].sum() / max(1, g.loc[g["dir"] == 1, "size"].sum())),
        "n_bursts_up": int(len(up)),
        "n_bursts_down": int(len(down)),
        # Mean, spread and maxima summarize directional bursts as a proxy for
        # request and response patterns, not HTTP message boundaries.
        "burst_up_mean": bu[0],
        "burst_up_std": bu[1],
        "burst_up_max": bu[2],
        "burst_down_mean": bd[0],
        "burst_down_std": bd[1],
        "burst_down_max": bd[2],
        "burst_down_dur_mean": float((down["end"] - down["start"]).mean()) if len(down) else 0.0,
        # Request gaps summarize regularity; the slope summarizes size growth.
        "req_gap_mean": gm,
        "req_gap_std": gs,
        "req_gap_cv": float(gs / gm) if gm > 0 else 0.0,
        "req_gap_min": float(gaps.min()) if len(gaps) else 0.0,
        "req_gap_max": gmax,
        "req_size_slope": slope,
        "active_frac": min(1.0, active / window_s),
    }



def _endpoint_kind(g: pd.DataFrame, settings: Settings) -> str:
    kinds = set()
    for row in g.itertuples():
        if endpoint_is_ai(row.server_ip, row.server_port, settings.ai_endpoints):
            kinds.add("local")
        elif domain_is_ai(row.sni, settings.ai_domains):
            kinds.add("hosted")
    return next(iter(kinds)) if len(kinds) == 1 else ("mixed" if kinds else "unknown")

def build_sessions(packets: pd.DataFrame, settings: Settings | None = None, require_ai: bool = True) -> pd.DataFrame:
    """Group packets into fixed windows and compute the model's features.

    Process mode keeps non-AI traffic only alongside that process's AI traffic
    in the same window. Unknown processes are separated by AI destination.
    IP mode can also drop groups without an AI destination via require_ai.
    """
    settings = settings or Settings()
    if packets.empty:
        return pd.DataFrame(columns=META_COLUMNS + FEATURE_COLUMNS)
    w = settings.window_s
    p = packets.copy()
    p["win"] = (p["ts"] // w).astype(int)
    rows = []
    if settings.session_key not in ("ip", "process"):
        raise ValueError("ANCHORGATE_SESSION_KEY must be ip or process")
    if settings.session_key == "process" and not {"process_name", "pid"}.issubset(p.columns):
        raise ValueError("process sessions require attributed packets")
    if settings.session_key == "process":
        # Unknown background traffic is not useful for AI attribution; keeping
        # AI destinations separate avoids merging unrelated unknown programs.
        is_unknown = p["process_name"] == "unknown"
        is_ai = _ai_mask(p, settings)
        p = p.loc[~is_unknown | is_ai].copy()
        p.loc[p["process_name"] == "unknown", "pid"] = 0
        p["unknown_target"] = ""
        unknown = p["process_name"] == "unknown"
        p.loc[unknown, "unknown_target"] = p.loc[unknown].apply(
            lambda row: row["sni"] or f"{row['server_ip']}:{row['server_port']}", axis=1)
    keys = ["process_name", "pid", "unknown_target", "win"] if settings.session_key == "process" else ["client_ip", "win"]
    with_device = settings.session_key == 'process' and 'device_id' in p.columns
    if with_device:
        keys.insert(-1, 'device_id')
    for group_key, g in p.groupby(keys, sort=True, dropna=False):
        win = group_key[-1]
        ip = g["client_ip"].iloc[0]
        if (require_ai or settings.session_key == "process") and not _ai_mask(g, settings).any():
            continue
        feats = _session_features(g, settings, w)
        device = str(group_key[-2]) if with_device else ''
        session_id = ((f"unknown:{group_key[2]}@{int(win * w)}" if group_key[0] == "unknown" else f"{group_key[0]}:{int(group_key[1])}@{int(win * w)}") if settings.session_key == "process" else f"{ip}@{int(win * w)}")
        rows.append(
            {
                "session_id": f'{device}:{session_id}' if with_device else session_id,
                "client_ip": ip,
                "window_start": float(win * w),
                "window_end": float((win + 1) * w),
                "pcap_files": ";".join(sorted(g["pcap_file"].unique())),
                **({"process_name": group_key[0], "pid": int(group_key[1]),
                    "endpoint_kind": _endpoint_kind(g, settings)} if settings.session_key == "process" else {}),
                **({'device_id': device} if with_device else {}),
                **feats,
            }
        )
    extra = ["process_name", "pid", "endpoint_kind"] if settings.session_key == "process" else []
    if with_device:
        extra.append('device_id')
    return pd.DataFrame(rows, columns=META_COLUMNS + extra + FEATURE_COLUMNS)

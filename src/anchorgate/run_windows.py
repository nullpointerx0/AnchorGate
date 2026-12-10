"""Reconcile emulator run windows for labeling after sessions are built.

Run records and anchors provide label evidence; they do not change session
grouping, features or model decisions. Run metadata can mark dashboard alerts
as expected.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd


def load_run_windows(path: str | Path, anchors: pd.DataFrame, records: list[dict]) -> tuple[list[dict], Counter]:
    """Use a run only when anchors and process observations support its PID."""
    path = Path(path)
    completed: dict[str, dict] = {}
    identities: dict[str, dict] = {}
    if path.exists():
        with path.open(encoding='utf-8-sig') as fh:
            for line in fh:
                if not line.strip():
                    continue
                row = json.loads(line)
                run_id = row.get('run_id')
                if row.get('type') == 'redteam' and run_id and row.get('end') is not None:
                    completed[run_id] = row
                elif row.get('type') == 'redteam_identity' and run_id:
                    identities[run_id] = row
    by_run = {key: group for key, group in anchors.groupby('run_id')} if not anchors.empty else {}
    by_pid: dict[int, list[dict]] = defaultdict(list)
    for record in records:
        if record.get('pid') and str(record.get('process_name') or '').casefold() == 'python.exe':
            by_pid[int(record['pid'])].append(record)
    result = []
    counts = Counter(reconciled=0, conflicting=0, no_anchors=0, no_process=0)
    for run_id, run in completed.items():
        role = run.get('role')
        if role not in ('A', 'B', 'C', 'L'):
            continue
        group = by_run.get(run_id)
        if group is None or group.empty:
            counts['no_anchors'] += 1
            continue
        pids = {int(pid) for pid in group.pid}
        labels = set(group.label)
        subtype = {value for value in group.subtype if value}
        expected_label = 'benign' if role == 'L' else role
        identity = identities.get(run_id)
        if (len(pids) != 1 or 0 in pids or labels != {expected_label}
                or (role == 'L' and (len(subtype) != 1 or not subtype.issubset({'L1','L2','L3'})))
                or (role != 'L' and subtype)
                or (identity and (identity.get('role') != role or identity.get('effective_pid') not in pids))):
            counts['conflicting'] += 1
            continue
        pid = next(iter(pids))
        # A matching PID without a Python observation could be an unrelated
        # process or a reused PID, so it is not enough for a fallback label.
        if not any(run['start'] <= r.get('ts', 0) <= run['end'] for r in by_pid.get(pid, [])):
            counts['no_process'] += 1
            continue
        result.append(dict(pid=pid, start=float(run['start']), end=float(run['end']), role=role,
                           subtype=next(iter(subtype), ''), actor=group.actor.iloc[0], run_id=run_id))
        counts['reconciled'] += 1
    return result, counts


def match_run_window(row, runs: list[dict]) -> dict | None:
    """Match a whole session window, including at most five seconds of end grace."""
    if str(row.process_name).casefold() != 'python.exe' or not row.pid:
        return None
    matches = [run for run in runs if run['pid'] == row.pid and run['start'] <= row.window_start
               and row.window_end <= run['end'] + 5]
    return matches[0] if len(matches) == 1 else None

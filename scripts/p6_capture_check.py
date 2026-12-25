"""Rebuild the evaluated sessions from the captures with every server name blanked.

This checks, on the real packets, which of the 23 features depend on the server
name (SNI). It reads data/ only and writes nothing; scripts/p6_stage_l.py saves
the result. Takes a few minutes because it re-parses the captures.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import numpy as np
import pandas as pd

from anchorgate.config import Settings
from anchorgate.features.flows import build_flows, load_pcaps
from anchorgate.features.sessions import FEATURE_COLUMNS, build_sessions
from anchorgate.host import attribute_flows, load_proclog

COLLECTION_NAMES = ['20261206-172531', '20261206-215124', '20261208-075314']


def extraction_settings() -> Settings:
    """The P4 extraction settings, spelled out so environment variables cannot change them."""
    return Settings(tls_ports=[443, 8443, 11434, 18080], ai_endpoints=['127.0.0.1:11434', '::1:11434'],
                    session_key='process', window_s=60.0, burst_gap_s=0.25)


def blank_server_names(packets: pd.DataFrame) -> pd.DataFrame:
    return packets.assign(sni='')


def _stamp(path: Path) -> float:
    # Capture file names end in the local start time, as used by scripts/p4_extract.py.
    return dt.datetime.strptime(path.stem.rsplit('_', 1)[-1], '%Y%m%d%H%M%S').timestamp()


def capture_paths(data: Path, name: str, rows: pd.DataFrame) -> list[Path]:
    """Same file selection as p4_extract for a collection; a time range around the rows otherwise."""
    if name in COLLECTION_NAMES:
        info = json.loads((data / 'collection' / name / 'summary.json').read_text(encoding='utf-8-sig'))
        start = dt.datetime.fromisoformat(info['started'].replace('Z', '+00:00')).timestamp() - 10
        end = dt.datetime.fromisoformat(info['ended'].replace('Z', '+00:00')).timestamp()
    else:
        # The extra collection has no summary file. One hour of lead keeps long connections.
        start, end = float(rows.window_start.min()) - 3600, float(rows.window_end.max())
    return sorted(p for p in (data / 'pcap').glob('*.pcap') if start <= _stamp(p) <= end)


def compare(pool_rows: pd.DataFrame, rebuilt: pd.DataFrame) -> dict:
    """Count pool rows whose rebuilt value differs, feature by feature."""
    merged = pool_rows.merge(rebuilt, on='session_id', how='left', suffixes=('', '_rebuilt'), indicator=True)
    found = merged._merge == 'both'
    differing = {}
    for feature in FEATURE_COLUMNS:
        a = merged.loc[found, feature].astype(float)
        b = merged.loc[found, feature + '_rebuilt'].astype(float)
        differing[feature] = int((~np.isclose(a, b, rtol=1e-9, atol=1e-9)).sum())
    return {'pool_rows': int(len(pool_rows)), 'rebuilt_rows_found': int(found.sum()),
            'rows_differing_by_feature': differing}


def run(data: Path, pool: pd.DataFrame, hosted: pd.DataFrame) -> dict:
    settings = extraction_settings()
    records = load_proclog(data / 'proclog')
    collections = {}
    for name in COLLECTION_NAMES + ['extra']:
        rows = pool[pool.collection == name]
        paths = capture_paths(data, name, rows)
        if not paths:
            raise ValueError(f'no capture files for {name}')
        packets = load_pcaps(paths, settings.tls_ports)
        flows = attribute_flows(build_flows(packets), pd.DataFrame(), records)
        packets = packets.merge(flows[['flow_key', 'pid', 'process_name']], on='flow_key', how='left',
                                validate='many_to_one')
        rebuilt = build_sessions(blank_server_names(packets), settings)
        result = compare(rows, rebuilt)
        cohort = hosted[hosted.collection == name]
        result['hosted_cohort_rows'] = int(len(cohort))
        result['hosted_cohort_rows_still_built'] = int(cohort.session_id.isin(rebuilt.session_id).sum())
        collections[name] = result
        print(f'[p6] capture check {name} done', flush=True)
    totals = {key: sum(c[key] for c in collections.values())
              for key in ['pool_rows', 'rebuilt_rows_found', 'hosted_cohort_rows', 'hosted_cohort_rows_still_built']}
    totals['rows_differing_by_feature'] = {
        f: sum(c['rows_differing_by_feature'][f] for c in collections.values()) for f in FEATURE_COLUMNS}
    return {'method': 'build_sessions on the captures with sni set to empty; compared with stage2-pool.csv by session_id',
            'collections': collections, 'total': totals}

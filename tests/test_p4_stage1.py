import importlib.util
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location('p4_stage1', Path('scripts/p4_stage1.py'))
p4 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p4)


def test_chronological_split_boundaries():
    assert p4.assign_split(0, 0, 100) == 'train'
    assert p4.assign_split(59.999, 0, 100) == 'train'
    assert p4.assign_split(60, 0, 100) == 'calibration'
    assert p4.assign_split(75, 0, 100) == 'test'
    with pytest.raises(ValueError):
        p4.assign_split(100, 0, 100)


def test_feature_audit_covers_production_features():
    assert set(p4.FEATURE_DESCRIPTIONS) == set(p4.FEATURE_COLUMNS)


def test_emulator_runs_stay_together_and_lookalikes_are_test_only(tmp_path, monkeypatch):
    import json
    import pandas as pd
    run_name = 'collection'
    summary_dir = tmp_path / 'data' / 'collection' / run_name
    summary_dir.mkdir(parents=True)
    (summary_dir / 'summary.json').write_text(json.dumps({'started':'1970-01-01T00:00:00Z', 'ended':'1970-01-01T00:01:40Z'}))
    rows = []
    for label, subtype, pid, start in [('A', '', 11, 55), ('A', '', 11, 65), ('benign', 'L1', 12, 65), ('benign', '', 13, 80)]:
        row = dict(session_id=f'{pid}@{start}', endpoint_kind='local', label=label, subtype=subtype, pid=pid, process_name='python.exe', window_start=start, window_end=start+1, label_source='anchor')
        row.update({name: 1 for name in p4.FEATURE_COLUMNS})
        rows.append(row)
    path = tmp_path / 'sessions.csv'
    pd.DataFrame(rows).to_csv(path, index=False)
    (tmp_path/'data'/'runs.jsonl').write_text('')
    baseline = tmp_path/'data'/'review-resanitized-separated'
    baseline.mkdir()
    pd.DataFrame(rows).to_csv(baseline/'labeled.csv', index=False)
    runs = [dict(pid=11, start=50, end=70, role='A', subtype='', run_id='a'), dict(pid=12, start=65, end=70, role='L', subtype='L1', run_id='l')]
    monkeypatch.setattr(p4, 'ROOT', tmp_path)
    monkeypatch.setattr(p4, 'COLLECTIONS', {run_name: path})
    monkeypatch.setattr(p4, 'load_anchors', lambda _: None)
    monkeypatch.setattr(p4, 'load_proclog', lambda _: None)
    monkeypatch.setattr(p4, 'load_run_windows', lambda *_: (runs, {}))
    pool, _, _ = p4.prepare_pool()
    assert pool[pool.label == 'A'].split.tolist() == ['train', 'train']
    assert pool[pool.label == 'L1'].split.tolist() == ['test']
    assert pool[pool.label == 'L1'].excluded_lookalike.tolist() == [False]
    assert pool[pool.label == 'benign'].split.tolist() == ['test']

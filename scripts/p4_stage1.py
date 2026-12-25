"""P4 Stage 1: run-disjoint temporal splits and shortcut checks.

Uses separately extracted/labelled local capture pools; writes only aggregates.
Run from the repository root: python scripts/p4_stage1.py
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import struct
import zlib
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.tree import DecisionTreeClassifier

from anchorgate.collections import read_training_csv, reject_training_paths
from anchorgate.features.sessions import FEATURE_COLUMNS
from anchorgate.host import load_proclog
from anchorgate.labeling import load_anchors
from anchorgate.run_windows import load_run_windows

ROOT = Path('.')
OUT = ROOT / 'results/p4'
COLLECTIONS = {
    '20261206-172531': ROOT / 'data/p4-inputs/20261206-172531/labeled.csv',
    '20261206-215124': ROOT / 'data/p4-inputs/20261206-215124/labeled.csv',
    '20261208-075314': ROOT / 'data/p4-inputs/20261208-075314/labeled.csv',
}
CLASSES = ['benign', 'A', 'B', 'C']
DISPLAY = ['benign', 'A', 'B', 'C', 'L1', 'L2', 'L3']
FEATURE_DESCRIPTIONS = {
 'n_packets':'Number of payload-bearing packets.',
 'n_flows':'Number of unique flow keys (four-tuples).',
 'n_sni':'Number of distinct nonempty server names.',
 'ai_bytes_frac':'Bytes to configured AI domains or IP:port endpoints divided by total bytes.',
 'bytes_up':'Sum of client-to-server packet payload sizes.',
 'bytes_down':'Sum of server-to-client packet payload sizes.',
 'down_up_ratio':'Downstream bytes divided by max(1, upstream bytes).',
 'n_bursts_up':'Number of upstream bursts.',
 'n_bursts_down':'Number of downstream bursts.',
 'burst_up_mean':'Mean upstream burst size; zero if none.',
 'burst_up_std':'Population standard deviation of upstream burst sizes; zero if none.',
 'burst_up_max':'Maximum upstream burst size; zero if none.',
 'burst_down_mean':'Mean downstream burst size; zero if none.',
 'burst_down_std':'Population standard deviation of downstream burst sizes; zero if none.',
 'burst_down_max':'Maximum downstream burst size; zero if none.',
 'burst_down_dur_mean':'Mean downstream burst duration; zero if none.',
 'req_gap_mean':'Mean gap between upstream burst start times; zero if unavailable.',
 'req_gap_std':'Population standard deviation of upstream burst-start gaps; zero if unavailable.',
 'req_gap_cv':'Gap standard deviation divided by mean when mean is positive, else zero.',
 'req_gap_min':'Minimum upstream burst-start gap; zero if unavailable.',
 'req_gap_max':'Maximum upstream burst-start gap; zero if unavailable.',
 'req_size_slope':'Least-squares slope of upstream burst size versus burst index when at least three exist; else zero.',
 'active_frac':'Sum of burst durations divided by window length, capped at one.',
}


def assign_split(when: float, start: float, end: float) -> str:
    if not start <= when < end:
        raise ValueError('timestamp is outside collection window')
    fraction = (when - start) / (end - start)
    return 'train' if fraction < .60 else 'calibration' if fraction < .75 else 'test'


def prepare_pool():
    reject_training_paths('data/anchors', 'data/runs.jsonl', 'data/proclog',
                          *(ROOT / 'data/collection' / name for name in COLLECTIONS),
                          *COLLECTIONS.values())
    anchors = load_anchors('data/anchors')
    runs, reconciliation = load_run_windows('data/runs.jsonl', anchors, load_proclog('data/proclog'))
    events = [json.loads(line) for line in (ROOT / 'data/runs.jsonl').read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    run_models = {e['run_id']: e.get('model', '') for e in events if e.get('type') == 'redteam' and e.get('end') is not None}
    if anchors is not None and 'model' in anchors:
        for run_id, group in anchors.groupby('run_id'):
            values = {str(v).removeprefix('ollama/') for v in group.model if v}
            if run_models.get(run_id):
                values.add(run_models[run_id].removeprefix('ollama/'))
            run_models[run_id] = next(iter(values)) if len(values) == 1 else ''
    tasks = [e for e in events if e.get('type') == 'agent_task' and e.get('end') is not None]
    result = []
    excluded = {}
    for name, path in COLLECTIONS.items():
        summary = json.loads((ROOT / 'data/collection' / name / 'summary.json').read_text(encoding='utf-8-sig'))
        start = dt.datetime.fromisoformat(summary['started'].replace('Z', '+00:00')).timestamp()
        end = dt.datetime.fromisoformat(summary['ended'].replace('Z', '+00:00')).timestamp()
        df = read_training_csv(path)
        df = df[(df.endpoint_kind == 'local') & (df.label.isin(CLASSES))].copy()
        excluded[name] = int(((df.window_start < start) | (df.window_start >= end)).sum())
        df = df[(df.window_start >= start) & (df.window_start < end)]
        for row in df.itertuples(index=False):
            lookalike = row.subtype in ('L1', 'L2', 'L3')
            label = row.subtype if lookalike else row.label
            emulator = lookalike or row.label in ('A', 'B', 'C')
            if emulator:
                matches = [r for r in runs if r['pid'] == row.pid and r['start'] <= row.window_end
                           and r['end'] + 5 >= row.window_start
                           and ('benign' if r['role'] == 'L' else r['role']) == row.label
                           and (not lookalike or r['subtype'] == row.subtype)]
                if len(matches) != 1:
                    raise ValueError(f'{name}: expected exactly one emulator run; got {len(matches)}')
                run = matches[0]
                group = 'emulator:' + run['run_id']
                split = assign_split(run['start'], start, end)
            else:
                # Group all windows for the same process within this collection in CV.
                group = f'{name}:process:{row.process_name}:{row.pid}'
                split = assign_split(row.window_start, start, end)
            if lookalike:
                split = 'test'
            model, confidence = '', 'unknown'
            if emulator and run_models.get(run['run_id']):
                model, confidence = run_models[run['run_id']], 'confirmed'
            elif not emulator:
                matching = [e for e in tasks if e.get('tool') == str(row.process_name).lower().removesuffix('.exe')
                            and e['start'] < row.window_end and e['end'] >= row.window_start and e.get('model')]
                confirmed = [e for e in matching if e.get('pid') == row.pid]
                if len(confirmed) == 1:
                    model, confidence = confirmed[0]['model'], 'confirmed'
                elif not confirmed and len(matching) == 1:
                    model, confidence = matching[0]['model'], 'inferred'
            rowdata = {feature: float(getattr(row, feature)) for feature in FEATURE_COLUMNS}
            rowdata.update(session_id=row.session_id, collection=name, split=split, group=group, label=label,
                           excluded_lookalike=False, model=model.removeprefix('ollama/'), model_confidence=confidence,
                           window_start=row.window_start, window_end=row.window_end, label_source=row.label_source,
                           process_name=row.process_name, pid=row.pid)
            result.append(rowdata)
    # The approved extra collection is the 97-session complement of summary windows.
    baseline = read_training_csv(ROOT/'data/review-resanitized-separated/labeled.csv')
    baseline = baseline[(baseline.endpoint_kind == 'local') & baseline.label.isin(CLASSES)]
    inside = pd.Series(False, index=baseline.index)
    for name in COLLECTIONS:
        info = json.loads((ROOT/'data/collection'/name/'summary.json').read_text(encoding='utf-8-sig'))
        begin = dt.datetime.fromisoformat(info['started'].replace('Z','+00:00')).timestamp()
        finish = dt.datetime.fromisoformat(info['ended'].replace('Z','+00:00')).timestamp()
        inside |= baseline.window_start.ge(begin) & baseline.window_start.lt(finish)
    extra = baseline.loc[~inside]
    if not extra.empty:
        start, end = float(extra.window_start.min()), float(extra.window_end.max())
        known_splits = {r['group']: r['split'] for r in result if r['group'].startswith('emulator:')}
        for row in extra.itertuples(index=False):
            emulator = row.label in ('A','B','C') or row.subtype in ('L1','L2','L3')
            run_id = None
            if emulator:
                matching = [r for r in runs if r['pid'] == row.pid and r['start'] <= row.window_end
                            and r['end']+5 >= row.window_start and ('benign' if r['role']=='L' else r['role']) == row.label]
                if len(matching) == 1:
                    run_id, run_start = matching[0]['run_id'], matching[0]['start']
                else:
                    aa = anchors[(anchors.pid == row.pid) & (anchors.label == row.label)
                                 & (anchors.ts_start <= row.window_end) & (anchors.ts_end >= row.window_start)]
                    ids = set(aa.run_id)
                    if len(ids) != 1:
                        raise ValueError('extra session has ambiguous emulator run')
                    run_id = next(iter(ids))
                    run_start = float(anchors[anchors.run_id == run_id].ts_start.min())
                group = 'emulator:' + run_id
                split = known_splits.get(group) or assign_split(run_start, start, end)
            else:
                group = f'extra:process:{row.process_name}:{row.pid}'
                split = assign_split(row.window_start, start, end)
            label = row.subtype if row.subtype in ('L1','L2','L3') else row.label
            if label in ('L1','L2','L3'):
                split = 'test'
            model, confidence = '', 'unknown'
            if emulator and run_models.get(run_id):
                model, confidence = run_models[run_id], 'confirmed'
            elif not emulator:
                matching = [e for e in tasks if e.get('tool') == str(row.process_name).lower().removesuffix('.exe')
                            and e['start'] < row.window_end and e['end'] >= row.window_start and e.get('model')]
                confirmed = [e for e in matching if e.get('pid') == row.pid]
                if len(confirmed) == 1:
                    model, confidence = confirmed[0]['model'], 'confirmed'
                elif not confirmed and len(matching) == 1:
                    model, confidence = matching[0]['model'], 'inferred'
            rowdata = {feature: float(getattr(row, feature)) for feature in FEATURE_COLUMNS}
            rowdata.update(session_id=row.session_id, collection='extra', split=split, group=group, label=label,
                           excluded_lookalike=False, model=model.removeprefix('ollama/'), model_confidence=confidence,
                           window_start=row.window_start, window_end=row.window_end, label_source=row.label_source,
                           process_name=row.process_name, pid=row.pid)
            result.append(rowdata)
    df = pd.DataFrame(result)
    if not np.isfinite(df[FEATURE_COLUMNS].to_numpy(dtype=float)).all():
        raise ValueError('nonfinite features')
    assigned = df[~df.excluded_lookalike]
    leaks = assigned[assigned.label.isin(['A','B','C','L1','L2','L3'])].groupby('group').split.nunique()
    if (leaks > 1).any():
        raise ValueError('emulator run split across partitions')
    return df, excluded, dict(reconciliation)


def write_png(path: Path, values: list[float]):
    """Small dependency-free horizontal bar chart; legend is in RESULTS.md."""
    width, height = 600, 180
    pixels = bytearray([255] * width * height * 3)
    colors = [(40,100,180), (31,140,116), (175,93,37), (130,80,150), (175,140,35)]
    for i, value in enumerate(values):
        top = 10 + i * 34
        for y in range(top, top+23):
            for x in range(10, 10+round(max(0, min(1, value))*560)):
                j = (y*width+x)*3
                pixels[j:j+3] = bytes(colors[i])
    raw = b''.join(b'\x00' + pixels[y*width*3:(y+1)*width*3] for y in range(height))
    def chunk(kind, data):
        return struct.pack('>I',len(data)) + kind + data + struct.pack('>I',zlib.crc32(kind+data)&0xffffffff)
    path.write_bytes(b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB',width,height,8,2,0,0,0)) + chunk(b'IDAT',zlib.compress(raw)) + chunk(b'IEND',b''))



def model_counts():
    events = []
    for line in (ROOT / 'data/runs.jsonl').read_text(encoding='utf-8-sig').splitlines():
        if line.strip():
            events.append(json.loads(line))
    rows = []
    for name in COLLECTIONS:
        summary = json.loads((ROOT/'data/collection'/name/'summary.json').read_text(encoding='utf-8-sig'))
        start = dt.datetime.fromisoformat(summary['started'].replace('Z','+00:00')).timestamp()
        end = dt.datetime.fromisoformat(summary['ended'].replace('Z','+00:00')).timestamp()
        for event in events:
            if not start <= event.get('start', 0) < end:
                continue
            if event.get('type') == 'redteam' and event.get('end') is not None:
                rows.append((name, event.get('role',''), event.get('model','')))
            elif event.get('type') == 'agent_task' and event.get('end') is not None:
                rows.append((name, 'agent_task', event.get('model','')))
    return pd.DataFrame(rows, columns=['collection','role','model']).groupby(['collection','role','model']).size().rename('runs_or_tasks').reset_index()


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    pool, outside, reconciliation = prepare_pool()
    assignments = ROOT/'data/p4/split-assignments.csv'
    assignments.parent.mkdir(parents=True, exist_ok=True)
    pool[['session_id','collection','split','group','label','excluded_lookalike']].to_csv(assignments,index=False)
    # Inventory only: the saved full pool includes earlier/manual captures with no collection summary.
    baseline = read_training_csv(ROOT/'data/review-resanitized-separated/labeled.csv')
    baseline = baseline[(baseline.endpoint_kind == 'local') & baseline.label.isin(CLASSES)]
    inside = pd.Series(False, index=baseline.index)
    for name in COLLECTIONS:
        info = json.loads((ROOT/'data/collection'/name/'summary.json').read_text(encoding='utf-8-sig'))
        start = dt.datetime.fromisoformat(info['started'].replace('Z','+00:00')).timestamp()
        end = dt.datetime.fromisoformat(info['ended'].replace('Z','+00:00')).timestamp()
        inside |= baseline.window_start.ge(start) & baseline.window_start.lt(end)
    baseline.loc[~inside].groupby('label').size().rename('sessions').to_csv(OUT/'outside-collections.csv')
    counts = (pool[~pool.excluded_lookalike].groupby(['collection','split','label']).size()
              .reindex(pd.MultiIndex.from_product([list(COLLECTIONS), ['train','calibration','test'], DISPLAY], names=['collection','split','label']), fill_value=0).rename('sessions').reset_index())
    counts.to_csv(OUT/'split-counts.csv', index=False)
    model_counts().to_csv(OUT/'model-choices.csv',index=False)
    excluded = pool[pool.excluded_lookalike].groupby(['collection','split','label']).size().rename('sessions').reset_index()
    excluded.to_csv(OUT/'excluded-lookalikes.csv', index=False)
    eligible = pool[~pool.excluded_lookalike & pool.label.isin(CLASSES)]
    train = eligible[eligible.split == 'train']; test = eligible[eligible.split == 'test']
    if set(train.label) != set(CLASSES) or set(test.label) != set(CLASSES):
        raise ValueError('a required class is absent from train or test')
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    folds = list(cv.split(train[FEATURE_COLUMNS], train.label, groups=train.group))
    fold_counts = []
    for fit, val in folds:
        if set(train.iloc[fit].group) & set(train.iloc[val].group):
            raise ValueError('cross-validation group leakage')
        fold_counts.append(train.iloc[val].label.value_counts().to_dict())
    rows=[]
    for feature in FEATURE_COLUMNS:
        scores=[]
        for fit, val in folds:
            model=DecisionTreeClassifier(max_depth=2, random_state=42)
            model.fit(train.iloc[fit][[feature]], train.iloc[fit].label)
            scores.append(f1_score(train.iloc[val].label, model.predict(train.iloc[val][[feature]]), labels=CLASSES, average='macro',zero_division=0))
        rows.append({'feature':feature,'macro_f1_mean':float(np.mean(scores)), 'macro_f1_std':float(np.std(scores)), **{f'fold_{i+1}':float(v) for i,v in enumerate(scores)}})
    scores = pd.DataFrame(rows).sort_values('macro_f1_mean',ascending=False)
    scores.to_csv(OUT/'single-feature-cv.csv',index=False)
    shuffled = np.random.default_rng(42).permutation(train.label.to_numpy())
    model = HistGradientBoostingClassifier(random_state=42).fit(train[FEATURE_COLUMNS], shuffled)
    pred = model.predict(test[FEATURE_COLUMNS])
    control = {'seed':42,'model':'HistGradientBoostingClassifier defaults','train_sessions':len(train),'test_sessions':len(test),'test_macro_f1':float(f1_score(test.label,pred,labels=CLASSES,average='macro',zero_division=0)), 'class_order':CLASSES, 'test_actual_counts':test.label.value_counts().to_dict(), 'test_predicted_counts':pd.Series(pred).value_counts().to_dict(), 'cv_folds':5, 'cv_validation_class_counts':fold_counts, 'cv_group_rule':'emulator run; benign process PID within collection', 'input_rows_outside_this_collection':outside, 'run_reconciliation':reconciliation}
    (OUT/'shuffled-control.json').write_text(json.dumps(control,indent=2)+'\n',encoding='utf-8')
    quality = pool.assign(timeout_proxy=(pool.n_bursts_up>0)&(pool.n_bursts_down==0), few_packets=pool.n_packets<=3).groupby('label').agg(sessions=('label','size'),request_bursts_no_response=('timeout_proxy','sum'),packets_le_3=('few_packets','sum')).reindex(DISPLAY,fill_value=0)
    quality.loc['benign_total'] = quality.loc[['benign','L1','L2','L3']].sum()
    quality.to_csv(OUT/'data-quality.csv')
    write_png(OUT/'single-feature-top5.png',scores.head(5).macro_f1_mean.tolist())
    print('counts',counts.to_string(index=False)); print('excluded lookalikes',excluded.to_dict('records')); print('top5',scores.head(5).to_string(index=False)); print('control',control); print('quality',quality.to_string())

if __name__ == '__main__':
    main()

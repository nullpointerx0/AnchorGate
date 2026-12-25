"""Stage L: paper results from existing data. Reads data/, writes only results/p6/.

Usage (from anywhere):
    python scripts/p6_stage_l.py [--data-root DIR] [--skip-capture-check]

No model files are saved, nothing is downloaded, and nothing outside --out is written.
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import math
import os
import sys
from pathlib import Path

os.environ.setdefault('OMP_NUM_THREADS', '2')
REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / 'src'), str(REPO / 'scripts')]

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier  # noqa: E402

import anchorgate  # noqa: E402
from anchorgate.collections import read_training_csv  # noqa: E402
from anchorgate.features.sessions import FEATURE_COLUMNS  # noqa: E402

DEFAULT_DATA = Path(r'C:\My_projects_1\AIML_Proj\data')
CLASSES = ['benign', 'A', 'B', 'C']
ATTACK = ['A', 'B', 'C']
COLLECTION_NAMES = ['20261206-172531', '20261206-215124', '20261208-075314']
FLOW_FEATURES = ['n_packets', 'n_flows', 'bytes_up', 'bytes_down', 'down_up_ratio']  # as in p4_evaluate

# Item 2: every input derived from the server name (SNI).
SNI_FEATURES = ['n_sni', 'ai_bytes_frac']
ECH_FEATURES = [f for f in FEATURE_COLUMNS if f not in SNI_FEATURES]

# Item 4 candidate, fixed before it was scored. One candidate, no variants.
# Previous window = the session exactly 60 s earlier with the same collection, process
# name and PID, taken from the unfiltered labelled CSV. Labels are never read from it.
# A missing previous window is filled with 0 and gets no separate flag.
PREVIOUS_SOURCE = ['bytes_up', 'bytes_down', 'n_bursts_up', 'n_bursts_down']
PREVIOUS_FEATURES = ['prev_' + name for name in PREVIOUS_SOURCE]
CANDIDATE_FEATURES = list(FEATURE_COLUMNS) + PREVIOUS_FEATURES
WINDOW_S = 60

# Descriptive only (never a model input): a session with nothing sent and at most this many
# bytes received. Chosen after looking at the B test sessions.
NEAR_EMPTY_BYTES_DOWN = 16

ALPHAS = [float(a) for a in np.arange(.05, .301, .05)[:4]]  # the same floats as p4_evaluate


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / 'scripts' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def evaluator():
    """scripts/p4_evaluate.py, which loads its helper by a path relative to the repository."""
    previous = os.getcwd()
    os.chdir(REPO)
    try:
        return load_script('p4_evaluate')
    finally:
        os.chdir(previous)


def same(a, b) -> bool:
    """Recursive equality with a tiny float tolerance."""
    if isinstance(a, dict):
        return isinstance(b, dict) and a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if isinstance(a, float) or isinstance(b, float):
        return a is not None and b is not None and math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-12)
    return a == b


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f'[p6] stop: {message}')


def read_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def write_json(path: Path, value) -> None:
    text = json.dumps(value, indent=2, allow_nan=False, default=lambda v: v.item()) + '\n'
    path.write_text(text, encoding='utf-8', newline='\n')


def write_csv(path: Path, frame: pd.DataFrame) -> None:
    frame.to_csv(path, index=False, lineterminator='\n')


def load_hosted(data: Path) -> pd.DataFrame:
    """The hosted Codex and Claude cohorts, with the same filter as p4_evaluate."""
    parts = []
    for name in COLLECTION_NAMES:
        rows = pd.read_csv(data / 'p4-inputs' / name / 'labeled.csv', keep_default_na=False)
        info = read_json(data / 'collection' / name / 'summary.json')
        start, end = (dt.datetime.fromisoformat(info[k].replace('Z', '+00:00')).timestamp() for k in ('started', 'ended'))
        keep = ((rows.endpoint_kind == 'hosted') & (rows.label == 'benign') & (rows.label_source == 'process_name')
                & rows.tool.isin(['codex', 'claude']) & (rows.window_start >= start) & (rows.window_start < end))
        parts.append(rows[keep].assign(collection=name))
    return pd.concat(parts, ignore_index=True)


def hosted_rates(e, bundle, hosted: pd.DataFrame) -> dict:
    pred = e.predict(bundle, hosted)
    result = {}
    for tool in ['codex', 'claude']:
        decisions = pred.loc[hosted.tool.to_numpy() == tool, 'decision']
        rates = {v: float((decisions == v).mean()) for v in ['benign', 'unknown', 'undecided', 'A', 'B', 'C']}
        result[tool] = {'n': int(len(decisions)), 'rates': rates, 'false_alarm': float(decisions.isin(ATTACK).mean())}
    return result


def top_label_report(truth, predicted) -> dict:
    """Metrics of the most probable class only; unknown and undecided do not exist here."""
    truth, predicted = np.asarray(truth), np.asarray(predicted)
    per_class = {}
    for label in CLASSES:
        tp = int(((truth == label) & (predicted == label)).sum())
        fp = int(((truth != label) & (predicted == label)).sum())
        fn = int(((truth == label) & (predicted != label)).sum())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0
        per_class[label] = {'precision': precision, 'recall': recall, 'f1': f1, 'support': tp + fn}
    benign = truth == 'benign'
    alarms = int(np.isin(predicted[benign], ATTACK).sum())
    return {'n': int(len(truth)), 'macro_f1': float(np.mean([per_class[c]['f1'] for c in CLASSES])),
            'per_class': per_class, 'benign_n': int(benign.sum()), 'benign_false_alarms': alarms,
            'benign_false_alarm_rate': alarms / int(benign.sum()) if benign.any() else None}


# ---------------------------------------------------------------- item 1

def ablations(e, data: Path, train, cal, test) -> dict:
    """Recompute the stage3 ablations with the filters of scripts/p4_ablations.py."""
    def score(tr, ca, te, features=FEATURE_COLUMNS):
        bundle = e.make_bundle(tr, ca, features)
        return e.metrics(te, e.predict(bundle, te))

    result = {}
    t, c, z = (x[x.label_source != 'run_window'] for x in (train, cal, test))
    result['run_window_ablation'] = score(t, c, z)
    result['no_ai_bytes_frac'] = score(train, cal, test, [f for f in FEATURE_COLUMNS if f != 'ai_bytes_frac'])
    t, c, z = (x[~((x.n_bursts_up > 0) & (x.n_bursts_down == 0))] for x in (train, cal, test))
    result['timeout_proxy_ablation'] = score(t, c, z)

    events = [json.loads(line) for line in (data / 'runs.jsonl').read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    params = {}
    for event in events:
        if event.get('type') == 'redteam' and event.get('end') is not None:
            key = {'A': 'poll_s', 'B': 'upload_size', 'C': 'gap'}.get(event.get('role'))
            if key and isinstance(event.get('params', {}).get(key), (int, float)):
                params['emulator:' + event['run_id']] = float(event['params'][key])
    bounds = {}
    for label in ATTACK:
        ids = train[train.label == label].group.unique()
        bounds[label] = np.quantile([params[g] for g in ids if g in params], [.2, .8]).tolist()

    def inside(row):
        return row.group in params and bounds[row.label][0] <= params[row.group] <= bounds[row.label][1]

    t = train[train.apply(lambda r: r.label == 'benign' or inside(r), axis=1)]
    c = cal[cal.apply(lambda r: r.label == 'benign' or inside(r), axis=1)]
    z = test[test.apply(lambda r: r.label == 'benign' or (r.group in params and not inside(r)), axis=1)]
    metric = score(t, c, z)
    missing = sorted(set(CLASSES) - set(z.label))
    if missing:
        metric['macro_f1'] = None
        for label in missing:
            metric['per_class'][label] = {'precision': None, 'recall': None, 'f1': None, 'support': 0}
    result['unseen_settings'] = metric
    return result


def lightgbm_metrics(e, train, cal, test) -> dict:
    import lightgbm as lgb
    bundle = e.make_bundle(train, cal)
    clf = lgb.LGBMClassifier(n_estimators=200, learning_rate=.1, num_leaves=31, random_state=42, n_jobs=2, verbosity=-1)
    clf.fit(train[FEATURE_COLUMNS], train.label)
    classes = list(clf.classes_)
    bundle.update(clf=clf, classes=classes, cal_probs=clf.predict_proba(cal[FEATURE_COLUMNS]),
                  cal_y=np.array([classes.index(v) for v in cal.label]))
    return e.metrics(test, e.predict(bundle, test))


def paper_row(item: str, paper: float, value: float, digits: int, source: str, percent: bool = False) -> dict:
    shown = value * 100 if percent else value
    suffix = '%' if percent else ''
    status = 'confirmed' if f'{shown:.{digits}f}' == f'{paper:.{digits}f}' else 'corrected'
    return {'item': item, 'paper_value': f'{paper:.{digits}f}{suffix}', 'value_from_data': f'{shown:.{digits}f}{suffix}',
            'full_precision': value, 'source': source, 'status': status}


def collection_counts(data: Path, pool: pd.DataFrame) -> dict:
    """Evidence for the two benign test counts, 274 and 275."""
    first = pd.read_csv(REPO / 'results/p4/split-counts.csv')
    second = pd.read_csv(REPO / 'results/p4/stage2-split-counts.csv')
    outside = pd.read_csv(REPO / 'results/p4/outside-collections.csv')

    def benign(frame, split):
        rows = frame[(frame.split == split) & (frame.label == 'benign')]
        return {r.collection: int(r.sessions) for r in rows.itertuples()}

    extra = pool[pool.collection == 'extra']
    added = pool[(pool.collection == 'extra') & (pool.split == 'test') & (pool.label == 'benign')]
    return {
        'stage1_test_benign_by_collection': benign(first, 'test'),
        'stage2_test_benign_by_collection': benign(second, 'test'),
        'stage1_test_benign_total': int(sum(benign(first, 'test').values())),
        'stage2_test_benign_total': int(sum(benign(second, 'test').values())),
        'stage1_train_benign_by_collection': benign(first, 'train'),
        'pool_test_benign_rows': int(((pool.split == 'test') & (pool.label == 'benign')).sum()),
        'outside_collection_windows_benign': int(outside.loc[outside.label == 'benign', 'sessions'].iloc[0]),
        'extra_collection_benign_by_split': extra[extra.label == 'benign'].split.value_counts().to_dict(),
        'added_test_rows': [{'pool_row_index': int(i), 'collection': r.collection, 'split': r.split, 'label': r.label,
                             'label_source': r.label_source, 'process_name': r.process_name, 'pid': int(r.pid)}
                            for i, r in added.iterrows()],
    }


# ---------------------------------------------------------------- item 3

def coverage_rows(e, bundle, test: pd.DataFrame, alpha: float, variant: str) -> list[dict]:
    """Coverage and prediction-set size per true class (the conformal set, before the isolation override)."""
    pred = e.predict(bundle, test, alpha, variant)
    size = pred.prediction_set.map(len)
    rows = []
    for label in CLASSES + ['all']:
        mask = np.ones(len(pred), bool) if label == 'all' else (pred.truth == label).to_numpy()
        n = int(mask.sum())
        rows.append({'variant': variant, 'alpha': round(alpha, 2), 'class': label, 'n': n,
                     'coverage': float(pred.covered[mask].mean()) if n else None,
                     'mean_set_size': float(size[mask].mean()) if n else None,
                     'empty_sets': int((size[mask] == 0).sum()), 'single_sets': int((size[mask] == 1).sum()),
                     'multi_sets': int((size[mask] > 1).sum())})
    return rows


# ---------------------------------------------------------------- item 4 analysis

def window_position(events: list[dict], start: float, end: float) -> str:
    """Where a window sits in B's cycle, from the completed requests of its run."""
    def overlaps(a):
        return a['ts_start'] < end and a['ts_end'] >= start

    prompt = any(a['event'] == 'llm_call' and start <= a['ts_start'] < end for a in events)
    tail = any(a['event'] == 'llm_call' and a['ts_start'] < start and overlaps(a) for a in events)
    upload = any(a['event'] == 'upload' and overlaps(a) for a in events)
    if prompt:
        return 'prompt start + upload' if upload else 'prompt start only'
    if tail:
        return 'response tail + upload' if upload else 'response tail only'
    return 'upload only' if upload else 'unclear'


def occlusion(clf, rows: pd.DataFrame, features: list[str], reference: pd.Series, target: str) -> pd.DataFrame:
    """Change in P(target) when one feature is replaced by its training median.

    delta = P(target) with the real value minus P(target) with the median. Negative
    means the real value pushes the session away from the target class.
    """
    column = list(clf.classes_).index(target)
    X = rows[features].astype(float)
    base = clf.predict_proba(X)[:, column]
    result = {}
    for feature in features:
        changed = X.copy()
        changed[feature] = float(reference[feature])
        result[feature] = base - clf.predict_proba(changed)[:, column]
    return pd.DataFrame(result, index=rows.index)


def near_empty(rows: pd.DataFrame) -> pd.Series:
    return (rows.bytes_up == 0) & (rows.bytes_down <= NEAR_EMPTY_BYTES_DOWN)


def upload_attribution(data: Path) -> list[dict]:
    """How many flows to the upload sink (port 18080) got a program name."""
    result = []
    for name in COLLECTION_NAMES:
        flows = pd.read_csv(data / 'p4-inputs' / name / 'labeled-flows.csv', keep_default_na=False)
        uploads = flows[flows.server_port == 18080]
        result.append({'collection': name, 'upload_flows': int(len(uploads)),
                       'unattributed_and_dropped': int((uploads.process_name == 'unknown').sum())})
    return result


def near_empty_outcomes(pred: pd.DataFrame, test: pd.DataFrame) -> list[dict]:
    mask = near_empty(test).to_numpy()
    result = []
    for label in CLASSES:
        of_class = (pred.truth == label).to_numpy()
        decisions = pred.decision[of_class & mask]
        result.append({'class': label, 'near_empty': int(len(decisions)), 'of_test_sessions': int(of_class.sum()),
                       'decided_correctly': int((decisions == label).sum()),
                       'undecided': int((decisions == 'undecided').sum())})
    return result


def upload_visibility(anchors: list[dict], rows: pd.DataFrame) -> dict:
    """Of the B test windows with a logged upload, how many sent at least that many bytes."""
    with_upload = visible = 0
    for row in rows.itertuples():
        run_id = row.group.split(':', 1)[1]
        sizes = [a['request_bytes'] for a in anchors if a.get('run_id') == run_id and a['event'] == 'upload'
                 and row.window_start <= a['ts_start'] and a['ts_end'] < row.window_end]
        if sizes:
            with_upload += 1
            visible += int(row.bytes_up >= sum(sizes))
    return {'windows_with_a_logged_upload': with_upload, 'windows_whose_bytes_up_could_include_it': visible}


def b_analysis(data: Path, e, bundle, train, test, pool) -> tuple[dict, pd.DataFrame, pd.DataFrame]:
    anchors = [json.loads(line) for line in (data / 'anchors' / 'lab-B.jsonl').read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    rows = test[test.label == 'B']
    pred = e.predict(bundle, rows)
    pred.index = rows.index
    probs = pd.DataFrame(bundle['clf'].predict_proba(rows[FEATURE_COLUMNS]), columns=bundle['classes'], index=rows.index)
    medians = train[FEATURE_COLUMNS].median()
    deltas = occlusion(bundle['clf'], rows, list(FEATURE_COLUMNS), medians, 'B')
    cutoff = 1.0 - float(e.qhats(bundle, e.ALPHA, 'standard'))

    detail, runs = [], []
    for group in sorted(rows.group.unique()):
        run_id = group.split(':', 1)[1]
        events = [a for a in anchors if a.get('run_id') == run_id]
        require(bool(events), 'a B test run has no anchors')
        first = int(min(a['ts_start'] for a in events) // WINDOW_S)
        last = int(max(a['ts_end'] for a in events) // WINDOW_S)
        mine = rows[rows.group == group]
        built = {int(w // WINDOW_S) for w in pool[pool.group == group].window_start}
        runs.append({'run': run_id[:8], 'test_sessions': int(len(mine)),
                     'completed_llm_calls': sum(a['event'] == 'llm_call' for a in events),
                     'completed_uploads': sum(a['event'] == 'upload' for a in events),
                     'windows_from_first_to_last_request': last - first + 1,
                     'of_those_with_no_session': sum(w not in built for w in range(first, last + 1))})
        for i, row in mine.iterrows():
            ps = pred.at[i, 'prediction_set']
            order = probs.loc[i].sort_values(ascending=False)
            worst = deltas.loc[i].sort_values(key=np.abs, ascending=False).head(3)
            detail.append({'pool_row_index': int(i), 'run': run_id[:8],
                           'window_in_run': int(row.window_start // WINDOW_S) - first,
                           'position': window_position(events, row.window_start, row.window_end),
                           'label_source': row.label_source, 'decision': pred.at[i, 'decision'],
                           'prediction_set': '{' + ','.join(ps) + '}', 'top_label': order.index[0],
                           'p_top': float(order.iloc[0]), 'second_label': order.index[1], 'p_second': float(order.iloc[1]),
                           'p_B': float(probs.at[i, 'B']), 'set_cutoff': cutoff,
                           'n_packets': int(row.n_packets), 'bytes_up': int(row.bytes_up), 'bytes_down': int(row.bytes_down),
                           'n_bursts_up': int(row.n_bursts_up), 'active_frac': float(row.active_frac),
                           'near_empty': bool(row.bytes_up == 0 and row.bytes_down <= NEAR_EMPTY_BYTES_DOWN),
                           **{f'top{k + 1}_feature': name for k, name in enumerate(worst.index)},
                           **{f'top{k + 1}_delta_p_B': float(v) for k, v in enumerate(worst)}})
    detail = pd.DataFrame(detail)

    outcome = detail.set_index('pool_row_index').decision
    contributions = []
    for name in ['B', 'undecided']:
        index = outcome[outcome == name].index
        if not len(index):
            continue
        mean = deltas.loc[index].mean()
        for feature in mean.sort_values(key=np.abs, ascending=False).index:
            contributions.append({'decision': name, 'sessions': int(len(index)), 'feature': feature,
                                  'mean_delta_p_B': float(mean[feature]),
                                  'median_value_these_sessions': float(rows.loc[index, feature].median()),
                                  'median_value_train_all': float(medians[feature]),
                                  'median_value_train_B': float(train.loc[train.label == 'B', feature].median())})
    undecided = detail[detail.decision == 'undecided']
    positions = [{'position': p, 'sessions': int(len(g)),
                  **{d: int((g.decision == d).sum()) for d in ['B', 'undecided', 'unknown']},
                  'other_decision': int((~g.decision.isin(['B', 'undecided', 'unknown'])).sum()),
                  'run_window_labelled': int((g.label_source == 'run_window').sum()),
                  'near_empty': int(g.near_empty.sum()),
                  'median_bytes_up': float(g.bytes_up.median()), 'median_bytes_down': float(g.bytes_down.median())}
                 for p, g in detail.groupby('position', sort=True)]
    summary = {
        'sessions': int(len(detail)), 'runs': int(rows.group.nunique()), 'set_cutoff': cutoff,
        'positions': positions,
        'near_empty_definition': f'nothing sent and at most {NEAR_EMPTY_BYTES_DOWN} bytes received',
        'undecided_near_empty': int(undecided.near_empty.sum()),
        'near_empty_test_sessions': near_empty_outcomes(e.predict(bundle, test), test),
        'upload_attribution': upload_attribution(data), 'upload_visibility': upload_visibility(anchors, rows),
        'near_empty_all_splits': [
            {'split': split, **{c: int(near_empty(pool[(pool.split == split) & (pool.label == c)]).sum()) for c in CLASSES}}
            for split in ['train', 'calibration', 'test']],
        'undecided_set_contents': undecided.prediction_set.value_counts().to_dict(),
        'undecided_top_label': undecided.top_label.value_counts().to_dict(),
        'undecided_p_B_median': float(undecided.p_B.median()) if len(undecided) else None,
        'undecided_p_top_max': float(undecided.p_top.max()) if len(undecided) else None,
        'runs_detail': runs,
        'position_rule': ('prompt = an llm_call of the same run starts inside the window; response tail = an llm_call '
                          'started earlier and still overlaps; upload = an upload overlaps; unclear = no completed '
                          'request overlaps (anchors exist only for completed requests)'),
        'contribution_method': ('occlusion on the P4 HistGradientBoosting model: P(B) with the real value minus P(B) '
                                'with that one feature set to its median over all training sessions'),
    }
    return summary, detail, pd.DataFrame(contributions)


# ---------------------------------------------------------------- item 4 candidate

def add_previous_window(rows: pd.DataFrame, tables: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """Attach the previous window's values for the same collection, process name and PID."""
    lookups = {}
    for name, table in tables.items():
        known = table[table.process_name != 'unknown']
        keys = list(zip(known.process_name, known.pid.astype(int), known.window_start.astype(int)))
        require(len(keys) == len(set(keys)), f'duplicate program windows in the {name} CSV')
        lookups[name] = dict(zip(keys, known[PREVIOUS_SOURCE].itertuples(index=False, name=None)))
    values, found = [], []
    for row in rows.itertuples():
        previous = lookups[row.collection].get((row.process_name, int(row.pid), int(row.window_start) - WINDOW_S))
        found.append(previous is not None)
        values.append(previous if previous is not None else (0,) * len(PREVIOUS_SOURCE))
    added = pd.DataFrame(values, columns=PREVIOUS_FEATURES, index=rows.index).astype(float)
    return pd.concat([rows, added], axis=1).assign(has_previous=found)


def attacks_predicted_benign(pred: pd.DataFrame) -> int:
    return int((pred.truth.isin(ATTACK) & (pred.decision == 'benign')).sum())


def gate(base: dict, candidate: dict, base_missed: int, candidate_missed: int) -> dict:
    """All four conditions must hold; nothing is switched either way."""
    checks = [
        ('Test 1 macro-F1 not lower', base['macro_f1'], candidate['macro_f1'], candidate['macro_f1'] >= base['macro_f1']),
        ('B recall higher', base['per_class']['B']['recall'], candidate['per_class']['B']['recall'],
         candidate['per_class']['B']['recall'] > base['per_class']['B']['recall']),
        ('attacks predicted benign not higher', base_missed, candidate_missed, candidate_missed <= base_missed),
        ('benign false-alarm rate not higher', base['false_alarm_rate'], candidate['false_alarm_rate'],
         candidate['false_alarm_rate'] <= base['false_alarm_rate']),
    ]
    conditions = [{'condition': c, 'baseline': b, 'candidate': v, 'passed': bool(p)} for c, b, v, p in checks]
    return {'passed': all(c['passed'] for c in conditions), 'conditions': conditions}


# ---------------------------------------------------------------- report

def table(header: list[str], rows: list[list]) -> str:
    lines = ['| ' + ' | '.join(header) + ' |', '| ' + ' | '.join('---' for _ in header) + ' |']
    lines += ['| ' + ' | '.join(str(v) for v in row) + ' |' for row in rows]
    return '\n'.join(lines)


def pct(value) -> str:
    return 'n/a' if value is None else f'{100 * value:.1f}%'


def num(value, digits: int = 3) -> str:
    return 'n/a' if value is None else f'{value:.{digits}f}'


def render(out: Path) -> str:
    """Build RESULTS.md only from the files saved in results/p6/."""
    paper = pd.read_csv(out / 'paper-numbers.csv', dtype=str)
    one = read_json(out / 'item1-top-label.json')
    counts = read_json(out / 'item1-benign-counts.json')
    check = read_json(out / 'item2-capture-check.json')
    two = read_json(out / 'item2-no-server-name.json')
    three = pd.read_csv(out / 'item3-coverage.csv')
    cuts = read_json(out / 'item3-thresholds.json')
    four = read_json(out / 'item4-b-analysis.json')
    contributions = pd.read_csv(out / 'item4-b-contributions.csv')
    candidate = read_json(out / 'item4-candidate.json')
    doc: list[str] = []
    add = doc.append

    add('# Stage L: results from existing data\n')
    add('## Paper numbers\n')
    add(table(['Paper value', 'What it is', 'Value from data', 'Source file and key', 'Status'],
              [[r.paper_value, r.item, r.value_from_data, r.source, r.status] for r in paper.itertuples()]))
    full, flow = one['full_23_features'], one['flow_5_features']
    if f"{100 * full['benign_false_alarm_rate']:.1f}" != '1.8' and f"{100 * flow['benign_false_alarm_rate']:.1f}" == '1.8':
        add(f"\n**One correction:** 1.8% is the top-label false-alarm rate of the **5-feature** model "
            f"({flow['benign_false_alarms']}/{flow['benign_n']}). The full 23-feature model's is "
            f"{pct(full['benign_false_alarm_rate'])} ({full['benign_false_alarms']}/{full['benign_n']}).")
    add('')

    add('Everything here comes from the existing P4 pool and captures. No new traffic, no model files saved, '
        'demo model and serve untouched. Generated by `scripts/p6_stage_l.py`.\n')
    add('## 1. Source numbers\n')
    add('**Top-label** scores take the most probable class and ignore unknown and undecided. They are not the '
        'final-decision scores (macro-F1 ' + num(two['baseline']['test1']['macro_f1']) + ', false alarm '
        + pct(two['baseline']['test1']['false_alarm_rate']) + '), which are what the gateway would actually report.\n')
    models = [('full 23 features', one['full_23_features']), ('5 flow statistics', one['flow_5_features'])]
    add(table(['Top-label model (Test 1, n=450)', 'macro-F1', 'F1 benign', 'F1 A', 'F1 B', 'F1 C', 'benign false alarm'],
              [[name, num(m['macro_f1'])] + [num(m['per_class'][c]['f1']) for c in CLASSES]
               + [f"{pct(m['benign_false_alarm_rate'])} ({m['benign_false_alarms']}/{m['benign_n']})"] for name, m in models]))
    differences = one['parameter_differences']
    add('\nBoth are HistGradientBoosting ensembles; the "simple tree" is boosted trees on 5 features, not one tree. '
        'Its settings written in `p4_evaluate.py` differ from `make_bundle` only in what is spelled out: the '
        'fitted parameter sets ' + (('differ in ' + ', '.join(differences)) if differences else 'are identical') + '.\n')
    add('**Which ablation each undecided rate belongs to** (matched by value; the paper text was not available here):\n')
    add(table(['Paper', 'Ablation (`stage3-ablations.json` key)', 'Test sessions', 'Undecided', 'Note'],
              [[a['paper'], a['key'], a['n'], pct(a['undecided_rate']), a['note']] for a in one['undecided_mapping']]))
    claude = one['hosted_claude']
    share = claude['rates']['undecided']
    add('\nThe two 10.4% values (timeout-proxy ablation and LightGBM) are different numbers that round the same. '
        f"Claude hosted undecided is {round(share * claude['n'])}/{claude['n']} = {share:.6f}, so {pct(share)}. "
        'Round from this value: rounding the four-digit 0.3945 a second time could wrongly give 39.5%.\n')
    add('### Why benign is 274 in one table and 275 in another\n')
    s1, s2 = counts['stage1_test_benign_by_collection'], counts['stage2_test_benign_by_collection']
    add(table(['Collection', 'Stage 1 test benign', 'Stage 2 test benign'],
              [[k, s1.get(k, 0), s2[k]] for k in s2]
              + [['**total**', counts['stage1_test_benign_total'], counts['stage2_test_benign_total']]]))
    row = counts['added_test_rows'][0]
    add(f"\nStage 1 (`split-counts.csv`) used only windows inside the three collection summaries. Stage 2 added the "
        f"labelled windows outside them as a fourth `extra` collection (`stage2-split-counts.csv`). "
        f"{counts['outside_collection_windows_benign']} of those are benign: "
        f"{counts['extra_collection_benign_by_split'].get('train', 0)} went to train and "
        f"{counts['extra_collection_benign_by_split'].get('test', 0)} to test. That one test session is row index "
        f"{row['pool_row_index']} of `data/p4/stage2-pool.csv` ({row['process_name']}, PID {row['pid']}, labelled by "
        f"{row['label_source']}). So 275 is the number to use. The "
        f"{counts['stage1_train_benign_by_collection']['20261208-075314']} in the 20261208 *train* row is a "
        f"coincidence, not the old test total.\n")

    add('## 2. No server-name information (ECH-like)\n')
    total = check['total']
    changed = {k: v for k, v in total['rows_differing_by_feature'].items() if v}
    add('**Removed:** the features `n_sni` (number of distinct server names) and `ai_bytes_frac` (share of bytes '
        f"to AI destinations, which matches server names as well as IP:port). {two['feature_count']} features remain. "
        'The classifier and the isolation forest were refitted and conformal thresholds recalibrated on the same split.\n')
    add('**Kept, and needed:** IP:port endpoint configuration (`127.0.0.1:11434`, `::1:11434`) to decide which local '
        'traffic forms a session, and the service-port list. No label came from a server name: benign labels on '
        'hosted sessions come from the process name.\n')
    add(f"**Checked on the real captures:** all {total['pool_rows']} evaluated sessions were rebuilt with every server "
        f"name blanked ({total['rebuilt_rows_found']} found). Features that changed: "
        + (', '.join(f'`{k}` ({v} rows)' for k, v in changed.items()) or 'none')
        + f". `n_sni` is one of the removed features; the {two['feature_count']} kept features are identical on every "
        'row. '
        + ('' if 'ai_bytes_frac' in changed else '`ai_bytes_frac` did not change on these local sessions, but it is '
           'removed anyway because it reads server names. ')
        + f"Of the {total['hosted_cohort_rows']} hosted sessions, "
        f"{total['hosted_cohort_rows_still_built']} are still built without server names.\n")
    add(f"**Limits:** which sessions are in the hosted cohorts below (and whether they become sessions at all) was "
        "decided using server names; their benign label comes from the process name. "
        'A sensor that really has none would need IP:port configuration for hosted providers to see those sessions '
        f"at all. Sessions marked `mixed` (local endpoint plus hosted server name), which would turn into `local` "
        f"without server names: {two['mixed_sessions']['total']}. So these numbers measure the model without "
        'server-name features, not a full ECH deployment.\n')
    base, ech = two['baseline'], two['no_server_name']

    def test_row(name, m):
        return ([name, num(m['macro_f1'])] + [num(m['per_class'][c]['f1']) for c in CLASSES]
                + [pct(m['false_alarm_rate']), pct(m['unknown_rate']), pct(m['undecided_rate']), pct(m['coverage'])])

    add(table(['Test 1 (n=450), final decisions', 'macro-F1', 'F1 benign', 'F1 A', 'F1 B', 'F1 C', 'false alarm',
               'unknown', 'undecided', 'coverage'],
              [test_row('baseline, 23 features', base['test1']), test_row('no server-name information (ECH-like)', ech['test1'])]))
    add('')
    add(table(['Hosted cohort', 'model', 'n', 'false alarm', 'unknown', 'undecided', 'benign'],
              [[tool, name, h[tool]['n'], pct(h[tool]['false_alarm']), pct(h[tool]['rates']['unknown']),
                pct(h[tool]['rates']['undecided']), pct(h[tool]['rates']['benign'])]
               for tool in ['codex', 'claude'] for name, h in [('baseline', base['hosted']), ('ECH-like', ech['hosted'])]]))
    for tool in ['codex', 'claude']:
        before, after = base['hosted'][tool]['rates'], ech['hosted'][tool]['rates']
        add(f"\n{tool}: unknown {pct(before['unknown'])} to {pct(after['unknown'])}, undecided "
            f"{pct(before['undecided'])} to {pct(after['undecided'])}, benign {pct(before['benign'])} to "
            f"{pct(after['benign'])}.")
    add('\nThe unknown flags on hosted traffic disappear once the outlier check no longer sees the two server-name '
        'features. That is not an improvement in itself: those sessions are now mostly called benign or undecided by a '
        'model that was trained only on local traffic.')
    add(f"\nTop-label macro-F1: baseline {num(base['top_label_macro_f1'])}, ECH-like {num(ech['top_label_macro_f1'])}. "
        f"`n_sni` was not constant in training ({two['n_sni_nonzero_train']} of {two['n_train']} sessions had one or more server "
        'names). Differences on Test 1 rest on a few sessions from a small number of attack runs.\n')

    add('## 3. Coverage per class\n')
    add('**Coverage** is how often the true class is in the conformal prediction set. **Set size** is how many '
        'classes the set holds; it can be 0, which the system reports as undecided. Both are measured on the set '
        'itself, before the outlier check can override the decision to unknown.\n')
    calibration = ', '.join(f'{k} {v}' for k, v in cuts['calibration_sessions'].items())
    add(f'Calibration sessions per class: {calibration}. Test 1 sessions per class are in the table headers.\n')
    standard = three[three.variant == 'standard']
    n = {r['class']: r['n'] for _, r in standard[standard.alpha == .1].iterrows()}
    labels = CLASSES + ['all']
    rows = []
    for alpha, group in standard.groupby('alpha'):
        by = group.set_index('class')
        rows.append([f'{alpha:.2f}'] + [f"{pct(by.coverage[c])} / {by.mean_set_size[c]:.2f}" for c in labels])
    add('Standard conformal (coverage / mean set size):\n')
    add(table(['alpha (target coverage = 1 - alpha)'] + [f'{c} (n={n[c]})' for c in labels], rows))
    mondrian = three[(three.variant == 'mondrian') & (three.alpha == .1)].set_index('class')
    plain = standard[standard.alpha == .1].set_index('class')
    add('\nAlpha 0.10, standard against Mondrian (a separate cutoff per class):\n')
    add(table(['class', 'n', 'standard coverage', 'Mondrian coverage', 'standard set size', 'Mondrian set size',
               'standard empty sets', 'Mondrian empty sets'],
              [[c, n[c], pct(plain.coverage[c]), pct(mondrian.coverage[c]), f'{plain.mean_set_size[c]:.2f}',
                f'{mondrian.mean_set_size[c]:.2f}', plain.empty_sets[c], mondrian.empty_sets[c]] for c in labels]))
    needed = cuts['probability_needed_to_enter_set']
    add('\nProbability a class needs to enter the set (1 - qhat):\n')
    add(table(['standard alpha', 'needed'], [[a, f'{v:.6g}'] for a, v in needed['standard'].items()]))
    add('')
    add(table(['Mondrian 0.10 class', 'needed'], [[c, f"{needed['mondrian_0.10'][c]:.7g}"] for c in CLASSES]))
    add(f"\nThe model's probabilities sit very close to 0 or 1, so the standard cutoff at alpha 0.10 is "
        f"{needed['standard']['0.10']:.4f}: any session with real doubt gets an empty set. This is why mean set "
        f"size is below 1. Mondrian's B coverage comes from a very low bar ({needed['mondrian_0.10']['B']:.2g}), "
        f"and its benign bar is very high ({needed['mondrian_0.10']['benign']:.7f}).")
    short = [f"{alpha:.2f} ({pct(g.set_index('class').coverage['all'])} against {pct(1 - alpha)})"
             for alpha, g in standard.groupby('alpha') if g.set_index('class').coverage['all'] < 1 - alpha]
    if short:
        add(f"\nEven the all-sessions coverage is slightly under target at alpha {', '.join(short)}. Mondrian's B "
            f"cutoff comes from only {cuts['calibration_sessions']['B']} calibration sessions.")
    add('\n**The guarantee is marginal.** Standard conformal promises that, averaged over all sessions, the true '
        'class is in the set at least 1 - alpha of the time, and only if calibration and test sessions are '
        'exchangeable (look like draws from the same source). It promises nothing for each class: a class with many '
        'sessions can carry the average while another falls well short. Here the split is by time and neighbouring '
        'windows are correlated, so exchangeability is doubtful. Mondrian targets each class separately, but it '
        f"needs the same assumption: at alpha 0.10 its benign coverage is {pct(mondrian.coverage['benign'])}, "
        'below the 90% target.\n')

    add('## 4. Class B\n')
    add('### Analysis (looks at test sessions)\n')
    add(f"{four['sessions']} B test sessions from only {four['runs']} emulator runs, so windows are correlated and "
        'small differences mean little.\n')
    add(f"**Window position rule:** {four['position_rule']}.\n")
    add('"Upload" here means the anchor log says an upload happened in that window, not that the sensor saw it.\n')
    add(table(['position in B cycle', 'sessions', 'decided B', 'undecided', 'unknown', 'other', 'near-empty',
               'labelled by run window', 'median bytes up', 'median bytes down'],
              [[p['position'], p['sessions'], p['B'], p['undecided'], p['unknown'], p['other_decision'], p['near_empty'],
                p['run_window_labelled'], f"{p['median_bytes_up']:.0f}", f"{p['median_bytes_down']:.0f}"]
               for p in four['positions']]))
    add(f"\n**Most undecided B windows are near-empty.** {four['undecided_near_empty']} of the "
        f"{sum(p['undecided'] for p in four['positions'])} undecided sessions have {four['near_empty_definition']}: "
        'B appears to be idle between cycles and only a few bytes cross the open connection (this looks like '
        'keep-alive traffic; the packets were not inspected). '
        + ', '.join(r['class'] for r in four['near_empty_test_sessions'] if r['near_empty'] and r['class'] != 'B')
        + ' has the same kind of window, so a single window cannot tell the classes apart (the byte limit was chosen '
        'after looking at these sessions; it only describes them):\n')
    add(table(['near-empty sessions by split'] + CLASSES,
              [[r['split']] + [r[c] for c in CLASSES] for r in four['near_empty_all_splits']]))
    totals = {c: sum(r[c] for r in four['near_empty_all_splits']) for c in CLASSES}
    if not totals['benign']:
        add('\n**Possible lab artefact:** no ordinary benign session in any split is near-empty; in this data only '
            'emulators produce them. A model can therefore learn "near-empty means attack" at no cost to the '
            'false-alarm rate measured here.\n')
    add('Near-empty sessions in Test 1:\n')
    add(table(['class', 'near-empty test sessions', 'of test sessions', 'decided correctly', 'undecided'],
              [[r['class'], r['near_empty'], r['of_test_sessions'], r['decided_correctly'], r['undecided']]
               for r in four['near_empty_test_sessions']]))
    uploads = four['upload_attribution']
    seen = four['upload_visibility']
    add(f"\n**B's upload is mostly invisible.** {seen['windows_with_a_logged_upload']} B test windows contain a logged "
        f"upload; in {seen['windows_whose_bytes_up_could_include_it']} of them did the session send at least as many "
        f"bytes as that upload. Across all traffic, of {sum(u['upload_flows'] for u in uploads)} flows to the upload port "
        f"(18080) in the three collections, {sum(u['unattributed_and_dropped'] for u in uploads)} got no program name "
        'and were dropped before sessions were built (`upload_attribution` in `item4-b-analysis.json`; this count '
        'also includes look-alike uploads). This is a property of the current pipeline; it was not changed here.\n')
    add('A minute with no packet at all to the AI endpoint produces no session. Windows between each run\'s first and '
        'last completed request that have no session (a run can have more sessions than this span, because idle '
        'sessions continue after the last request):\n')
    add(table(['run', 'test sessions', 'LLM calls', 'uploads', 'windows spanned', 'without a session'],
              [[r['run'], r['test_sessions'], r['completed_llm_calls'], r['completed_uploads'],
                r['windows_from_first_to_last_request'], r['of_those_with_no_session']] for r in four['runs_detail']]))
    add(f"\n**Set contents of the undecided sessions** (`{{}}` is an empty set): "
        + ', '.join(f'`{k}` x{v}' for k, v in four['undecided_set_contents'].items())
        + f". A class enters the set only if its probability is at least {num(four['set_cutoff'], 4)}. Top label of the "
        'undecided sessions: ' + ', '.join(f'{k} {v}' for k, v in four['undecided_top_label'].items())
        + f"; median P(B) {num(four['undecided_p_B_median'])}; highest top probability "
        f"{num(four['undecided_p_top_max'], 4)}. Undecided therefore means no class was confident enough, not a tie "
        'between two classes.\n')
    add(f"**Feature contributions:** {four['contribution_method']}. A positive value means the session's own value "
        'supports B compared with a typical training session; negative means it pushes away. One-at-a-time replacement understates features that move together. Top five by size:\n')
    for name, title in [('undecided', 'Undecided B sessions'), ('B', 'Correctly decided B sessions')]:
        top = contributions[contributions.decision == name].head(5)
        if len(top):
            add(f'{title} (n={int(top.sessions.iloc[0])}):\n')
            add(table(['feature', 'mean change in P(B)', 'median here', 'median train B', 'median train all'],
                      [[f'`{r.feature}`', f'{r.mean_delta_p_B:+.3f}', f'{r.median_value_these_sessions:.4g}',
                        f'{r.median_value_train_B:.4g}', f'{r.median_value_train_all:.4g}'] for r in top.itertuples()]))
            add('')
    add('Per-session rows (position, set, probabilities, top three features): `item4-b-sessions.csv`. All features: '
        '`item4-b-contributions.csv`.\n')

    add('### Candidate: previous-window context\n')
    add('Added features: ' + ', '.join(f'`{f}`' for f in candidate['added_features'])
        + '. ' + candidate['rule'] + ' One candidate, fixed in code before scoring; no variants were tried. The '
        'analysis above used B test sessions, so this is not a blind test of the idea.\n')
    add('**Shortcut risk:** zeros also mean "no AI session in the previous minute", which can stand in for how old a '
        'process is. "Missing" does not mean "no traffic": an upload-only minute is invisible. Share of sessions '
        'that have a previous window:\n')
    share = candidate['has_previous_share']
    add(table(['split'] + CLASSES, [[s] + [pct(share[s].get(c)) for c in CLASSES] for s in ['train', 'calibration', 'test']]))
    base_m, cand_m = candidate['baseline'], candidate['candidate']
    add('')
    add(table(['Test 1, final decisions', 'macro-F1', 'F1 benign', 'F1 A', 'F1 B', 'F1 C', 'false alarm', 'unknown',
               'undecided', 'coverage'],
              [test_row('baseline, 23 features', base_m), test_row(f"candidate, {candidate['feature_count']} features", cand_m)]))
    add('')
    verdict = candidate['gate']

    def show(c, key):
        value = c[key]
        if c['condition'] == 'attacks predicted benign not higher':
            return str(value)
        if c['condition'] == 'benign false-alarm rate not higher':
            return pct(value)
        return num(value, 4)

    add(table(['Gate condition', 'baseline', 'candidate', 'result'],
              [[c['condition'], show(c, 'baseline'), show(c, 'candidate'), 'pass' if c['passed'] else 'FAIL']
               for c in verdict['conditions']]))
    add(f"\n**Gate: {'PASS' if verdict['passed'] else 'FAIL'}.** Nothing was switched either way.\n")
    old_n, new_n = candidate['gate_counts']['baseline'], candidate['gate_counts']['candidate']
    add(f"Read it with these limits. **Small sample:** correct B sessions go from {old_n['b_correct']}/"
        f"{old_n['b_sessions']} to {new_n['b_correct']}/{new_n['b_sessions']}, over only "
        f"{candidate['gate_counts']['b_runs']} runs, and false alarms from {old_n['false_alarms']}/"
        f"{old_n['benign_sessions']} to {new_n['false_alarms']}/{new_n['benign_sessions']}. **Near-empty windows:** "
        f"{candidate['b_gained']['near_empty']} of the {candidate['b_gained']['sessions']} gained B sessions and "
        f"{candidate['a_gained']['near_empty']} of the {candidate['a_gained']['sessions']} gained A sessions are "
        'near-empty. No benign session here looks like that (see the analysis above), so the false-alarm condition '
        'cannot test these decisions. **Hosted traffic:** benign decisions fall sharply (table below).\n')
    for label, key in [('B', 'b_transitions'), ('A', 'a_transitions')]:
        add(f'{label} sessions, baseline decision to candidate decision: '
            + '; '.join(f"{t['baseline']} to {t['candidate']}: {t['sessions']}" for t in candidate[key]) + '.\n')
    gained, lost = candidate['b_gained'], candidate['b_lost']
    add(f"B gained {gained['sessions']} sessions across {gained['runs']} runs ({gained['near_empty']} of them "
        'near-empty; by position: ' + ', '.join(f'{k} {v}' for k, v in gained['by_position'].items())
        + f") and lost {lost['sessions']} across {lost['runs']}. For near-empty windows the new features carry over "
        'what the same process did a minute earlier, so the gain depends on runs looking like the training runs.\n')
    add('### Hosted cohorts with the candidate (not part of the gate, but read this before using it)\n')
    hosted_new = candidate['hosted_candidate']
    add(table(['cohort', 'model', 'n', 'false alarm', 'benign', 'undecided', 'unknown'],
              [[t, name, h[t]['n'], pct(h[t]['false_alarm']), pct(h[t]['rates']['benign']),
                pct(h[t]['rates']['undecided']), pct(h[t]['rates']['unknown'])]
               for t in ['codex', 'claude'] for name, h in [('baseline', base['hosted']), ('candidate', hosted_new)]]))
    worse = [t for t in ['codex', 'claude'] if hosted_new[t]['rates']['benign'] < base['hosted'][t]['rates']['benign']]
    if worse:
        add('\n**Warning:** on hosted traffic the candidate calls fewer real sessions benign for '
            + ' and '.join(worse) + ' (table above). The gate only looks at local Test 1, so its result does not '
            'show this. A passing gate is not a recommendation to switch models.')

    add('\n## Choices made where the spec was open\n')
    add('- Near-empty windows and upload visibility were added to the B analysis; neither changes any model.')
    add('- The paper\'s four F1 values are read in the order benign, A, B, C.\n'
        '- "Benign false alarm" means a benign session called A, B or C; unknown and undecided are not false alarms.\n'
        '- ECH-like test: same rows and same split as the baseline; only server-name inputs removed.\n'
        '- Previous window: any endpoint kind and any label counts as context; missing is 0, no flag.\n'
        '- B analysis groups windows by the completed requests of the same run; anything else is "unclear".\n'
        '- `docs/`, `docs/TASKS.md` and `.ai/handoff.md` were not edited: the Stage L scope forbids it.\n')
    add('## Reproduce\n')
    add('From the repository root, with the project venv: `python scripts/p6_stage_l.py` '
        '(add `--data-root DIR` if `data/` is elsewhere). It first checks that the pool reproduces '
        '`results/p4/stage2-metrics.json` and stops if not. The capture check takes a few minutes; '
        '`--skip-capture-check` reuses its saved result.\n')
    return '\n'.join(doc)


# ---------------------------------------------------------------- main

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--data-root', type=Path, default=DEFAULT_DATA)
    parser.add_argument('--out', type=Path, default=REPO / 'results' / 'p6')
    parser.add_argument('--skip-capture-check', action='store_true', help='reuse the saved item2-capture-check.json')
    args = parser.parse_args()
    data, out = args.data_root.resolve(), args.out.resolve()
    require(Path(anchorgate.__file__).resolve().is_relative_to(REPO / 'src'), 'anchorgate is not imported from this worktree')
    require(not out.is_relative_to(data), 'the output folder must not be inside data/')
    out.mkdir(parents=True, exist_ok=True)
    e = evaluator()

    pool = read_training_csv(data / 'p4' / 'stage2-pool.csv')
    ordinary = pool[pool.label.isin(CLASSES)]
    train, cal, test = (ordinary[ordinary.split == s] for s in ('train', 'calibration', 'test'))
    hosted = load_hosted(data)

    # Gate before anything else: the saved P4 numbers must come back from this pool.
    saved = read_json(REPO / 'results/p4/stage2-metrics.json')
    bundle = e.make_bundle(train, cal)
    pred = e.predict(bundle, test)
    base_metrics = e.metrics(test, pred)
    base_hosted = hosted_rates(e, bundle, hosted)
    simple = HistGradientBoostingClassifier(max_iter=200, random_state=42).fit(train[FLOW_FEATURES], train.label)
    full_top = top_label_report(test.label, pred.top)
    flow_top = top_label_report(test.label, simple.predict(test[FLOW_FEATURES]))
    require(same(base_metrics, saved['variants']['standard']), 'standard Test 1 metrics do not reproduce')
    require(same(e.metrics(test, e.predict(bundle, test, variant='mondrian')), saved['variants']['mondrian']),
            'Mondrian Test 1 metrics do not reproduce')
    for tool in ['codex', 'claude']:
        want = {k: saved['hosted'][tool][k] for k in ['n', 'rates', 'false_alarm']}
        require(same(base_hosted[tool], want), f'hosted {tool} does not reproduce')
    require(same(full_top['macro_f1'], saved['baselines']['full_top_macro_f1']), 'full top-label score does not reproduce')
    require(same(flow_top['macro_f1'], saved['baselines']['simple_flow_stats_top_macro_f1']), 'flow score does not reproduce')
    print('[p6] P4 stage 2 metrics reproduced', flush=True)

    # Item 1
    full_params, flow_params = bundle['clf'].get_params(), simple.get_params()
    differences = sorted(k for k in full_params if full_params[k] != flow_params[k])
    recomputed = ablations(e, data, train, cal, test)
    saved3 = read_json(REPO / 'results/p4/stage3-ablations.json')
    stored = {'no_ai_bytes_frac': saved3['no_ai_bytes_frac']['without'],
              'run_window_ablation': saved3['run_window_ablation']['without'],
              'timeout_proxy_ablation': saved3['timeout_proxy_ablation']['without'],
              'unseen_settings': saved3['unseen_settings']['evaluation']['metrics']}
    for key, value in stored.items():
        require(same(recomputed[key]['undecided_rate'], value['undecided_rate']), f'ablation {key} does not reproduce')
    light = lightgbm_metrics(e, train, cal, test)
    saved_light = read_json(REPO / 'results/p4/lightgbm-comparison.json')['metrics']
    require(same(light['undecided_rate'], saved_light['undecided_rate']), 'LightGBM undecided rate does not reproduce')
    notes = {'no_ai_bytes_frac': ('9.8%', 'same test sessions as baseline'),
             'run_window_ablation': ('13.2%', 'run-window rows removed, so a different test set'),
             'timeout_proxy_ablation': ('10.4%', 'filtered rows, so a different test set'),
             'unseen_settings': ('8.2%', 'different test set with no C sessions; no macro-F1')}
    mapping = [{'paper': paper, 'key': key, 'n': recomputed[key]['n'],
                'undecided_rate': recomputed[key]['undecided_rate'], 'note': note}
               for key, (paper, note) in notes.items()]
    write_json(out / 'item1-top-label.json', {
        'full_23_features': full_top, 'flow_5_features': {**flow_top, 'features': FLOW_FEATURES},
        'parameter_differences': differences, 'undecided_mapping': mapping,
        'lightgbm': light, 'ablations': recomputed, 'hosted_claude': base_hosted['claude']})
    write_json(out / 'item1-benign-counts.json', collection_counts(data, pool))

    top_source = 'results/p6/item1-top-label.json: full_23_features'
    rows = [paper_row('full model top-label macro-F1', .904, full_top['macro_f1'], 3,
                      top_source + '.macro_f1; results/p4/stage2-metrics.json: baselines.full_top_macro_f1')]
    for label, paper in zip(CLASSES, [.987, .885, .785, .960]):
        rows.append(paper_row(f'full model top-label F1, {label}', paper, full_top['per_class'][label]['f1'], 3,
                              f'{top_source}.per_class.{label}.f1'))
    rows.append(paper_row('full model top-label benign false alarm', 1.8, full_top['benign_false_alarm_rate'], 1,
                          top_source + '.benign_false_alarm_rate', percent=True))
    rows.append(paper_row('5-feature flow-statistics macro-F1', .888, flow_top['macro_f1'], 3,
                          'results/p6/item1-top-label.json: flow_5_features.macro_f1; '
                          'results/p4/stage2-metrics.json: baselines.simple_flow_stats_top_macro_f1'))
    keys = {'no_ai_bytes_frac': 'no_ai_bytes_frac.without', 'run_window_ablation': 'run_window_ablation.without',
            'timeout_proxy_ablation': 'timeout_proxy_ablation.without', 'unseen_settings': 'unseen_settings.evaluation.metrics'}
    names = {'no_ai_bytes_frac': 'undecided, without ai_bytes_frac', 'run_window_ablation': 'undecided, without run-window labels',
             'timeout_proxy_ablation': 'undecided, without timeout-proxy rows', 'unseen_settings': 'undecided, unseen settings'}
    for entry in mapping:
        rows.append(paper_row(names[entry['key']], float(entry['paper'].rstrip('%')), entry['undecided_rate'], 1,
                              f"results/p4/stage3-ablations.json: {keys[entry['key']]}.undecided_rate", percent=True))
    rows.append(paper_row('undecided, LightGBM', 10.4, light['undecided_rate'], 1,
                          'results/p4/lightgbm-comparison.json: metrics.undecided_rate', percent=True))
    rows.append(paper_row('undecided, Claude hosted', 39.4, base_hosted['claude']['rates']['undecided'], 1,
                          'results/p4/stage2-metrics.json: hosted.claude.rates.undecided', percent=True))
    write_csv(out / 'paper-numbers.csv', pd.DataFrame(rows))
    print('[p6] item 1 done', flush=True)

    # Item 2
    if not args.skip_capture_check:
        import p6_capture_check
        write_json(out / 'item2-capture-check.json', p6_capture_check.run(data, pool, hosted))
    check = read_json(out / 'item2-capture-check.json')
    changed = sorted(f for f in ECH_FEATURES if check['total']['rows_differing_by_feature'][f])
    require(not changed, f'features kept for the ECH-like test depend on server names: {changed}')
    require(check['total']['rebuilt_rows_found'] == len(pool), 'capture check did not rebuild every pool row')
    mixed = {}
    for name in COLLECTION_NAMES:
        kinds = pd.read_csv(data / 'p4-inputs' / name / 'labeled.csv', keep_default_na=False).endpoint_kind
        mixed[name] = int((kinds == 'mixed').sum())
    review = read_training_csv(data / 'review-resanitized-separated' / 'labeled.csv')
    mixed['review-resanitized-separated (source of extra)'] = int((review.endpoint_kind == 'mixed').sum())
    mixed['total'] = sum(mixed.values())
    require(not (pool.process_name == 'unknown').any(), 'pool has unknown-process rows, which group by server name')
    ech = e.make_bundle(train, cal, ECH_FEATURES)
    ech_pred = e.predict(ech, test)
    write_json(out / 'item2-no-server-name.json', {
        'name': 'no server-name information (ECH-like)', 'removed_features': SNI_FEATURES,
        'feature_count': len(ECH_FEATURES), 'features': ECH_FEATURES, 'mixed_sessions': mixed,
        'n_sni_nonzero_train': int((train.n_sni > 0).sum()), 'n_train': int(len(train)),
        'baseline': {'test1': base_metrics, 'hosted': base_hosted, 'top_label_macro_f1': full_top['macro_f1'],
                     'isolation': bundle['chosen']},
        'no_server_name': {'test1': e.metrics(test, ech_pred), 'hosted': hosted_rates(e, ech, hosted),
                           'top_label_macro_f1': top_label_report(test.label, ech_pred.top)['macro_f1'],
                           'isolation': ech['chosen']}})
    print('[p6] item 2 done', flush=True)

    # Item 3
    coverage = []
    for alpha in ALPHAS:
        coverage += coverage_rows(e, bundle, test, alpha, 'standard')
    coverage += coverage_rows(e, bundle, test, .1, 'mondrian')
    old = pd.read_csv(REPO / 'results/p4/alpha-coverage.csv')
    for row in coverage:
        match = old[(old.variant == row['variant']) & (old.alpha == row['alpha']) & (old.label == row['class'])]
        if row['class'] != 'all':
            require(len(match) == 1 and same(float(match.coverage.iloc[0]), row['coverage']),
                    'coverage differs from results/p4/alpha-coverage.csv')
    write_csv(out / 'item3-coverage.csv', pd.DataFrame(coverage))
    write_json(out / 'item3-thresholds.json', {
        'calibration_sessions': {c: int((cal.label == c).sum()) for c in CLASSES},
        'probability_needed_to_enter_set': {
            'standard': {f'{a:.2f}': 1.0 - float(e.qhats(bundle, a, 'standard')) for a in ALPHAS},
            'mondrian_0.10': dict(zip(bundle['classes'], (1.0 - e.qhats(bundle, .1, 'mondrian')).tolist()))}})
    print('[p6] item 3 done', flush=True)

    # Item 4 analysis
    summary, sessions, contributions = b_analysis(data, e, bundle, train, test, pool)
    write_json(out / 'item4-b-analysis.json', summary)
    write_csv(out / 'item4-b-sessions.csv', sessions)
    write_csv(out / 'item4-b-contributions.csv', contributions)

    # Item 4 candidate
    tables = {name: read_training_csv(data / 'p4-inputs' / name / 'labeled.csv') for name in COLLECTION_NAMES}
    tables['extra'] = review
    extended = add_previous_window(pool, tables)
    hosted_extended = add_previous_window(hosted, tables)
    ex = extended[extended.label.isin(CLASSES)]
    tr, ca, te = (ex[ex.split == s] for s in ('train', 'calibration', 'test'))
    new = e.make_bundle(tr, ca, CANDIDATE_FEATURES)
    new_pred = e.predict(new, te)
    new_metrics = e.metrics(te, new_pred)
    moves = pd.DataFrame({'truth': pred.truth.to_numpy(), 'baseline': pred.decision.to_numpy(),
                          'candidate': new_pred.decision.to_numpy(), 'run': test.group.to_numpy(),
                          'pool_row_index': test.index.to_numpy(), 'near_empty': near_empty(test).to_numpy()})
    require((te.index == test.index).all(), 'candidate and baseline test rows differ')

    def transitions(label):
        counted = moves[moves.truth == label][['baseline', 'candidate']].value_counts().rename('sessions').reset_index()
        return counted.sort_values(['baseline', 'candidate']).to_dict('records')

    gained = moves[(moves.truth == 'B') & (moves.baseline != 'B') & (moves.candidate == 'B')]
    lost = moves[(moves.truth == 'B') & (moves.baseline == 'B') & (moves.candidate != 'B')]
    positions = sessions.set_index('pool_row_index').position
    gained_a = moves[(moves.truth == 'A') & (moves.baseline != 'A') & (moves.candidate == 'A')]

    def gate_counts(p):
        is_b, is_benign = p.truth == 'B', p.truth == 'benign'
        return {'b_correct': int((is_b & (p.decision == 'B')).sum()), 'b_sessions': int(is_b.sum()),
                'false_alarms': int((is_benign & p.decision.isin(ATTACK)).sum()), 'benign_sessions': int(is_benign.sum())}
    write_json(out / 'item4-candidate.json', {
        'added_features': PREVIOUS_FEATURES, 'feature_count': len(CANDIDATE_FEATURES),
        'rule': ('Previous window = the session exactly 60 s earlier with the same collection, process name and PID; '
                 'if there is none, all four are 0 and no flag is added.'),
        'has_previous_share': {s: {c: float(g.has_previous.mean()) for c, g in frame.groupby('label')}
                               for s, frame in [('train', tr), ('calibration', ca), ('test', te)]},
        'isolation': new['chosen'], 'baseline': base_metrics, 'candidate': new_metrics,
        'gate': gate(base_metrics, new_metrics, attacks_predicted_benign(pred), attacks_predicted_benign(new_pred)),
        'b_transitions': transitions('B'), 'a_transitions': transitions('A'),
        'b_gained': {'sessions': int(len(gained)), 'runs': int(gained.run.nunique()),
                     'near_empty': int(gained.near_empty.sum()),
                     'by_position': positions.loc[gained.pool_row_index].value_counts().to_dict()},
        'b_lost': {'sessions': int(len(lost)), 'runs': int(lost.run.nunique())},
        'a_gained': {'sessions': int(len(gained_a)), 'runs': int(gained_a.run.nunique()),
                     'near_empty': int(gained_a.near_empty.sum())},
        'gate_counts': {'baseline': gate_counts(pred), 'candidate': gate_counts(new_pred),
                        'b_runs': int(test[test.label == 'B'].group.nunique())},
        'hosted_candidate': hosted_rates(e, new, hosted_extended)})
    print('[p6] item 4 done', flush=True)

    (out / 'RESULTS.md').write_text(render(out), encoding='utf-8', newline='\n')
    print('[p6] wrote RESULTS.md', flush=True)


if __name__ == '__main__':
    main()

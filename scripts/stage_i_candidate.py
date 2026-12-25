"""Build a separate Stage I candidate and evaluate recorded hosted sessions.

Run from the original repository root; output paths are deliberately explicit.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import socket
import sqlite3
import time
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from anchorgate.collections import read_training_csv, reject_training_paths, reject_training_rows
from anchorgate.config import Settings
from anchorgate.features.flows import load_pcaps, build_flows
from anchorgate.features.sessions import build_sessions
from anchorgate.host import attribute_flows, attribute_device_packets, load_proclog
from anchorgate.models import conformal
from anchorgate.models.baseline import predict
from scripts.g_hosted_candidate import test1, hosted_rates

ROOT = Path('data/stage-i-worktree')
MODEL = Path('data/models/p5-demo-lightgbm.joblib')
OUT = Path('data/models/stage-i-hosted-candidate.joblib')
INVENTORY = Path('data/demo-active/process-inventory-20261210-2215.csv')
RECORDED_DB = Path('data/demo-active/demo-20261210-212403.sqlite')
PCAP_DIR = Path('data/pcap')
PROCLOG_DIR = Path('data/proclog')
POOL = Path('data/p4/stage2-pool.csv')
CLIENTS = {55712: 'Codex CLI', 33584: 'Codex app', 19264: 'Codex VS Code', 9980: 'Claude Code'}
CLASSES = ['benign', 'A', 'B', 'C']

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    reject_training_paths(INVENTORY, RECORDED_DB, PCAP_DIR, PROCLOG_DIR, POOL, MODEL)
    if OUT.exists():
        raise FileExistsError(OUT)
    original_hash = sha(MODEL)
    current = joblib.load(MODEL)
    inventory = read_training_csv(INVENTORY).set_index('ProcessId')
    assert set(CLIENTS).issubset(inventory.index)
    assert inventory.loc[55712, 'ParentProcessId'] == 38676
    for pid, marker in [(55712, 'app-server-daemon'), (33584, 'OpenAI.Codex'), (19264, '.vscode'), (9980, '.local\\bin\\claude.exe')]:
        assert marker.casefold() in inventory.loc[pid, 'ExecutablePath'].casefold()
    conn = sqlite3.connect(f'{RECORDED_DB.resolve().as_uri()}?mode=ro', uri=True)
    recorded = pd.read_sql_query('select session_id,pid,process_name,window_start,window_end,decision,pcap_file,outlier_score as recorded_score from sessions', conn)
    conn.close()
    reject_training_rows(recorded)
    assert recorded.pid.value_counts().to_dict() == {55712:31, 0:29, 9980:28, 19264:6, 33584:6}
    paths = sorted(PCAP_DIR.glob('net_*_2026121021*.pcap'))
    paths = [p for p in paths if '202612102124' <= p.name.rsplit('_',1)[-1][:12] <= '202612102154']
    assert len(paths) == 31
    reject_training_paths(*paths)
    settings = Settings(); settings.session_key = 'process'; settings.window_s = float(current['window_s'])
    packets = load_pcaps(paths, settings.tls_ports)
    flows = attribute_flows(build_flows(packets), pd.DataFrame(), load_proclog(PROCLOG_DIR))
    packets = packets.merge(flows[['flow_key','pid','process_name']], on='flow_key', validate='many_to_one')
    packets = attribute_device_packets(packets, [], [], socket.gethostname())
    sessions = build_sessions(packets, settings)
    merged = recorded.merge(sessions.drop(columns=['pid','process_name','window_start','window_end'], errors='ignore'), on='session_id', how='left', validate='one_to_one')
    eligible = merged[merged.pid.isin(CLIENTS)].copy()
    eligible['client'] = eligible.pid.map(CLIENTS)
    eligible['label'] = 'benign'
    eligible['score'] = np.nan
    valid = eligible[current['features']].notna().all(axis=1)
    eligible.loc[valid, 'score'] = current['iforest'].score_samples(eligible.loc[valid, current['features']])
    eligible['exact'] = np.isclose(eligible.score, eligible.recorded_score, rtol=0, atol=1e-10)
    eligible = eligible[eligible.exact].copy()
    # Fixed elapsed-time cuts, respecting complete minute windows.
    start = dt.datetime.fromisoformat('2026-12-10T21:24:00+05:30').timestamp()
    stop = dt.datetime.fromisoformat('2026-12-10T21:54:00+05:30').timestamp()
    train_cut = start + (stop-start)*.60
    cal_cut = start + (stop-start)*.75
    eligible['split'] = np.where(eligible.window_end <= train_cut, 'train', np.where(eligible.window_start >= cal_cut, 'test', np.where((eligible.window_start >= train_cut) & (eligible.window_end <= cal_cut), 'calibration', 'boundary_excluded')))
    counts = eligible.groupby(['split','client']).size().unstack(fill_value=0).to_dict(orient='index')
    pool = read_training_csv(POOL)
    local = pool[(pool.label.isin(CLASSES)) & (pool.split == 'train')]
    look = pool[pool.label.isin(['L1','L2','L3'])].copy(); look['label'] = 'benign'
    local_train = pd.concat([local, look], ignore_index=True)
    local_cal = pool[(pool.label.isin(CLASSES)) & (pool.split == 'calibration')]
    test = pool[(pool.label.isin(CLASSES)) & (pool.split == 'test')]
    train = pd.concat([local_train, eligible[eligible.split == 'train']], ignore_index=True)
    cal = pd.concat([local_cal, eligible[eligible.split == 'calibration']], ignore_index=True)
    reject_training_rows(train, cal)
    features = current['features']
    clf = clone(current['clf']).fit(train[features], train.label)
    forest = clone(current['iforest']).fit(train[features])
    scores = forest.score_samples(cal[features]); labels = cal.label.to_numpy()
    sweep = []
    for percentile in [.5, 1, 2, 5, 10]:
        threshold = float(np.percentile(scores, percentile)); flagged = scores < threshold
        sweep.append({'percentile': percentile, 'threshold': threshold, 'benign_unknown': float(flagged[labels == 'benign'].mean()), 'attack_unknown': float(flagged[np.isin(labels, ['A','B','C'])].mean())})
    feasible = [v for v in sweep if v['benign_unknown'] <= .01]
    selected = max(feasible, key=lambda x: (x['attack_unknown'], -x['percentile'])) if feasible else sweep[0]
    candidate = dict(current)
    classes = list(clf.classes_); indices = {v:i for i,v in enumerate(classes)}
    candidate.update(clf=clf, iforest=forest, classes=classes, qhat=float(conformal.calibrate(clf.predict_proba(cal[features]), cal.label.map(indices).to_numpy(), float(current['alpha']))), iforest_threshold=selected['threshold'], version='stage-i-hosted-'+str(int(time.time())), trained_at=time.time(), hosted_source='20261210-212403 inventory-verified score-exact chronological train')
    holdout = eligible[eligible.split == 'test']
    earlier = pd.read_csv('data/g-diagnosis/tonight-verified.csv', keep_default_na=False)
    earlier['client'] = earlier.pid.map(CLIENTS)
    earlier = earlier[earlier.client.notna()].copy()
    report = {'source_recorded_counts': {str(k):int(v) for k,v in recorded.pid.value_counts().items()}, 'exact_eligible': int(len(eligible)), 'inexact_or_missing_eligible': int(71-len(eligible)), 'split_counts':counts, 'time_cuts_ist':['21:42:00','21:46:30'], 'local_train':len(local_train), 'hosted_train':int((eligible.split=='train').sum()), 'local_calibration':len(local_cal), 'hosted_calibration':int((eligible.split=='calibration').sum()), 'test1_n':len(test), 'old_verified_by_client':len(earlier), 'old_unverified_client':1, 'old_non_exact_or_missing':1, 'threshold_selection':selected,'threshold_sweep':sweep, 'current_qhat':float(current['qhat']), 'candidate_qhat':candidate['qhat'], 'current_threshold':float(current['iforest_threshold']), 'current':{'test1':test1(current,test), 'hosted_holdout':hosted_rates(current,holdout,'client'), 'extra_2022':hosted_rates(current,earlier,'client')}, 'candidate':{'test1':test1(candidate,test), 'hosted_holdout':hosted_rates(candidate,holdout,'client'), 'extra_2022':hosted_rates(candidate,earlier,'client')}}
    joblib.dump(candidate,OUT)
    assert sha(MODEL)==original_hash
    result = ROOT/'results/stage-i/metrics.json'; result.parent.mkdir(parents=True, exist_ok=True)
    result.write_text(json.dumps(report,indent=2)+'\n', encoding='utf-8')
    print(json.dumps(report, indent=2), flush=True)

if __name__ == '__main__':
    main()

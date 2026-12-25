"""Evaluate a separate hosted-augmented candidate; never modifies the serve default."""
from __future__ import annotations
import argparse
import datetime as dt
import json
import time
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import f1_score, recall_score
from anchorgate.collections import read_training_csv, reject_training_paths
from anchorgate.models import conformal
from anchorgate.models.baseline import predict

CLASSES=['benign','A','B','C']; ATTACK=['A','B','C']
RUNS=('20261206-215124','20261208-075314')


def split_hosted(data: pd.DataFrame) -> pd.DataFrame:
    """Per collection, allocate complete chronological 10-minute blocks 56/14/30 by count."""
    result=[]
    for run,group in data.groupby('collection'):
        group=group.copy(); group['block']=(group.window_start//600).astype(int)
        counts=group.groupby('block').size().sort_index(); cumulative=counts.cumsum()/counts.sum()
        if len(counts)<3: raise ValueError(f'{run}: not enough time blocks')
        cut_train=min(max(int(np.searchsorted(cumulative.to_numpy(),.56))+1,1),len(counts)-2)
        cut_cal=min(max(int(np.searchsorted(cumulative.to_numpy(),.70))+1,cut_train+1),len(counts)-1)
        blocks=counts.index.to_list(); assignments={block:('train' if i<cut_train else 'calibration' if i<cut_cal else 'test') for i,block in enumerate(blocks)}
        group['hosted_split']=group.block.map(assignments); result.append(group)
    return pd.concat(result,ignore_index=True)


def historical_hosted() -> pd.DataFrame:
    # Fixed P3 source; never glob data/ and never read break-glass recordings.
    path=Path('data/review-resanitized-separated/labeled.csv')
    df=read_training_csv(path)
    df=df[(df.endpoint_kind=='hosted')&(df.label_source=='process_name')&(df.tool.isin(['codex','claude']))&(df.label=='benign')].copy()
    pieces=[]
    for run in RUNS:
        reject_training_paths(Path('data/collection') / run)
        info=json.loads((Path('data/collection')/run/'summary.json').read_text(encoding='utf-8-sig'))
        start=dt.datetime.fromisoformat(info['started'].replace('Z','+00:00')).timestamp()
        end=dt.datetime.fromisoformat(info['ended'].replace('Z','+00:00')).timestamp()
        part=df[(df.window_start>=start)&(df.window_start<end)].copy(); part['collection']=run; pieces.append(part)
    return split_hosted(pd.concat(pieces,ignore_index=True))


def test1(model: dict, frame: pd.DataFrame) -> dict:
    prediction=predict(model,frame); truth=frame.label.to_numpy(); decision=prediction.decision.to_numpy(); top=prediction.top_label.to_numpy()
    attack=np.isin(truth,ATTACK); benign=truth=='benign'
    recalls=recall_score(truth,decision,labels=CLASSES,average=None,zero_division=0)
    return {'n':len(frame),'macro_f1':float(f1_score(truth,decision,labels=CLASSES,average='macro',zero_division=0)),
            'recall':{name:float(v) for name,v in zip(CLASSES,recalls)},
            'attacks_predicted_benign':int((attack&(decision=='benign')).sum()),
            'attack_tree_top_benign':int((attack&(top=='benign')).sum()),
            'benign_false_alarm':float(np.isin(decision[benign],ATTACK).mean()),
            'unknown_rate':float((decision=='unknown').mean()),'undecided_rate':float((decision=='undecided').mean())}


def hosted_rates(model: dict, frame: pd.DataFrame, tool_col: str) -> dict:
    if frame.empty: return {}
    pred=predict(model,frame).reset_index(drop=True); group=frame.reset_index(drop=True)
    output={}
    for tool,idx in group.groupby(tool_col).groups.items():
        decisions=pred.iloc[list(idx)].decision; n=len(decisions)
        output[str(tool)]={'n':n,**{name:float((decisions==name).mean()) for name in ('benign','unknown','undecided')},
                           'false_alarm':float(decisions.isin(ATTACK).mean())}
    return output


def main() -> None:
    parser=argparse.ArgumentParser()
    parser.add_argument('--conformal',choices=('recalibrate','unchanged'),required=True)
    parser.add_argument('--candidate-out',default='data/models/p5-hosted-candidate.joblib')
    parser.add_argument('--result-out',default='results/g/candidate-metrics.json')
    args=parser.parse_args(); target=Path(args.candidate_out)
    if target.exists(): raise FileExistsError('candidate already exists; choose a fresh path')
    current=joblib.load('data/models/p5-demo-lightgbm.joblib'); features=current['features']
    pool=read_training_csv('data/p4/stage2-pool.csv')
    base=pool[(pool.label.isin(CLASSES))&(pool.split=='train')]
    look=pool[pool.label.isin(['L1','L2','L3'])].copy(); look['label']='benign'
    local_train=pd.concat([base,look],ignore_index=True)
    local_cal=pool[(pool.label.isin(CLASSES))&(pool.split=='calibration')]
    test=pool[(pool.label.isin(CLASSES))&(pool.split=='test')]
    hosted=historical_hosted(); host_train=hosted[hosted.hosted_split=='train']; host_cal=hosted[hosted.hosted_split=='calibration']; host_test=hosted[hosted.hosted_split=='test']
    train=pd.concat([local_train,host_train],ignore_index=True); calibration=pd.concat([local_cal,host_cal],ignore_index=True)
    clf=clone(current['clf']).fit(train[features],train.label)
    forest=clone(current['iforest']).fit(train[features])
    candidate=dict(current); candidate.update(clf=clf,iforest=forest,classes=list(clf.classes_),version=f'p5-hosted-candidate-{int(time.time())}',trained_at=time.time(),hosted_source='P3 process_name only',iforest_threshold=current['iforest_threshold'])
    if args.conformal=='recalibrate':
        probabilities=clf.predict_proba(calibration[features]); idx={name:i for i,name in enumerate(candidate['classes'])}
        candidate['qhat']=float(conformal.calibrate(probabilities,calibration.label.map(idx).to_numpy(),float(current['alpha'])))
    dongle=pd.read_csv('data/g-diagnosis/tonight-verified.csv',keep_default_na=False)
    dongle['tool']=dongle.process_name.str.casefold().str.removesuffix('.exe')
    report={'hosted_split_counts':hosted.groupby(['collection','hosted_split','tool']).size().to_dict(),
            'local_train':len(local_train),'local_calibration':len(local_cal),'local_test':len(test),
            'calibration_policy':args.conformal,'isolation_threshold_unchanged':float(current['iforest_threshold']),
            'current_qhat':float(current['qhat']),'candidate_qhat':float(candidate['qhat']),
            'current':{'test1':test1(current,test),'hosted_holdout':hosted_rates(current,host_test,'tool'),'dongle_score_exact':hosted_rates(current,dongle,'tool')},
            'candidate':{'test1':test1(candidate,test),'hosted_holdout':hosted_rates(candidate,host_test,'tool'),'dongle_score_exact':hosted_rates(candidate,dongle,'tool')}}
    report['hosted_split_counts']={' / '.join(k):int(v) for k,v in report['hosted_split_counts'].items()}
    target.parent.mkdir(parents=True,exist_ok=True); joblib.dump(candidate,target)
    out=Path(args.result_out); out.parent.mkdir(parents=True,exist_ok=True); out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
    print(json.dumps(report,indent=2)); print('candidate:',target)

if __name__=='__main__': main()

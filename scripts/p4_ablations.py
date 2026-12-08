"""P4 priority ablations on the fixed session/run split."""
from __future__ import annotations
import os
os.environ.setdefault('OMP_NUM_THREADS','2')
import importlib.util,json,math
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score
from anchorgate.features.sessions import FEATURE_COLUMNS

spec=importlib.util.spec_from_file_location('p4_evaluate',Path('scripts/p4_evaluate.py'))
e=importlib.util.module_from_spec(spec); spec.loader.exec_module(e)
CLASSES=e.CLASSES; ATTACK=e.ATTACK; OUT=Path('results/p4')


def run_metric(train,cal,test,features=FEATURE_COLUMNS,seed=42):
    b=e.make_bundle(train,cal,features,seed=seed)
    return b,e.metrics(test,e.predict(b,test))


def main():
    pool,_,_=e.p4.prepare_pool(); d=pool[pool.label.isin(CLASSES)]; train=d[d.split=='train']; cal=d[d.split=='calibration']; test=d[d.split=='test']
    baseline,base=run_metric(train,cal,test); result={'baseline':base,'notes':{}}
    # 16: exclude fallback labels from fitting, calibration and evaluation.
    t=train[train.label_source!='run_window']; c=cal[cal.label_source!='run_window']; z=test[test.label_source!='run_window']
    _,without=run_metric(t,c,z); result['run_window_ablation']={'with_all':base,'without':without,'train_n':len(t),'cal_n':len(c),'test_n':len(z),'test_composition_differs':True}
    print('run_window done',flush=True)
    # 17: without AI fraction, identical train/cal/test rows.
    features=[f for f in FEATURE_COLUMNS if f!='ai_bytes_frac']; _,noai=run_metric(train,cal,test,features)
    result['no_ai_bytes_frac']={'without':noai,'with':base}
    print('ai fraction done',flush=True)
    # 18: draw whole emulator runs independently per class; all benign train remains.
    curve=[]
    for fraction in [.10,.25,.50,1.0]:
        for draw in range(3):
            rng=np.random.default_rng(1000+draw); groups=[]
            for label in ATTACK:
                ids=train[train.label==label].group.unique(); n=max(1,math.ceil(len(ids)*fraction)); groups.extend(rng.choice(ids,n,replace=False))
            selected=train[(train.label=='benign') | train.group.isin(groups)]; _,metric=run_metric(selected,cal,test,seed=42+draw)
            curve.append(dict(fraction=fraction,draw=draw,redteam_runs=len(groups),train_sessions=len(selected),macro_f1=metric['macro_f1']))
    pd.DataFrame(curve).to_csv(OUT/'learning-curve.csv',index=False); print('learning curve done',flush=True)
    # 20: permutation importance of top-label HGB macro-F1; held-out sessions only.
    def importance(subset,name):
        if subset.empty: return []
        X=subset[FEATURE_COLUMNS].copy(); y=subset.label; base_score=f1_score(y,baseline['clf'].predict(X),labels=CLASSES,average='macro',zero_division=0); rng=np.random.default_rng(42); rows=[]
        for feature in FEATURE_COLUMNS:
            scores=[]
            for _ in range(5):
                altered=X.copy(); altered[feature]=rng.permutation(altered[feature].to_numpy()); scores.append(base_score-f1_score(y,baseline['clf'].predict(altered),labels=CLASSES,average='macro',zero_division=0))
            rows.append(dict(feature=feature,mean_decrease=float(np.mean(scores)),std=float(np.std(scores)),n=len(subset)))
        pd.DataFrame(rows).sort_values('mean_decrease',ascending=False).to_csv(OUT/name,index=False)
    importance(test,'permutation-all.csv'); importance(test[(test.model=='qwen3:4b') & test.model_confidence.isin(['confirmed','inferred'])],'permutation-qwen3-4b.csv'); print('permutation done',flush=True)
    # 17-old: remove timeout-proxy rows in every split, not asserting they are timeouts.
    def keep(x): return x[~((x.n_bursts_up>0)&(x.n_bursts_down==0))]
    t,c,z=map(keep,[train,cal,test]); _,notime=run_metric(t,c,z)
    result['timeout_proxy_ablation']={'without':notime,'with':base,'train_n':len(t),'cal_n':len(c),'test_n':len(z),'test_composition_differs':True}
    print('timeout proxy done',flush=True)
    # 19: run-level parameter extremes, with cut points learned only from training runs.
    events=[json.loads(line) for line in Path('data/runs.jsonl').read_text(encoding='utf-8-sig').splitlines() if line.strip()]; params={}
    for event in events:
        if event.get('type')=='redteam' and event.get('end') is not None:
            role=event.get('role'); key={'A':'poll_s','B':'upload_size','C':'gap'}.get(role)
            if key and isinstance(event.get('params',{}).get(key),(int,float)): params['emulator:'+event['run_id']]=float(event['params'][key])
    bounds={}; info={}
    for label in ATTACK:
        ids=train[train.label==label].group.unique(); vals=np.array([params[g] for g in ids if g in params]);
        if len(vals)<5: info[label]={'status':'skipped','reason':'fewer than five training runs with parameter records'}
        else: bounds[label]=np.quantile(vals,[.2,.8]).tolist()
    if len(bounds)==3:
        def middle(row): return row.label=='benign' or (row.group in params and bounds[row.label][0]<=params[row.group]<=bounds[row.label][1])
        def extreme(row): return row.label=='benign' or (row.group in params and (params[row.group]<bounds[row.label][0] or params[row.group]>bounds[row.label][1]))
        t=train[train.apply(middle,axis=1)]; c=cal[cal.apply(middle,axis=1)]; z=test[test.apply(extreme,axis=1)]
        if set(t.label)==set(CLASSES) and len(c)>0 and len(z)>0:
            _,ext=run_metric(t,c,z)
            missing = sorted(set(CLASSES) - set(z.label))
            if missing:
                ext['macro_f1'] = None
                for label in missing:
                    ext['per_class'][label] = {'precision': None, 'recall': None, 'f1': None, 'support': 0}
            info['evaluation']={'bounds_train_20_80':bounds,'train_counts':t.label.value_counts().to_dict(),'cal_counts':c.label.value_counts().to_dict(),'test_counts':z.label.value_counts().to_dict(),'missing_test_classes':missing,'metrics':ext}
        else: info['evaluation']={'status':'skipped','reason':'insufficient middle-range classes or calibration','train_counts':t.label.value_counts().to_dict(),'cal_counts':c.label.value_counts().to_dict(),'test_counts':z.label.value_counts().to_dict()}
    result['unseen_settings']=info; print('unseen settings done',flush=True)
    # 21: standard and class-conditional qhat bundles. baseline.predict broadcasts vector qhat.
    import joblib,time
    for variant in ['standard','mondrian']:
        bundle={key:value for key,value in baseline.items() if key not in ('cal_probs','cal_y','cal_labels','chosen','sweep')}
        bundle['qhat']=e.qhats(baseline,e.ALPHA,variant); bundle['version']=f'p4-{variant}-{int(time.time())}'; bundle['conformal_variant']=variant
        Path('data/models').mkdir(parents=True,exist_ok=True); joblib.dump(bundle,f'data/models/p4-{variant}.joblib')
    e.write_json('stage3-ablations.json',result); print('saved bundles',flush=True)

if __name__=='__main__':main()

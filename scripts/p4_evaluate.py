"""P4 evaluation using the approved session and group split; no packet reprocessing."""
from __future__ import annotations
import os
os.environ.setdefault('OMP_NUM_THREADS', '2')
import importlib.util
import json
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import precision_recall_fscore_support, f1_score, precision_score, recall_score
from anchorgate.collections import reject_training_rows
from anchorgate.features.sessions import FEATURE_COLUMNS
from anchorgate.models import conformal

spec = importlib.util.spec_from_file_location('p4_stage1', Path('scripts/p4_stage1.py'))
p4 = importlib.util.module_from_spec(spec); spec.loader.exec_module(p4)
OUT = Path('results/p4'); OUT.mkdir(exist_ok=True, parents=True)
CLASSES = ['benign','A','B','C']; ATTACK = ['A','B','C']; ALPHA = .1


def make_bundle(train, cal, features=FEATURE_COLUMNS, seed=42):
    reject_training_rows(train, cal)
    if not len(train) or not len(cal) or set(train.label) != set(CLASSES):
        raise ValueError('all four train classes and nonempty calibration required')
    clf=HistGradientBoostingClassifier(max_iter=200,learning_rate=.1,min_samples_leaf=20,random_state=seed).fit(train[features],train.label)
    iso=IsolationForest(n_estimators=200,random_state=seed,n_jobs=2).fit(train[features])
    scores=iso.score_samples(cal[features]); thresholds=[]
    for percentile in [.5,1,2,5,10]:
        threshold=float(np.percentile(scores,percentile)); flag=scores<threshold
        benign=cal.label.to_numpy()=='benign'; attack=np.isin(cal.label.to_numpy(),ATTACK)
        thresholds.append(dict(percentile=percentile,threshold=threshold,benign_unknown=float(flag[benign].mean()) if benign.any() else None,attack_unknown=float(flag[attack].mean()) if attack.any() else None))
    feasible=[x for x in thresholds if x['benign_unknown'] is not None and x['benign_unknown']<=.01]
    # Calibration-only rule: maximize attack unknown with <=1% benign unknown; tie -> smaller percentile.
    chosen=max(feasible,key=lambda x:(x['attack_unknown'] or 0,-x['percentile'])) if feasible else thresholds[0]
    probs=clf.predict_proba(cal[features]); classes=list(clf.classes_); y=np.array([classes.index(v) for v in cal.label])
    return {'clf':clf,'iforest':iso,'features':list(features),'classes':classes,'iforest_threshold':chosen['threshold'],'chosen':chosen,'sweep':thresholds,'cal_probs':probs,'cal_y':y,'cal_labels':cal.label.to_numpy(),'window_s':60.0,'version':'p4-stage2-hgb','alpha':ALPHA}


def qhats(bundle, alpha, variant):
    probs=bundle['cal_probs']; y=bundle['cal_y']
    if variant=='standard': return conformal.calibrate(probs,y,alpha)
    result=[]
    for i in range(len(bundle['classes'])):
        mask=y==i
        result.append(conformal.calibrate(probs[mask],y[mask],alpha) if mask.any() else 1.0)
    return np.array(result)


def predict(bundle, df, alpha=ALPHA, variant='standard'):
    if df.empty:
        return pd.DataFrame(columns=['truth','decision','top','prediction_set','covered','outlier_score'])
    X=df[bundle['features']]; classes=np.array(bundle['classes']); probs=bundle['clf'].predict_proba(X); scores=bundle['iforest'].score_samples(X); q=qhats(bundle,alpha,variant)
    membership=(1-probs)<=q; top=classes[probs.argmax(axis=1)]; decisions=[]; sets=[]; covered=[]
    for i,row in enumerate(membership):
        ps=classes[row].tolist(); sets.append(ps); covered.append(df.iloc[i].label in ps)
        decisions.append('unknown' if scores[i]<bundle['iforest_threshold'] else ps[0] if len(ps)==1 else 'undecided')
    return pd.DataFrame({'truth':df.label.to_numpy(),'decision':decisions,'top':top,'prediction_set':sets,'covered':covered,'outlier_score':scores})


def metrics(df, pred):
    if df.empty: return {'n':0}
    y=pred.truth.to_numpy(); dec=pred.decision.to_numpy(); p,r,f,s=precision_recall_fscore_support(y,dec,labels=CLASSES,zero_division=0)
    benign=y=='benign'; return dict(n=len(y),counts=pd.Series(y).value_counts().to_dict(),per_class={c:dict(precision=float(p[i]),recall=float(r[i]),f1=float(f[i]),support=int(s[i])) for i,c in enumerate(CLASSES)},macro_f1=float(f1_score(y,dec,labels=CLASSES,average='macro',zero_division=0)), false_alarm_rate=float(np.isin(dec[benign],ATTACK).mean()) if benign.any() else None,unknown_rate=float((dec=='unknown').mean()),undecided_rate=float((dec=='undecided').mean()),coverage=float(pred.covered.mean()))


def write_json(name, data):
    (OUT/name).write_text(json.dumps(data,indent=2,allow_nan=False)+'\n',encoding='utf-8')


def main():
    pool,_,_=p4.prepare_pool(); pool.to_csv('data/p4/stage2-pool.csv',index=False)
    pool.groupby(['collection','split','label']).size().rename('sessions').reset_index().to_csv(OUT/'stage2-split-counts.csv',index=False)
    pool.groupby(['split','label','model','model_confidence'],dropna=False).size().rename('sessions').reset_index().to_csv(OUT/'model-mix.csv',index=False)
    pool.groupby(['label','model_confidence']).size().unstack(fill_value=0).to_csv(OUT/'model-confidence.csv')
    ordinary=pool[pool.label.isin(CLASSES)]; train=ordinary[ordinary.split=='train']; cal=ordinary[ordinary.split=='calibration']; test=ordinary[ordinary.split=='test']; look=pool[pool.label.isin(['L1','L2','L3'])].copy(); look['label']='benign'
    bundle=make_bundle(train,cal); pd.DataFrame(bundle['sweep']).to_csv(OUT/'isolation-sweep.csv',index=False)
    results={'train_count':len(train),'cal_count':len(cal),'test_count':len(test),'chosen_threshold':bundle['chosen'],'lightgbm':'unavailable: package not installed; no download performed','serve_order':'baseline.predict computes probabilities and outlier scores, then applies isolation unknown before conformal singleton/undecided; same decision precedence', 'variants':{}}
    for variant in ['standard','mondrian']:
        pred=predict(bundle,test,variant=variant); results['variants'][variant]=metrics(test,pred)
    mask=lambda d:(d.model=='qwen3:4b') & d.model_confidence.isin(['confirmed','inferred'])
    t4=train[mask(train)]; c4=cal[mask(cal)]; e4=test[mask(test)]
    small=make_bundle(t4,c4)
    results['same_model']={'main_on_4b':metrics(e4,predict(bundle,e4)), 'train_4b_test_4b':metrics(e4,predict(small,e4)), 'train_counts':t4.label.value_counts().to_dict(),'cal_counts':c4.label.value_counts().to_dict(),'confirmed_only_test_counts':e4[e4.model_confidence=='confirmed'].label.value_counts().to_dict(), 'confirmed_only_limitation':'no confirmed benign test sessions; full four-class test metrics are not meaningful'}
    confirmed=e4[e4.model_confidence=='confirmed']
    if len(confirmed):
        for name,model in [('main','main_on_confirmed_4b'),('four_b','4b_model_on_confirmed_4b')]:
            predictions=predict(bundle if name=='main' else small,confirmed)
            results['same_model'][model]={'n':len(confirmed),'attack_macro_f1':float(f1_score(predictions.truth,predictions.decision,labels=ATTACK,average='macro',zero_division=0)), 'note':'attack classes only; no confirmed benign sessions'}
    sweep=[]
    for alpha in np.arange(.05,.301,.05):
        for variant in ['standard','mondrian']:
            pred=predict(bundle,test,float(alpha),variant)
            for label in CLASSES:
                subset=pred[pred.truth==label]
                sweep.append(dict(alpha=round(float(alpha),2),variant=variant,label=label,n=len(subset),coverage=float(subset.covered.mean()),undecided_rate=float((subset.decision=='undecided').mean()),unknown_rate=float((subset.decision=='unknown').mean())))
    pd.DataFrame(sweep).to_csv(OUT/'alpha-coverage.csv',index=False)
    pred=predict(bundle,test); u=pred[pred.decision=='undecided']; cats={'attack_only':0,'benign_plus_attack':0,'other':0}
    for ps in u.prediction_set:
        a=any(c in ATTACK for c in ps); b='benign' in ps
        cats['attack_only' if a and not b else 'benign_plus_attack' if a and b else 'other']+=1
    results['undecided_sets']=cats
    hosted=[]
    for name,path in p4.COLLECTIONS.items():
        data=pd.read_csv(path,keep_default_na=False); info=json.loads((Path('data/collection')/name/'summary.json').read_text(encoding='utf-8-sig'))
        import datetime as dt
        start=dt.datetime.fromisoformat(info['started'].replace('Z','+00:00')).timestamp(); end=dt.datetime.fromisoformat(info['ended'].replace('Z','+00:00')).timestamp()
        hosted.append(data[(data.endpoint_kind=='hosted') & (data.label=='benign') & (data.label_source=='process_name') & data.tool.isin(['codex','claude']) & (data.window_start>=start) & (data.window_start<end)])
    hosted=pd.concat(hosted,ignore_index=True); hostpred=predict(bundle,hosted); results['hosted']={}
    for tool in ['codex','claude']:
        d=hostpred.loc[hosted.tool.to_numpy()==tool,'decision']; results['hosted'][tool]={'n':len(d),'rates':{v:float((d==v).mean()) if len(d) else None for v in ['benign','unknown','undecided','A','B','C']},'false_alarm':float(d.isin(ATTACK).mean()) if len(d) else None}
    lookpred=predict(bundle,look); results['lookalikes']={}
    for subtype in ['L1','L2','L3']:
        d=lookpred.loc[pool[pool.label.isin(['L1','L2','L3'])].label.to_numpy()==subtype,'decision']; results['lookalikes'][subtype]={'n':len(d),'rates':{v:float((d==v).mean()) if len(d) else None for v in ['benign','unknown','undecided','A','B','C']}}
    truth=test.label.isin(ATTACK).to_numpy(); beacon=((test.n_bursts_up>=3)&(test.req_gap_cv<.25)).to_numpy(); pred_attack=np.isin(pred.top,ATTACK)
    simple=['n_packets','n_flows','bytes_up','bytes_down','down_up_ratio']; simpleclf=HistGradientBoostingClassifier(max_iter=200,random_state=42).fit(train[simple],train.label); simplepred=simpleclf.predict(test[simple]);
    results['baselines']={'beacon_binary':{'precision':float(precision_score(truth,beacon,zero_division=0)),'recall':float(recall_score(truth,beacon,zero_division=0)),'f1':float(f1_score(truth,beacon,zero_division=0))},'simple_flow_stats_top_macro_f1':float(f1_score(test.label,simplepred,labels=CLASSES,average='macro',zero_division=0)),'full_top_macro_f1':float(f1_score(test.label,pred.top,labels=CLASSES,average='macro',zero_division=0))}
    # Cluster bootstrap: emulator runs and benign 10-minute collection blocks, sampled within strata.
    groups=np.array([str(g) if label in ATTACK else f'{coll}:{int(ts//600)}' for g,label,coll,ts in zip(test.group,test.label,test.collection,test.window_start)])
    labels=test.label.to_numpy(); keys={kind:np.unique(groups[np.isin(labels,ATTACK) if kind=='attack' else labels=='benign']) for kind in ['attack','benign']}; rng=np.random.default_rng(42); boots=[]
    for _ in range(1000):
        indices=[]
        for kind,subset in keys.items():
            for key in rng.choice(subset,size=len(subset),replace=True):
                idx=np.flatnonzero((groups==key) & (np.isin(labels,ATTACK) if kind=='attack' else labels=='benign')); indices.extend(idx.tolist())
        bt=pred.iloc[indices].reset_index(drop=True); bm=metrics(test.iloc[indices],bt)
        row={k:bm[k] for k in ['macro_f1','false_alarm_rate','unknown_rate','undecided_rate','coverage']}
        for label in CLASSES:
            for metric in ['precision','recall','f1']:
                row[f'{label}_{metric}']=bm['per_class'][label][metric]
            subset=bt[bt.truth==label]
            row[f'{label}_coverage']=float(subset.covered.mean()) if len(subset) else None
        boots.append(row)
    results['bootstrap_95']={k:[float(np.percentile([b[k] for b in boots if b[k] is not None],2.5)),float(np.percentile([b[k] for b in boots if b[k] is not None],97.5))] for k in boots[0]}
    def decision_intervals(decisions, groups):
        decisions=np.asarray(decisions); groups=np.asarray(groups); ids=np.unique(groups)
        if not len(ids): return {}
        rng=np.random.default_rng(42); draws={key:[] for key in ['benign','unknown','undecided','A','B','C','false_alarm']}
        for _ in range(1000):
            indices=np.concatenate([np.flatnonzero(groups==key) for key in rng.choice(ids,len(ids),replace=True)])
            sample=decisions[indices]
            for key in draws:
                draws[key].append(float(np.isin(sample,ATTACK).mean()) if key=='false_alarm' else float((sample==key).mean()))
        return {key:[float(np.percentile(values,2.5)),float(np.percentile(values,97.5))] for key,values in draws.items()}
    look_original=pool[pool.label.isin(['L1','L2','L3'])]
    for subtype in ['L1','L2','L3']:
        subset=look_original.label.to_numpy()==subtype
        results['lookalikes'][subtype]['bootstrap_95']=decision_intervals(lookpred.loc[subset,'decision'],look_original.loc[subset,'group'])
    for tool in ['codex','claude']:
        subset=hosted.tool.to_numpy()==tool
        results['hosted'][tool]['bootstrap_95']=decision_intervals(hostpred.loc[subset,'decision'],(hosted.loc[subset,'window_start']//600).astype(int))
    write_json('stage2-metrics.json',results)
    print(json.dumps({'train':len(train),'cal':len(cal),'test':len(test),'chosen':bundle['chosen'],'standard':results['variants']['standard'],'same_model':results['same_model'],'lookalikes':results['lookalikes']},indent=2))

if __name__=='__main__': main()

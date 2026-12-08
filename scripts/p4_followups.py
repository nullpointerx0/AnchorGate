"""P4 follow-ups: run-disjoint look-alike retraining and Test 1 confusion matrix."""
from __future__ import annotations
import importlib.util
from pathlib import Path
import numpy as np
import pandas as pd

spec=importlib.util.spec_from_file_location('p4_eval',Path('scripts/p4_evaluate.py'))
e=importlib.util.module_from_spec(spec); spec.loader.exec_module(e)
OUT=Path('results/p4'); CLASSES=e.CLASSES; DECISIONS=CLASSES+['unknown','undecided']


def split_lookalike_runs(look, seed):
    """Sample half of each subtype's runs for training, retaining at least one for test."""
    rng=np.random.default_rng(seed); training=[]; heldout=[]
    for subtype in ['L1','L2','L3']:
        ids=look.loc[look.label==subtype,'group'].unique()
        if len(ids)<2:
            raise ValueError(f'{subtype} has fewer than two independent runs')
        n=len(ids)//2
        chosen=set(rng.choice(ids,n,replace=False))
        training.extend(chosen); heldout.extend(set(ids)-chosen)
    if set(training)&set(heldout):
        raise ValueError('look-alike run appears in both training and test')
    return set(training),set(heldout)


def main():
    pool,_,_=e.p4.prepare_pool(); ordinary=pool[pool.label.isin(CLASSES)]
    train=ordinary[ordinary.split=='train']; cal=ordinary[ordinary.split=='calibration']; test=ordinary[ordinary.split=='test']
    look=pool[pool.label.isin(['L1','L2','L3'])]
    base=e.make_bundle(train,cal); pred=e.predict(base,test)
    confusion=pd.crosstab(pred.truth,pred.decision).reindex(index=CLASSES,columns=DECISIONS,fill_value=0)
    confusion.index.name='truth'; confusion.to_csv(OUT/'test1-confusion.csv')
    baseline=e.metrics(test,pred); base_look=e.predict(base,look.assign(label='benign'))
    reference=[]
    for subtype in ['L1','L2','L3']:
        subset=look.label.to_numpy()==subtype; decisions=base_look.loc[subset,'decision']
        reference.append(dict(subtype=subtype,n=len(decisions),**{v:int((decisions==v).sum()) for v in DECISIONS}))
    pd.DataFrame(reference).to_csv(OUT/'lookalike-reference.csv',index=False)
    runs=[]; outcomes=[]
    for draw in range(3):
        fit_groups,held_groups=split_lookalike_runs(look,42+draw)
        fit=look[look.group.isin(fit_groups)].copy(); held=look[look.group.isin(held_groups)].copy()
        assert not (set(fit.group)&set(held.group))
        augmented=pd.concat([train,fit.assign(label='benign')],ignore_index=True)
        model=e.make_bundle(augmented,cal); p=e.predict(model,test); m=e.metrics(test,p)
        r={'draw':draw+1,'train_l_sessions':len(fit),'test_l_sessions':len(held),'macro_f1':m['macro_f1'],'A_recall':m['per_class']['A']['recall'],'A_recall_change':m['per_class']['A']['recall']-baseline['per_class']['A']['recall']}
        for label in CLASSES: r[label+'_f1']=m['per_class'][label]['f1']
        runs.append(r)
        lp=e.predict(model,held.assign(label='benign'))
        reference_held=e.predict(base,held.assign(label='benign'))
        for subtype in ['L1','L2','L3']:
            subset=held.label.to_numpy()==subtype; ds=lp.loc[subset,'decision']; before=reference_held.loc[subset,'decision']; n=len(ds)
            outcomes.append(dict(draw=draw+1,subtype=subtype,train_runs=fit.loc[fit.label==subtype,'group'].nunique(),test_runs=held.loc[held.label==subtype,'group'].nunique(),n=n,**{v:int((ds==v).sum()) for v in DECISIONS},**{'rate_'+v:float((ds==v).mean()) for v in DECISIONS},**{'baseline_rate_'+v:float((before==v).mean()) for v in DECISIONS}))
    pd.DataFrame(runs).to_csv(OUT/'lookalike-training-test1.csv',index=False)
    pd.DataFrame(outcomes).to_csv(OUT/'lookalike-training-outcomes.csv',index=False)
    print('confusion\n',confusion.to_string()); print('test1\n',pd.DataFrame(runs).to_string(index=False)); print('look outcomes\n',pd.DataFrame(outcomes).to_string(index=False))

if __name__=='__main__':main()

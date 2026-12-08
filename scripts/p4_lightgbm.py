"""LightGBM comparison on P4's existing grouped split; requires requirements/train.txt."""
from __future__ import annotations
import importlib.util
import json
from pathlib import Path
import numpy as np
from anchorgate.features.sessions import FEATURE_COLUMNS

spec=importlib.util.spec_from_file_location('p4_eval',Path('scripts/p4_evaluate.py'))
e=importlib.util.module_from_spec(spec); spec.loader.exec_module(e)


def contribution_error(contrib, raw, n_features, n_classes):
    """Return maximum additive reconstruction error for multiclass contributions."""
    c=np.asarray(contrib); y=np.asarray(raw)
    if c.ndim==2: c=c.reshape(len(y),n_classes,n_features+1)
    if c.shape!=(len(y),n_classes,n_features+1) or y.shape!=(len(y),n_classes):
        raise ValueError('unexpected LightGBM multiclass contribution shape')
    return float(np.max(np.abs(c.sum(axis=2)-y)))


def main():
    import lightgbm as lgb
    pool,_,_=e.p4.prepare_pool(); data=pool[pool.label.isin(e.CLASSES)]
    train=data[data.split=='train']; cal=data[data.split=='calibration']; test=data[data.split=='test']
    bundle=e.make_bundle(train,cal)
    clf=lgb.LGBMClassifier(n_estimators=200,learning_rate=.1,num_leaves=31,random_state=42,n_jobs=2,verbosity=-1)
    clf.fit(train[FEATURE_COLUMNS],train.label)
    bundle['clf']=clf; bundle['classes']=list(clf.classes_); bundle['cal_probs']=clf.predict_proba(cal[FEATURE_COLUMNS]); bundle['cal_y']=np.array([bundle['classes'].index(v) for v in cal.label])
    pred=e.predict(bundle,test); metrics=e.metrics(test,pred)
    X=test[FEATURE_COLUMNS]; contrib=clf.predict(X,pred_contrib=True); raw=clf.predict(X,raw_score=True)
    error=contribution_error(contrib,raw,len(FEATURE_COLUMNS),len(bundle['classes']))
    if error>1e-8: raise ValueError('feature contributions do not reconstruct raw scores')
    result={'version':lgb.__version__,'parameters':{'n_estimators':200,'learning_rate':.1,'num_leaves':31,'random_state':42},'metrics':metrics,'pred_contrib':{'sessions_checked':len(test),'features':len(FEATURE_COLUMNS),'classes':bundle['classes'],'max_raw_score_reconstruction_error':error}}
    Path('results/p4/lightgbm-comparison.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))

if __name__=='__main__': main()

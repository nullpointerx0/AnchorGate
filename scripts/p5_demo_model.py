"""Train a LightGBM demo bundle on ordinary train plus all L sessions."""
from __future__ import annotations
import importlib.util, json, time
from pathlib import Path
import numpy as np
import joblib
import lightgbm as lgb

spec=importlib.util.spec_from_file_location('p4_eval',Path('scripts/p4_evaluate.py'))
e=importlib.util.module_from_spec(spec); spec.loader.exec_module(e)
spec=importlib.util.spec_from_file_location('p4_demo',Path('scripts/p4_demo_model.py'))
d=importlib.util.module_from_spec(spec); spec.loader.exec_module(d)


def main():
    pool,_,_=e.p4.prepare_pool(); train,cal,look=d.training_parts(pool)
    model=e.make_bundle(train,cal)
    clf=lgb.LGBMClassifier(n_estimators=200,learning_rate=.1,num_leaves=31,random_state=42,n_jobs=2,verbosity=-1).fit(train[model['features']],train.label)
    model['clf']=clf; model['classes']=list(clf.classes_)
    model['cal_probs']=clf.predict_proba(cal[model['features']]); model['cal_y']=np.array([model['classes'].index(v) for v in cal.label])
    bundle={k:v for k,v in model.items() if k not in ('cal_probs','cal_y','cal_labels','chosen','sweep')}
    bundle.update(qhat=e.qhats(model,e.ALPHA,'standard'),conformal_variant='standard',version=f'p5-lightgbm-demo-{int(time.time())}',trained_at=time.time(),includes_all_lookalikes=True)
    path=Path('data/models/p5-demo-lightgbm.joblib'); path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists(): raise FileExistsError('Refusing to overwrite existing demo bundle')
    joblib.dump(bundle,path)
    summary={'model_path':str(path),'version':bundle['version'],'lightgbm_version':lgb.__version__,'training_sessions':len(train),'lookalike_sessions':len(look),'calibration_sessions':len(cal),'qhat':float(bundle['qhat']),'isolation_threshold':bundle['iforest_threshold'],'calibration_selection':model['chosen'],'note':'all lookalikes included in training; prior held-out results do not measure this model'}
    Path('results/p4/p5-demo-model.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf-8'); print(json.dumps(summary,indent=2))

if __name__=='__main__': main()

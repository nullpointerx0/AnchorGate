"""Train the deploy/demo model with all look-alike runs as benign.

This intentionally uses every look-alike session, including evaluation holdouts.
It does not overwrite or re-evaluate the independent P4 evaluation bundles.
"""
from __future__ import annotations
import importlib.util
import json
import time
from pathlib import Path
import joblib
import pandas as pd

spec=importlib.util.spec_from_file_location('p4_eval',Path('scripts/p4_evaluate.py'))
e=importlib.util.module_from_spec(spec); spec.loader.exec_module(e)


def training_parts(pool):
    ordinary=pool[pool.label.isin(e.CLASSES)]
    training=ordinary[ordinary.split=='train']
    calibration=ordinary[ordinary.split=='calibration']
    look=pool[pool.label.isin(['L1','L2','L3'])]
    if look.empty or not (look.split=='test').all():
        raise ValueError('expected test-only look-alike pool')
    augmented=pd.concat([training,look.assign(label='benign')],ignore_index=True)
    if len(augmented)!=len(training)+len(look):
        raise ValueError('look-alike count mismatch')
    return augmented,calibration,look


def main():
    pool,_,_=e.p4.prepare_pool(); train,cal,look=training_parts(pool)
    model=e.make_bundle(train,cal)
    bundle={k:v for k,v in model.items() if k not in ('cal_probs','cal_y','cal_labels','chosen','sweep')}
    bundle.update(qhat=e.qhats(model,e.ALPHA,'standard'),conformal_variant='standard',
                  version=f'p4-demo-all-lookalikes-{int(time.time())}',
                  trained_at=time.time(), includes_all_lookalikes=True)
    path=Path('data/models/p4-demo.joblib'); path.parent.mkdir(parents=True,exist_ok=True)
    joblib.dump(bundle,path)
    metadata={'model_path':str(path),'version':bundle['version'],'training_sessions':len(train),
              'training_class_counts':train.label.value_counts().to_dict(),
              'lookalike_sessions':len(look),'lookalike_counts':look.label.value_counts().to_dict(),
              'calibration_sessions':len(cal),'calibration_class_counts':cal.label.value_counts().to_dict(),
              'conformal':'standard','alpha':e.ALPHA,'qhat':float(bundle['qhat']),
              'isolation_threshold':bundle['iforest_threshold'],'calibration_selection':model['chosen'],
              'evaluation_note':'All look-alikes are included in training; prior holdout metrics do not measure this bundle.'}
    Path('results/p4/demo-model.json').write_text(json.dumps(metadata,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(metadata,indent=2))

if __name__=='__main__':main()

import importlib.util
from pathlib import Path
import numpy as np
import pandas as pd

spec=importlib.util.spec_from_file_location('p4_evaluate',Path('scripts/p4_evaluate.py'))
e=importlib.util.module_from_spec(spec); spec.loader.exec_module(e)


def test_missing_mondrian_class_uses_full_set_threshold():
    bundle={'classes':['A','B'], 'cal_probs':np.array([[.8,.2]]), 'cal_y':np.array([0])}
    q=e.qhats(bundle,.1,'mondrian')
    assert q[1] == 1.0


def test_isolation_overrides_singleton_prediction():
    class Classifier:
        def predict_proba(self, x): return np.array([[.99,.01],[.99,.01]])
    class Isolation:
        def score_samples(self, x): return np.array([-.9,-.1])
    bundle={'classes':['A','B'],'features':['x'],'clf':Classifier(),'iforest':Isolation(),'iforest_threshold':-.5,'cal_probs':np.array([[.99,.01]]),'cal_y':np.array([0])}
    frame=pd.DataFrame({'x':[1,2],'label':['A','A']})
    result=e.predict(bundle,frame)
    assert result.decision.tolist()==['unknown','A']

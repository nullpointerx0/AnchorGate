import importlib.util
from pathlib import Path
import pandas as pd
import pytest

spec=importlib.util.spec_from_file_location('followups',Path('scripts/p4_followups.py'))
f=importlib.util.module_from_spec(spec); spec.loader.exec_module(f)


def test_lookalike_run_split_is_disjoint_for_each_subtype():
    rows=[]
    for label,count in [('L1',3),('L2',2),('L3',5)]:
        for i in range(count):
            rows.extend([{'label':label,'group':f'{label}-{i}'}]*2)
    frame=pd.DataFrame(rows)
    for seed in range(3):
        train,test=f.split_lookalike_runs(frame,seed)
        assert train.isdisjoint(test)
        for label,count in [('L1',3),('L2',2),('L3',5)]:
            groups=set(frame.loc[frame.label==label,'group'])
            assert len(groups & train)==count//2
            assert len(groups & test)==count-count//2


def test_lookalike_split_requires_two_runs_per_subtype():
    frame=pd.DataFrame([{'label':x,'group':x} for x in ['L1','L2','L3']])
    with pytest.raises(ValueError, match='fewer than two'):
        f.split_lookalike_runs(frame,42)

def test_multiclass_contributions_reconstruct_raw_scores():
    import numpy as np
    spec=importlib.util.spec_from_file_location('p4_lightgbm',Path('scripts/p4_lightgbm.py'))
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    contributions=np.array([[1., 2., 0.5, -1., 3., 1.]])
    assert module.contribution_error(contributions, np.array([[3.5, 3.]]), 2, 2)==0
    with pytest.raises(ValueError, match='unexpected'):
        module.contribution_error(contributions, np.array([[3.5]]), 2, 2)

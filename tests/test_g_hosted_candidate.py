import importlib.util
from pathlib import Path
import pandas as pd

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('candidate',ROOT/'scripts/g_hosted_candidate.py')
candidate=importlib.util.module_from_spec(spec); spec.loader.exec_module(candidate)


def test_hosted_splits_whole_blocks_in_time_order():
    data=pd.DataFrame([{'collection':'one','window_start':600*i+j,'tool':tool}
                       for i in range(10) for j,tool in [(0,'codex'),(60,'claude')]])
    split=candidate.split_hosted(data)
    assert split.groupby(['collection','block']).hosted_split.nunique().max()==1
    ordered=split.groupby('block').hosted_split.first().to_list()
    ranks={'train':0,'calibration':1,'test':2}
    assert [ranks[x] for x in ordered]==sorted(ranks[x] for x in ordered)
    assert set(ordered)==set(ranks)

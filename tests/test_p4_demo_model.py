import importlib.util
from pathlib import Path
import pandas as pd
import pytest
from anchorgate.cli import build_parser

spec=importlib.util.spec_from_file_location('p4_demo',Path('scripts/p4_demo_model.py'))
demo=importlib.util.module_from_spec(spec); spec.loader.exec_module(demo)


def test_demo_train_includes_all_lookalikes_not_ordinary_test():
    pool=pd.DataFrame([{'label':'A','split':'train'},{'label':'benign','split':'calibration'},
                       {'label':'C','split':'test'},{'label':'L1','split':'test'},
                       {'label':'L2','split':'test'},{'label':'L3','split':'test'}])
    train,cal,look=demo.training_parts(pool)
    assert train.label.tolist()==['A','benign','benign','benign']
    assert cal.label.tolist()==['benign'] and len(look)==3
    pool.loc[pool.label=='L1','split']='train'
    with pytest.raises(ValueError,match='test-only'):
        demo.training_parts(pool)


def test_serve_default_and_model_override(monkeypatch):
    monkeypatch.delenv("ANCHORGATE_DEMO_MODEL", raising=False)
    parser=build_parser()
    args=parser.parse_args(['serve','--db','db.sqlite','--pcap-dir','pcaps'])
    assert args.model=='data/models/stage-i-hosted-candidate.joblib'
    args=parser.parse_args(['serve','--db','db.sqlite','--pcap-dir','pcaps','--model','other.joblib'])
    assert args.model=='other.joblib'


def test_demo_model_environment_override(monkeypatch):
    monkeypatch.setenv("ANCHORGATE_DEMO_MODEL", "previous.joblib")
    parser = build_parser()
    assert parser.parse_args(["serve"]).model == "previous.joblib"
    assert parser.parse_args(["serve", "--model", "explicit.joblib"]).model == "explicit.joblib"

import numpy as np
import pandas as pd
import pytest

from anchorgate.features.sessions import FEATURE_COLUMNS
from anchorgate.labeling import label_sessions
from anchorgate.models import baseline, conformal


def test_conformal_coverage_on_synthetic_data():
    rng = np.random.default_rng(0)
    n, k = 4000, 4
    y = rng.integers(0, k, n)
    logits = rng.normal(size=(n, k))
    logits[np.arange(n), y] += 1.5
    probs = np.exp(logits) / np.exp(logits).sum(1, keepdims=True)
    qhat = conformal.calibrate(probs[:2000], y[:2000], alpha=0.1)
    cov = conformal.coverage(conformal.prediction_sets(probs[2000:], qhat), y[2000:])
    assert 0.87 <= cov <= 0.95


def test_label_sessions_majority_and_unlabeled():
    sessions = pd.DataFrame({"client_ip": ["10.0.0.1", "10.0.0.2", "10.0.0.9"], "window_start": [0.0, 0.0, 0.0], "window_end": [60.0, 60.0, 60.0]})
    anchors = pd.DataFrame(
        [
            {"ts_start": 5, "ts_end": 6, "src_ip": "10.0.0.1", "label": "A"},
            {"ts_start": 20, "ts_end": 21, "src_ip": "10.0.0.1", "label": "A"},
            {"ts_start": 30, "ts_end": 31, "src_ip": "10.0.0.2", "label": "benign"},
            {"ts_start": 500, "ts_end": 501, "src_ip": "10.0.0.2", "label": "B"},
        ]
    )
    out = label_sessions(sessions, anchors)
    assert list(out["label"]) == ["A", "benign", ""]
    assert list(out["n_anchors"]) == [2, 1, 0]


def _fake_labeled(n_per=40, seed=0):
    rng = np.random.default_rng(seed)
    rows = []
    for ci, lab in enumerate(["benign", "A", "B", "C"]):
        for i in range(n_per):
            feats = {c: float(rng.normal(ci * 3, 1)) for c in FEATURE_COLUMNS}
            rows.append({"session_id": f"{lab}{i}", "client_ip": f"10.0.0.{ci}", "window_start": i * 60.0, "window_end": i * 60.0 + 60, "label": lab, **feats})
    return pd.DataFrame(rows)


def test_train_predict_roundtrip(tmp_path):
    df = _fake_labeled()
    bundle, metrics = baseline.train(df, alpha=0.1)
    assert metrics["macro_f1_top"] > 0.9
    assert bundle["window_s"] == 60.0
    path = tmp_path / "m.joblib"
    baseline.save(bundle, str(path))
    pred = baseline.predict(baseline.load(str(path)), df.head(5))
    assert set(pred.columns) >= {"decision", "top_label", "prediction_set", "outlier_score"}
    # Far-out inputs should be flagged unknown by the open-set check.
    weird = df.head(1).copy()
    weird[FEATURE_COLUMNS] = 1e6
    assert baseline.predict(bundle, weird)["decision"].iloc[0] == "unknown"


def test_train_needs_two_classes():
    df = _fake_labeled()
    with pytest.raises(ValueError):
        baseline.train(df[df["label"] == "A"])

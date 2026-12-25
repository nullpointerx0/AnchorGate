"""Train and apply model bundles to the session features used by detection.

The live detector uses this prediction path before storing dashboard results.
It applies isolation-forest, tree and conformal outputs in a fixed decision
order; the tree implementation comes from the loaded bundle.
"""

from __future__ import annotations

import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import classification_report, f1_score

from anchorgate import __version__
from anchorgate.collections import reject_training_rows
from anchorgate.config import CLASSES, DECISION_UNDECIDED, DECISION_UNKNOWN, MALICIOUS
from anchorgate.features.sessions import FEATURE_COLUMNS
from anchorgate.models import conformal


def chrono_split(df: pd.DataFrame, fracs=(0.6, 0.2, 0.2), seed: int = 0) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Per class, sort by time and cut into train / calibration / test.

    Time-ordered splits avoid leaking near-identical neighbouring windows across
    sets, which a random split would do.
    """
    tr, ca, te = [], [], []
    for _, g in df.groupby("label"):
        g = g.sort_values("window_start")
        n = len(g)
        a = int(round(n * fracs[0]))
        b = int(round(n * (fracs[0] + fracs[1])))
        tr.append(g.iloc[:a])
        ca.append(g.iloc[a:b])
        te.append(g.iloc[b:])
    return pd.concat(tr), pd.concat(ca), pd.concat(te)


def beacon_heuristic(df: pd.DataFrame, cv_threshold: float = 0.25, min_requests: int = 3) -> np.ndarray:
    """Non-ML reference: flag a session as malicious if request timing is regular.

    This is the assumption classic beacon detectors (e.g. RITA) rely on. It is a
    stand-in until the real RITA baseline is run (task EV-01).
    """
    return ((df["n_bursts_up"] >= min_requests) & (df["req_gap_cv"] < cv_threshold)).to_numpy()


def train(labeled: pd.DataFrame, alpha: float = 0.1, seed: int = 0) -> tuple[dict, dict]:
    reject_training_rows(labeled)
    df = labeled[labeled["label"].isin(CLASSES)].copy()
    present = [c for c in CLASSES if c in set(df["label"])]
    if len(present) < 2:
        raise ValueError(f"need at least 2 classes with labeled sessions, got {present}")
    tr, ca, te = chrono_split(df, seed=seed)
    Xtr, Xca, Xte = (x[FEATURE_COLUMNS].astype(float) for x in (tr, ca, te))
    # Small lab runs have few sessions; shrink the leaf size so trees can still split.
    leaf = int(max(2, min(20, len(tr) // 10)))
    clf = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, min_samples_leaf=leaf, random_state=seed)
    clf.fit(Xtr, tr["label"])
    classes = list(clf.classes_)
    idx = {c: i for i, c in enumerate(classes)}

    pca = clf.predict_proba(Xca) if len(ca) else np.zeros((0, len(classes)))
    qhat = conformal.calibrate(pca, ca["label"].map(idx).to_numpy(), alpha)

    iforest = IsolationForest(n_estimators=200, contamination="auto", random_state=seed).fit(Xtr)
    # Threshold = 1st percentile of training scores: below it we call the session "unknown".
    if_thr = float(np.percentile(iforest.score_samples(Xtr), 1))

    bundle = {
        "clf": clf,
        "classes": classes,
        "features": FEATURE_COLUMNS,
        "qhat": qhat,
        "alpha": alpha,
        # Detection must build sessions with the same window length used in training.
        "window_s": float((df["window_end"] - df["window_start"]).median()),
        "iforest": iforest,
        "iforest_threshold": if_thr,
        "version": f"baseline-{__version__}-{int(time.time())}",
        "trained_at": time.time(),
    }
    metrics = evaluate(bundle, te) if len(te) else {}
    metrics["n_train"], metrics["n_calib"], metrics["n_test"] = len(tr), len(ca), len(te)
    metrics["class_counts"] = df["label"].value_counts().to_dict()
    bundle["metrics"] = metrics
    return bundle, metrics


def predict(bundle: dict, sessions: pd.DataFrame) -> pd.DataFrame:
    """Return the decision and supporting scores for each session.

    Scores are computed together, but isolation takes decision priority. A
    singleton conformal set commits to its class; all other sets abstain.
    """
    if sessions.empty:
        return pd.DataFrame(columns=["session_id", "decision", "top_label", "probabilities", "prediction_set", "outlier_score"])
    X = sessions[bundle["features"]].astype(float)
    probs = bundle["clf"].predict_proba(X)
    classes = bundle["classes"]
    sets = conformal.prediction_sets(probs, bundle["qhat"])
    out_scores = bundle["iforest"].score_samples(X)
    rows = []
    for i, sid in enumerate(sessions["session_id"]):
        top = classes[int(np.argmax(probs[i]))]
        pset = [classes[j] for j in sets[i]]
        # A high tree probability cannot override an out-of-range result.
        if out_scores[i] < bundle["iforest_threshold"]:
            decision = DECISION_UNKNOWN
        elif len(pset) == 1:
            decision = pset[0]
        else:
            decision = DECISION_UNDECIDED
        rows.append(
            {
                "session_id": sid,
                "decision": decision,
                "top_label": top,
                "probabilities": {c: round(float(p), 4) for c, p in zip(classes, probs[i])},
                "prediction_set": pset,
                "outlier_score": float(out_scores[i]),
            }
        )
    return pd.DataFrame(rows)


def evaluate(bundle: dict, test: pd.DataFrame) -> dict:
    pred = predict(bundle, test)
    y = test["label"].to_numpy()
    top = pred["top_label"].to_numpy()
    dec = pred["decision"].to_numpy()
    idx = {c: i for i, c in enumerate(bundle["classes"])}
    sets_idx = [[idx[c] for c in s] for s in pred["prediction_set"]]
    y_idx = np.array([idx.get(v, -1) for v in y])
    decided = np.isin(dec, CLASSES)
    mal_true = np.isin(y, list(MALICIOUS))
    heur = beacon_heuristic(test)
    return {
        "macro_f1_top": float(f1_score(y, top, average="macro", zero_division=0)),
        "report_top": classification_report(y, top, zero_division=0, output_dict=True),
        "conformal_coverage": conformal.coverage(sets_idx, y_idx),
        "abstain_rate": float(1 - decided.mean()),
        "accuracy_when_decided": float((dec[decided] == y[decided]).mean()) if decided.any() else float("nan"),
        "unknown_rate": float((dec == DECISION_UNKNOWN).mean()),
        "binary_f1_model": float(f1_score(mal_true, np.isin(top, list(MALICIOUS)), zero_division=0)),
        "binary_f1_beacon_heuristic": float(f1_score(mal_true, heur, zero_division=0)),
    }


def save(bundle: dict, path: str) -> None:
    joblib.dump(bundle, path)


def load(path: str) -> dict:
    return joblib.load(path)

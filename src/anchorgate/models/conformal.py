"""Build calibration-based prediction sets after the tree model scores sessions.

Given a held-out calibration set, compute qhat so that prediction sets
{y : 1 - p_y <= qhat} contain the true class with probability >= 1 - alpha
(marginally, assuming calibration and test data are exchangeable).
If the set has exactly one class, we output it; otherwise we abstain ("undecided").
"""

from __future__ import annotations

import numpy as np


def calibrate(probs: np.ndarray, y_idx: np.ndarray, alpha: float) -> float:
    """Choose the score cutoff from held-out calibration examples."""
    n = len(y_idx)
    if n == 0:
        return 1.0
    scores = 1.0 - probs[np.arange(n), y_idx]
    level = min(1.0, np.ceil((n + 1) * (1 - alpha)) / n)
    return float(np.quantile(scores, level, method="higher"))


def prediction_sets(probs: np.ndarray, qhat: float) -> list[list[int]]:
    """Retain every class that meets the calibrated score cutoff."""
    return [list(np.where(1.0 - row <= qhat)[0]) for row in probs]


def coverage(sets: list[list[int]], y_idx: np.ndarray) -> float:
    if len(sets) == 0:
        return float("nan")
    return float(np.mean([y in s for s, y in zip(sets, y_idx)]))

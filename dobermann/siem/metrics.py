"""How good is it? Rates are measured per episode: one attack, or one piece of ordinary work."""
from __future__ import annotations

import numpy as np


def rates(scores: np.ndarray, hostile: np.ndarray, cut: float) -> tuple[float, float]:
    """(share of attacks missed, share of ordinary work reported)"""
    return float(np.mean(scores[hostile] < cut)), float(np.mean(scores[~hostile] >= cut))


def equal_error(scores, hostile) -> tuple[float, float]:
    """The equal error rate, and the threshold at which misses and false alarms are equally common."""
    scores, hostile = np.asarray(scores, float), np.asarray(hostile, bool)
    best = (2.0, 1.0, 0.0)
    values = np.unique(scores)
    for cut in np.concatenate([values, (values[1:] + values[:-1]) / 2, [values[-1] + 1]]):
        missed, false = rates(scores, hostile, cut)
        best = min(best, (abs(missed - false), (missed + false) / 2, float(cut)))
    return best[1], best[2]


def area(scores, hostile) -> float:
    """Chance that an attack scores above a piece of ordinary work (ROC area)."""
    scores, hostile = np.asarray(scores, float), np.asarray(hostile, bool)
    order = np.argsort(scores)
    ranks = np.empty(len(scores))
    values = scores[order]
    start = 0
    while start < len(values):
        end = start
        while end + 1 < len(values) and values[end + 1] == values[start]:
            end += 1
        ranks[order[start:end + 1]] = (start + end) / 2 + 1
        start = end + 1
    n, m = hostile.sum(), (~hostile).sum()
    return float((ranks[hostile].sum() - n * (n + 1) / 2) / (n * m))


def cheapest(scores, hostile, miss_cost: float = 3.0) -> float:
    """The threshold to run at when a miss costs `miss_cost` times a false alarm."""
    scores, hostile = np.asarray(scores, float), np.asarray(hostile, bool)
    values = np.unique(scores)
    middles = np.concatenate([[values[0] - 1], (values[1:] + values[:-1]) / 2])
    costs = [miss_cost * rates(scores, hostile, c)[0] + rates(scores, hostile, c)[1] for c in middles]
    return float(middles[int(np.argmin(costs))])

"""Decides how risky a case is. Two opinions are combined: the evidence the sensors
collected, added up by a fixed rule, and a gradient-boosted model that has seen
thousands of attacks and ordinary days. Some findings also set a floor, because no
statistics should talk an analyst out of a wiped log."""
from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import xgboost as xgb

from .cases import FEATURES, RISING

FOLDER = Path(__file__).parent / "trained"
SETTINGS = {"objective": "binary:logistic", "eval_metric": "logloss", "max_depth": 4, "eta": .08, "subsample": .8, "colsample_bytree": .6, "min_child_weight": 6, "lambda": 4, "gamma": .2,
            "monotone_constraints": "(" + ",".join("1" if f in RISING else "0" for f in FEATURES) + ")", "nthread": 4, "seed": 7}
FOREST = {**SETTINGS, "eta": 1.0, "num_parallel_tree": 200, "max_depth": 7, "colsample_bynode": .3, "colsample_bytree": 1.0, "subsample": .7, "min_child_weight": 4, "gamma": 0, "lambda": 1}
EVIDENCE, FLOOR = FEATURES.index("evidence"), FEATURES.index("floor")


def logit(p: float) -> float:
    p = min(max(p, 1e-5), 1 - 1e-5)
    return math.log(p / (1 - p))


class Model:
    """`mix` is the weight of the learned opinion; `cut` is the blended value that means 0.5."""

    def __init__(self, boosters: list[xgb.Booster], mix: float = .6, cut: float = .0, info: dict | None = None) -> None:
        self.boosters, self.mix, self.cut, self.info = boosters, mix, cut, info or {}
        for booster in boosters:
            booster.set_param({"nthread": 1})

    def learned(self, rows: np.ndarray) -> np.ndarray:
        """Average of the boosted trees and the random forest, as log-odds."""
        return np.mean([np.clip(b.inplace_predict(rows, predict_type="margin"), -7, 7) for b in self.boosters], axis=0)

    def blend(self, rows: np.ndarray) -> np.ndarray:
        """Log-odds of being hostile; 0 is the point where an incident is raised."""
        rows = np.asarray(rows, dtype=np.float32)
        fixed = np.array([logit(e) for e in rows[:, EVIDENCE]])
        both = self.mix * self.learned(rows) + (1 - self.mix) * np.clip(fixed, -7, 7) - self.cut
        least = np.where(rows[:, FLOOR] > 0, [logit(max(f, 1e-3)) for f in rows[:, FLOOR]], -99)
        return np.maximum(both, least)

    def risk(self, row: list[float]) -> float:
        return float(1 / (1 + math.exp(-self.blend(np.array([row]))[0])))

    # -- making and keeping ------------------------------------------------------------
    @classmethod
    def train(cls, rows: np.ndarray, labels: np.ndarray, weights: np.ndarray, rounds: int = 180, **more) -> "Model":
        data = xgb.DMatrix(rows, label=labels, weight=weights, feature_names=list(FEATURES))
        return cls([xgb.train(SETTINGS, data, rounds), xgb.train(FOREST, data, 1)], **more)

    def save(self, folder: Path = FOLDER) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        for name, booster in zip(("boosted", "forest"), self.boosters):
            booster.save_model(folder / f"{name}.ubj")
        (folder / "model.json").write_text(json.dumps({"mix": self.mix, "cut": self.cut, "features": FEATURES, **self.info}, indent=1), "utf-8")

    @classmethod
    def load(cls, folder: Path = FOLDER) -> "Model":
        info = json.loads((folder / "model.json").read_text("utf-8"))
        if info.pop("features") != FEATURES:
            raise RuntimeError("the trained model does not fit this version; run: python -m dobermann.siem train")
        boosters = []
        for name in ("boosted", "forest"):
            booster = xgb.Booster()
            booster.load_model(folder / f"{name}.ubj")
            boosters.append(booster)
        return cls(boosters, info.pop("mix"), info.pop("cut"), info)

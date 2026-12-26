"""Decides how risky a case is: by how far it is from anything ordinary work looks like.

This is anomaly detection. The model is fitted to cases of normal work only and never sees
an attack. It keeps their average, their spread and how their features vary together, and
measures the Mahalanobis distance of a new case from that. Every kind of work counts the
same, however often it was recorded. How the limit is set: see train.py.

Separate from it, a few findings set a least risk (the feature `floor`): a policy decision,
because no statistics should talk an analyst out of a wiped log."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from .cases import FEATURES

FOLDER = Path(__file__).parent / "trained"
FLOOR = FEATURES.index("floor")
# The floor is a verdict, not an observation. And being a contractor is not odd behaviour: what counts is what somebody does.
INPUTS = [n for n, f in enumerate(FEATURES) if f != "floor" and not f.startswith("is_")]
STEEP = 4                           # how fast the risk rises around the limit


def normal_only(samples: list[dict]) -> list[dict]:
    """The promise this rests on: nothing hostile takes part in making the model."""
    if wrong := sorted({s["family"] for s in samples if s["hostile"]}):
        raise ValueError(f"the model may only learn from normal work, not from: {', '.join(wrong)}")
    return samples


class Model:
    def __init__(self, mean: np.ndarray, scale: np.ndarray, inverse: np.ndarray, limit: float = 1.0, info: dict | None = None) -> None:
        """Store the fitted location, scale, precision matrix, and decision limit."""
        self.mean, self.scale, self.inverse, self.limit, self.info = mean, scale, inverse, limit, info or {}

    @classmethod
    def fit(cls, samples: list[dict], narrowest: float = .1, ridge: float = .1) -> "Model":
        """`samples` are normal sessions, each with the feature rows of its cases under `fit`.
        `narrowest` is the spread assumed for a feature that hardly varies, `ridge` how much
        room is left for combinations never seen; train.py chooses both."""
        # Group normal samples by workload so frequent work cannot dominate.
        kinds: dict[str, list] = {}
        for s in normal_only(samples):
            if len(s["fit"]):
                kinds.setdefault(s["family"], []).append(s["fit"])
        tables = [np.concatenate(k).astype(float)[:, INPUTS] for k in kinds.values()]
        rows = np.concatenate(tables)
        weight = np.concatenate([np.full(len(table), 1 / len(table) / len(tables)) for table in tables])

        # Fit the weighted covariance and regularize it in standardized units.
        mean = weight @ rows
        centered = rows - mean
        spread = (centered * weight[:, None]).T @ centered
        scale = np.maximum(np.sqrt(np.diag(spread)), narrowest)
        covariance = spread / np.outer(scale, scale) + ridge * np.eye(len(INPUTS))
        return cls(mean, scale, np.linalg.inv(covariance))

    def likelihood(self, rows: np.ndarray) -> float:
        """How well this model expects these cases (mean log-likelihood, but for a constant)."""
        size = 2 * np.log(self.scale).sum() - np.linalg.slogdet(self.inverse)[1]
        return float(-.5 * (np.mean(self.distance(rows) ** 2) + size))

    def distance(self, rows: np.ndarray) -> np.ndarray:
        """Measure each case's Mahalanobis distance in the fitted feature space."""
        off = (np.asarray(rows, float)[:, INPUTS] - self.mean) / self.scale
        return np.sqrt(np.maximum(np.einsum("ij,jk,ik->i", off, self.inverse, off), 0))

    def risks(self, rows: np.ndarray, floors: bool = True) -> np.ndarray:
        """0 to 1, and 0.5 exactly at the limit, where an incident is raised."""
        far = (np.maximum(self.distance(rows), 1e-9) / self.limit) ** STEEP
        found = far / (1 + far)
        return np.maximum(found, np.asarray(rows, float)[:, FLOOR]) if floors else found

    def risk(self, row: list[float]) -> float:
        """Calculate the risk of one feature row."""
        return float(self.risks(np.array([row]))[0])

    # -- keeping it ------------------------------------------------------------------
    def save(self, folder: Path = FOLDER) -> None:
        """Write the model parameters and feature order to disk."""
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "model.json").write_text(json.dumps({"features": FEATURES, "limit": self.limit, "mean": self.mean.tolist(), "scale": self.scale.tolist(),
                                                       "inverse": self.inverse.tolist(), **self.info}), "utf-8")

    @classmethod
    def load(cls, folder: Path = FOLDER) -> "Model":
        """Load a model and check that it matches the current features."""
        info = json.loads((folder / "model.json").read_text("utf-8"))
        if info.pop("features") != FEATURES or "inverse" not in info:
            raise RuntimeError("the trained model does not fit this version; run: python -m dobermann.siem train")
        return cls(*(np.array(info.pop(k)) for k in ("mean", "scale", "inverse")), info.pop("limit"), info)

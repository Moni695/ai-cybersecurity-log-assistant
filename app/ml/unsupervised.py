"""Unsupervised anomaly detection wrappers (Isolation Forest and Local Outlier Factor)."""

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor


def _normalize_decision_scores(raw_scores: np.ndarray) -> np.ndarray:
    """Invert and min-max scale sklearn decision scores so higher values mean more anomalous."""
    inverted = -raw_scores
    min_v = float(np.min(inverted))
    max_v = float(np.max(inverted))
    if max_v - min_v < 1e-9:
        return np.zeros_like(inverted, dtype=float)
    return np.clip((inverted - min_v) / (max_v - min_v), 0.0, 1.0)


class IsolationForestDetector:
    """Isolation Forest anomaly detector wrapper."""

    name = "isolation_forest"

    def __init__(self, contamination: float = 0.05, random_state: int = 42) -> None:
        self.contamination = max(0.001, min(contamination, 0.49))
        self.random_state = random_state
        self.model = IsolationForest(
            n_estimators=150,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )

    def fit(self, x_matrix: np.ndarray) -> "IsolationForestDetector":
        self.model.fit(x_matrix)
        return self

    def predict_scores(self, x_matrix: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return `(raw_scores, normalized_scores, is_anomaly)`."""
        raw_scores = self.model.decision_function(x_matrix)
        preds = self.model.predict(x_matrix)
        norm_scores = _normalize_decision_scores(raw_scores)
        is_anom = preds == -1
        return raw_scores, norm_scores, is_anom


class LOFDetector:
    """Local Outlier Factor (`novelty=True`) detector supporting unseen log scoring."""

    name = "lof"

    def __init__(self, contamination: float = 0.05, n_neighbors: int = 20) -> None:
        self.contamination = max(0.001, min(contamination, 0.49))
        self.n_neighbors = n_neighbors
        self.model: LocalOutlierFactor | None = None

    def fit(self, x_matrix: np.ndarray) -> "LOFDetector":
        n_samples = len(x_matrix)
        effective_k = max(1, min(self.n_neighbors, n_samples - 1))
        self.model = LocalOutlierFactor(
            n_neighbors=effective_k,
            contamination=self.contamination,
            novelty=True,
            n_jobs=-1,
        )
        self.model.fit(x_matrix)
        return self

    def predict_scores(self, x_matrix: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return `(raw_scores, normalized_scores, is_anomaly)`."""
        if self.model is None:
            raise RuntimeError("LOFDetector must be fitted before scoring.")
        raw_scores = self.model.decision_function(x_matrix)
        preds = self.model.predict(x_matrix)
        norm_scores = _normalize_decision_scores(raw_scores)
        is_anom = preds == -1
        return raw_scores, norm_scores, is_anom

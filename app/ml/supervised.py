"""Optional supervised classification for LogHub datasets with ground-truth anomaly labels."""

import numpy as np
from sklearn.ensemble import RandomForestClassifier


class SupervisedLogClassifier:
    """RandomForest supervised anomaly classifier trained on labeled LogHub records."""

    name = "supervised_rf"

    def __init__(self, random_state: int = 42) -> None:
        self.model = RandomForestClassifier(
            n_estimators=120,
            max_depth=16,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1,
        )
        self.is_fitted = False

    def fit(self, x_matrix: np.ndarray, y_binary: np.ndarray) -> "SupervisedLogClassifier":
        unique_classes = np.unique(y_binary)
        if len(unique_classes) < 2:
            raise ValueError(
                "Supervised training requires both normal (0) and anomaly (1) labels."
            )
        self.model.fit(x_matrix, y_binary)
        self.is_fitted = True
        return self

    def predict_scores(self, x_matrix: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return `(prob_anomaly, normalized_scores, is_anomaly)`."""
        if not self.is_fitted:
            raise RuntimeError("SupervisedLogClassifier has not been fitted.")
        probs = self.model.predict_proba(x_matrix)[:, 1]
        is_anom = probs >= 0.5
        return probs, probs, is_anom

    def get_feature_importances(self, feature_names: list[str]) -> dict[str, float]:
        """Return sorted feature importance dictionary when fitted."""
        if not self.is_fitted:
            return {}
        importances = self.model.feature_importances_
        pairs = sorted(
            zip(feature_names, importances), key=lambda x: x[1], reverse=True
        )[:15]
        return {str(name): round(float(val), 4) for name, val in pairs}

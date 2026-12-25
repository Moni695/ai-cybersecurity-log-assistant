"""Statistical threshold-based anomaly detector using robust Z-scores."""

import numpy as np
import pandas as pd

from app.ml.features import NUMERIC_FEATURES


class StatisticalThresholdDetector:
    """Detects numerical outliers across burst, interval, and frequency features via Z-score."""

    name = "statistical"

    def __init__(self, z_threshold: float = 2.5) -> None:
        self.z_threshold = z_threshold
        self.means_: np.ndarray | None = None
        self.stds_: np.ndarray | None = None
        self.feature_names_: list[str] = list(NUMERIC_FEATURES)

    def fit(self, feat_df: pd.DataFrame) -> "StatisticalThresholdDetector":
        """Learn baseline mean and standard deviation per numerical feature."""
        matrix = feat_df[self.feature_names_].to_numpy(dtype=float)
        self.means_ = np.nanmean(matrix, axis=0)
        stds = np.nanstd(matrix, axis=0)
        self.stds_ = np.where(stds < 1e-6, 1.0, stds)
        return self

    def predict_scores(self, feat_df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray, list[dict[str, float]]]:
        """Return `(normalized_scores [0..1], binary_flags, top_feature_contributions)`."""
        if self.means_ is None or self.stds_ is None:
            self.fit(feat_df)

        matrix = feat_df[self.feature_names_].to_numpy(dtype=float)
        z_scores = np.abs((matrix - self.means_) / self.stds_)
        max_z = np.nanmax(z_scores, axis=1)

        # Smooth logistic-like squashing into [0, 1]
        norm_scores = np.clip(max_z / (self.z_threshold * 2.0), 0.0, 1.0)
        is_anom = max_z >= self.z_threshold

        contributions: list[dict[str, float]] = []
        for row_z in z_scores:
            top_idx = np.argsort(row_z)[::-1][:3]
            contributions.append(
                {
                    self.feature_names_[idx]: round(float(row_z[idx]), 3)
                    for idx in top_idx
                    if row_z[idx] > 0.1
                }
            )
        return norm_scores, is_anom, contributions

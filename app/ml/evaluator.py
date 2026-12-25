"""Model evaluation metrics distinguishing supervised labels from unsupervised score summaries."""

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def evaluate_predictions(
    y_pred: np.ndarray,
    scores: np.ndarray,
    y_true: np.ndarray | None = None,
) -> dict[str, Any]:
    """Compute rigorous evaluation metrics.

    Never fabricates accuracy/precision/recall for datasets lacking ground-truth labels.
    """
    n_total = int(len(y_pred))
    n_flagged = int(np.sum(y_pred))
    anomaly_rate_pct = round((n_flagged / n_total) * 100.0, 3) if n_total > 0 else 0.0

    score_quantiles = {
        "p50": round(float(np.percentile(scores, 50)), 4) if n_total else 0.0,
        "p90": round(float(np.percentile(scores, 90)), 4) if n_total else 0.0,
        "p95": round(float(np.percentile(scores, 95)), 4) if n_total else 0.0,
        "p99": round(float(np.percentile(scores, 99)), 4) if n_total else 0.0,
    }

    result: dict[str, Any] = {
        "evaluation_mode": "unsupervised_score_summary",
        "total_samples": n_total,
        "flagged_anomalies": n_flagged,
        "anomaly_rate_pct": anomaly_rate_pct,
        "score_quantiles": score_quantiles,
        "precision": None,
        "recall": None,
        "f1_score": None,
        "accuracy": None,
        "roc_auc": None,
        "pr_auc": None,
        "false_positive_rate": None,
        "confusion_matrix": None,
    }

    if y_true is not None and len(np.unique(y_true)) >= 2:
        result["evaluation_mode"] = "labeled_ground_truth"
        result["precision"] = round(float(precision_score(y_true, y_pred, zero_division=0)), 4)
        result["recall"] = round(float(recall_score(y_true, y_pred, zero_division=0)), 4)
        result["f1_score"] = round(float(f1_score(y_true, y_pred, zero_division=0)), 4)
        result["accuracy"] = round(float(accuracy_score(y_true, y_pred)), 4)
        try:
            result["roc_auc"] = round(float(roc_auc_score(y_true, scores)), 4)
            result["pr_auc"] = round(float(average_precision_score(y_true, scores)), 4)
        except ValueError:
            pass
        cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
        tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
        result["confusion_matrix"] = {"tn": tn, "fp": fp, "fn": fn, "tp": tp}
        result["false_positive_rate"] = (
            round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
        )

    return result

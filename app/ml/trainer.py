"""End-to-end ML training, evaluation, serialization, and inference orchestrator."""

import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import AnalysisJob, AnomalyResult, LogEvent
from app.ml.evaluator import evaluate_predictions
from app.ml.features import extract_features_dataframe
from app.ml.preprocessor import build_preprocessor
from app.ml.statistical import StatisticalThresholdDetector
from app.ml.supervised import SupervisedLogClassifier
from app.ml.unsupervised import IsolationForestDetector, LOFDetector
from app.services.eda_service import compute_eda_summary, load_events_dataframe
from app.services.security_analyzer import analyze_security_events

logger = logging.getLogger(__name__)


def _extract_ground_truth_binary(df: pd.DataFrame) -> np.ndarray | None:
    """Convert non-null `ground_truth_label` column into binary 0/1 array if labeled."""
    if "ground_truth_label" not in df.columns:
        return None
    non_null = df["ground_truth_label"].dropna()
    if len(non_null) < max(10, int(0.5 * len(df))):
        return None

    def _to_bin(val: Any) -> int:
        s = str(val).strip().lower()
        if s in {"normal", "0", "-", "false", "benign"}:
            return 0
        return 1

    y = df["ground_truth_label"].fillna("normal").map(_to_bin).to_numpy(dtype=int)
    if len(np.unique(y)) < 2:
        return None
    return y


def train_and_compare_models(
    events_df: pd.DataFrame,
    contamination: float = 0.05,
    models_dir: Path | None = None,
) -> dict[str, Any]:
    """Train Isolation Forest, LOF, Statistical baseline, and optional Supervised RF.

    Saves fitted artifacts to `ml_models/` and returns structured comparison metrics.
    """
    settings = get_settings()
    out_dir = models_dir or settings.ML_MODELS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    if len(events_df) < 3:
        raise ValueError("At least 3 log events are required to fit anomaly detection models.")

    df_sorted = events_df.copy()
    df_sorted["_ts"] = pd.to_datetime(df_sorted["timestamp"], errors="coerce")
    df_sorted = df_sorted.sort_values(
        by=["_ts", "id"], kind="mergesort", na_position="last"
    ).reset_index(drop=True)

    feat_df = extract_features_dataframe(df_sorted)
    preprocessor = build_preprocessor()
    x_all = preprocessor.fit_transform(feat_df)

    feature_names: list[str] = []
    try:
        feature_names = [str(n) for n in preprocessor.get_feature_names_out()]
    except Exception:
        feature_names = [f"f_{i}" for i in range(x_all.shape[1])]

    y_true = _extract_ground_truth_binary(df_sorted)

    # Train/Validation/Test split when ground truth exists; otherwise fit baseline
    if y_true is not None and np.sum(y_true) >= 4 and len(y_true) >= 20:
        idx = np.arange(len(df_sorted))
        train_idx, temp_idx = train_test_split(
            idx, test_size=0.4, random_state=42, stratify=y_true
        )
        y_temp = y_true[temp_idx]
        if len(np.unique(y_temp)) >= 2 and np.sum(y_temp) >= 2:
            val_idx, test_idx = train_test_split(
                temp_idx, test_size=0.5, random_state=42, stratify=y_temp
            )
        else:
            val_idx, test_idx = temp_idx, temp_idx
    else:
        idx = np.arange(len(df_sorted))
        train_idx, val_idx, test_idx = idx, idx, idx

    x_train, x_test = x_all[train_idx], x_all[test_idx]
    feat_train, feat_test = feat_df.iloc[train_idx], feat_df.iloc[test_idx]
    y_test = y_true[test_idx] if y_true is not None else None

    if_det = IsolationForestDetector(contamination=contamination).fit(x_train)
    lof_det = LOFDetector(contamination=contamination).fit(x_train)
    stat_det = StatisticalThresholdDetector(z_threshold=2.5).fit(feat_train)

    comparison: dict[str, Any] = {}

    _, if_scores_test, if_pred_test = if_det.predict_scores(x_test)
    comparison["isolation_forest"] = evaluate_predictions(if_pred_test, if_scores_test, y_test)

    _, lof_scores_test, lof_pred_test = lof_det.predict_scores(x_test)
    comparison["lof"] = evaluate_predictions(lof_pred_test, lof_scores_test, y_test)

    stat_scores_test, stat_pred_test, _ = stat_det.predict_scores(feat_test)
    comparison["statistical"] = evaluate_predictions(stat_pred_test, stat_scores_test, y_test)

    sup_det: SupervisedLogClassifier | None = None
    feature_importance: dict[str, float] = {}
    if y_true is not None and len(np.unique(y_true[train_idx])) >= 2:
        sup_det = SupervisedLogClassifier().fit(x_train, y_true[train_idx])
        _, sup_scores_test, sup_pred_test = sup_det.predict_scores(x_test)
        comparison["supervised_rf"] = evaluate_predictions(sup_pred_test, sup_scores_test, y_test)
        feature_importance = sup_det.get_feature_importances(feature_names)
    else:
        # Unsupervised proxy importance: mean normalized feature magnitude on flagged IF anomalies
        _, all_if_scores, all_if_pred = if_det.predict_scores(x_all)
        if np.any(all_if_pred):
            anom_mean = np.mean(np.abs(x_all[all_if_pred]), axis=0)
            norm_mean = np.mean(np.abs(x_all[~all_if_pred]), axis=0) if np.any(~all_if_pred) else 0.0
            diff = np.abs(anom_mean - norm_mean)
            top_idx = np.argsort(diff)[::-1][:10]
            feature_importance = {
                feature_names[i]: round(float(diff[i]), 4) for i in top_idx if diff[i] > 0
            }

    # Serialize models & metadata
    joblib.dump(preprocessor, out_dir / "preprocessor.joblib")
    joblib.dump(if_det, out_dir / "isolation_forest.joblib")
    joblib.dump(lof_det, out_dir / "lof.joblib")
    joblib.dump(stat_det, out_dir / "statistical.joblib")
    if sup_det is not None:
        joblib.dump(sup_det, out_dir / "supervised_rf.joblib")

    metadata = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "total_events_used": int(len(df_sorted)),
        "train_split_size": int(len(train_idx)),
        "val_split_size": int(len(val_idx)),
        "test_split_size": int(len(test_idx)),
        "has_ground_truth_labels": bool(y_true is not None),
        "contamination": contamination,
        "comparison": comparison,
        "feature_importance": feature_importance,
    }
    (out_dir / "model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def load_saved_models(models_dir: Path | None = None) -> dict[str, Any]:
    """Load serialized preprocessor and ML models from `ml_models/`."""
    settings = get_settings()
    target_dir = models_dir or settings.ML_MODELS_DIR
    bundle: dict[str, Any] = {}
    for key, fname in (
        ("preprocessor", "preprocessor.joblib"),
        ("isolation_forest", "isolation_forest.joblib"),
        ("lof", "lof.joblib"),
        ("statistical", "statistical.joblib"),
        ("supervised_rf", "supervised_rf.joblib"),
    ):
        path = target_dir / fname
        if path.exists():
            bundle[key] = joblib.load(path)
    meta_path = target_dir / "model_metadata.json"
    if meta_path.exists():
        bundle["metadata"] = json.loads(meta_path.read_text(encoding="utf-8"))
    return bundle


def run_analysis_pipeline(
    db: Session,
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    algorithm: str = "isolation_forest",
    contamination: float = 0.05,
    retrain: bool = True,
) -> dict[str, Any]:
    """Execute full EDA + ML anomaly scoring + security rules and persist results."""
    job = AnalysisJob(
        job_uuid=str(uuid.uuid4()),
        dataset_id=dataset_id,
        uploaded_file_id=uploaded_file_id,
        job_type="analysis",
        status="running",
        algorithm_used=algorithm,
        progress_pct=10.0,
        parameters_json={
            "algorithm": algorithm,
            "contamination": contamination,
            "retrain": retrain,
        },
        started_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    try:
        events_df = load_events_dataframe(
            db, dataset_id=dataset_id, uploaded_file_id=uploaded_file_id
        )
        if events_df.empty:
            raise ValueError("No parsed log events found for the selected source.")

        eda_summary = compute_eda_summary(
            db, dataset_id=dataset_id, uploaded_file_id=uploaded_file_id
        )
        job.progress_pct = 35.0
        db.commit()

        settings = get_settings()
        if retrain or not (settings.ML_MODELS_DIR / "preprocessor.joblib").exists():
            model_meta = train_and_compare_models(
                events_df, contamination=contamination, models_dir=settings.ML_MODELS_DIR
            )
        else:
            loaded = load_saved_models(settings.ML_MODELS_DIR)
            model_meta = loaded.get("metadata", {})

        bundle = load_saved_models(settings.ML_MODELS_DIR)
        preprocessor = bundle["preprocessor"]

        # Align feature extraction sort order with event rows
        events_sorted = events_df.copy()
        events_sorted["_ts"] = pd.to_datetime(events_sorted["timestamp"], errors="coerce")
        events_sorted = events_sorted.sort_values(
            by=["_ts", "id"], kind="mergesort", na_position="last"
        ).reset_index(drop=True)

        feat_df = extract_features_dataframe(events_sorted)
        x_mat = preprocessor.transform(feat_df)

        stat_det: StatisticalThresholdDetector = bundle["statistical"]
        stat_scores, stat_flags, stat_contribs = stat_det.predict_scores(feat_df)

        selected_algo = algorithm.lower().strip()
        if selected_algo == "lof" and "lof" in bundle:
            raw_scores, norm_scores, ml_flags = bundle["lof"].predict_scores(x_mat)
        elif selected_algo == "statistical":
            raw_scores, norm_scores, ml_flags = stat_scores, stat_scores, stat_flags
        elif selected_algo == "supervised_rf" and "supervised_rf" in bundle:
            raw_scores, norm_scores, ml_flags = bundle["supervised_rf"].predict_scores(x_mat)
        else:
            selected_algo = "isolation_forest"
            raw_scores, norm_scores, ml_flags = bundle["isolation_forest"].predict_scores(x_mat)

        job.progress_pct = 70.0
        db.commit()

        # Run Security Rules Engine
        security_report = analyze_security_events(events_sorted)
        security_flagged_ids: set[int] = set()
        security_reason_by_id: dict[int, list[str]] = {}
        for finding in security_report["findings"]:
            for eid in finding["evidence_log_ids"]:
                security_flagged_ids.add(int(eid))
                security_reason_by_id.setdefault(int(eid), []).append(finding["title"])

        # Clear previous AnomalyResult rows for these events if re-scoring cleanly
        event_ids_list = [int(x) for x in events_sorted["id"].tolist()]
        if event_ids_list:
            db.query(AnomalyResult).filter(
                AnomalyResult.log_event_id.in_(event_ids_list)
            ).delete(synchronize_session=False)
            db.commit()

        category_counts = {
            "normal_event": 0,
            "statistical_anomaly": 0,
            "potential_security_activity": 0,
            "confirmed_dataset_anomaly": 0,
        }

        anomaly_rows: list[AnomalyResult] = []
        event_updates: list[dict[str, Any]] = []

        for row_idx, row in events_sorted.iterrows():
            db_id = int(row["id"])
            score_val = round(float(norm_scores[row_idx]), 4)
            raw_val = round(float(raw_scores[row_idx]), 4)
            ml_flag = bool(ml_flags[row_idx])
            gt_label = row.get("ground_truth_label")
            is_gt_anomaly = bool(
                gt_label is not None
                and str(gt_label).strip().lower() not in {"normal", "0", "-", "false", "benign", ""}
            )
            is_sec = db_id in security_flagged_ids

            if is_gt_anomaly:
                category = "confirmed_dataset_anomaly"
            elif is_sec:
                category = "potential_security_activity"
            elif ml_flag:
                category = "statistical_anomaly"
            else:
                category = "normal_event"

            is_anom = category != "normal_event"
            category_counts[category] += 1

            reasons = []
            if is_gt_anomaly:
                reasons.append(f"Confirmed dataset label ({gt_label})")
            if is_sec:
                reasons.extend(security_reason_by_id.get(db_id, []))
            if ml_flag:
                top_feats = ", ".join(stat_contribs[row_idx].keys()) or "feature deviation"
                reasons.append(f"{selected_algo} score={score_val:.3f} ({top_feats})")

            explanation_str = "; ".join(reasons) if reasons else "Within normal baseline"

            event_updates.append(
                {
                    "id": db_id,
                    "anomaly_score": score_val,
                    "is_anomaly": is_anom,
                    "anomaly_category": category,
                }
            )
            anomaly_rows.append(
                AnomalyResult(
                    job_id=job.id,
                    log_event_id=db_id,
                    algorithm=selected_algo,
                    raw_score=raw_val,
                    normalized_score=score_val,
                    is_anomaly=is_anom,
                    anomaly_category=category,
                    feature_contributions_json=stat_contribs[row_idx],
                    explanation=explanation_str,
                )
            )

        db.bulk_update_mappings(LogEvent, event_updates)
        db.bulk_save_objects(anomaly_rows)

        summary = {
            "job_uuid": job.job_uuid,
            "algorithm_used": selected_algo,
            "total_events_analyzed": int(len(events_sorted)),
            "category_breakdown": category_counts,
            "security_findings_count": len(security_report["findings"]),
            "security_findings": security_report["findings"],
            "model_comparison": model_meta.get("comparison", {}),
            "feature_importance": model_meta.get("feature_importance", {}),
            "has_ground_truth_labels": model_meta.get("has_ground_truth_labels", False),
            "eda": eda_summary,
        }
        job.status = "completed"
        job.progress_pct = 100.0
        job.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
        job.summary_metrics_json = summary
        db.commit()
        return summary

    except Exception as exc:
        logger.exception("Analysis pipeline failed")
        job.status = "failed"
        job.error_message = str(exc)
        job.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
        db.commit()
        raise

"""Tests for EDA (including IP-absent logs), ML pipeline, model comparison, and serialization."""

from pathlib import Path

from app.db.models import LogEvent
from app.ml.trainer import load_saved_models, run_analysis_pipeline
from app.services.eda_service import compute_eda_summary
from app.services.log_ingestion import ingest_log_file


def test_eda_handles_missing_ip_and_user_gracefully(db_session, tmp_path: Path):
    bgl_file = tmp_path / "bgl_sample.log"
    lines = [
        "- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.363779 R02-M1-N0-C:J12-U11 RAS KERNEL INFO instruction cache parity error corrected"
        for _ in range(15)
    ] + [
        "KERNDTLB 1117838580 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.43.00.100000 R02-M1-N0-C:J12-U11 RAS KERNEL FATAL data TLB error interrupt"
        for _ in range(6)
    ]
    bgl_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ingest_log_file(db_session, bgl_file, source_dataset="BGL")

    eda = compute_eda_summary(db_session)
    assert eda["total_events"] == 21
    assert eda["ip_available"] is False
    assert eda["ip_activity"] == []
    assert eda["username_available"] is False
    assert eda["missing_value_analysis"]["ip_address"]["missing_pct"] == 100.0


def test_ml_training_evaluation_and_serialization_on_labeled_data(
    db_session, isolated_workspace, tmp_path: Path
):
    bgl_file = tmp_path / "bgl_ml.log"
    normal = [
        f"- 111783857{i} 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.{10+i:02d}.363779 R02-M1-N0-C:J12-U11 RAS KERNEL INFO normal heartbeat {i}"
        for i in range(25)
    ]
    anoms = [
        f"KERNDTLB 111783867{i} 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.45.{10+i:02d}.363779 R02-M1-N0-C:J12-U11 RAS KERNEL FATAL fatal interrupt burst"
        for i in range(6)
    ]
    bgl_file.write_text("\n".join(normal + anoms) + "\n", encoding="utf-8")
    ingest_log_file(db_session, bgl_file, source_dataset="BGL")

    summary = run_analysis_pipeline(db_session, algorithm="isolation_forest", retrain=True)
    assert summary["total_events_analyzed"] == 31
    assert summary["has_ground_truth_labels"] is True
    assert "supervised_rf" in summary["model_comparison"]
    assert "isolation_forest" in summary["model_comparison"]
    assert "lof" in summary["model_comparison"]
    assert "statistical" in summary["model_comparison"]
    assert summary["category_breakdown"]["confirmed_dataset_anomaly"] == 6

    # Verify serialized models load properly
    bundle = load_saved_models(isolated_workspace.ML_MODELS_DIR)
    assert "preprocessor" in bundle
    assert "isolation_forest" in bundle
    assert "supervised_rf" in bundle

    # Verify DB event rows updated
    confirmed = (
        db_session.query(LogEvent)
        .filter(LogEvent.anomaly_category == "confirmed_dataset_anomaly")
        .count()
    )
    assert confirmed == 6

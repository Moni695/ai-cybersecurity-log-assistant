"""Exploratory Data Analysis (EDA) service for normalized log datasets."""

from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd
from sqlalchemy.orm import Session

from app.db.models import LogEvent


def load_events_dataframe(
    db: Session,
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    limit: int = 100000,
) -> pd.DataFrame:
    """Query normalized LogEvent rows into a Pandas DataFrame."""
    query = db.query(LogEvent)
    if dataset_id is not None:
        query = query.filter(LogEvent.dataset_id == dataset_id)
    if uploaded_file_id is not None:
        query = query.filter(LogEvent.uploaded_file_id == uploaded_file_id)

    rows = query.order_by(LogEvent.id.asc()).limit(limit).all()
    if not rows:
        return pd.DataFrame()

    records = [
        {
            "id": r.id,
            "event_id": r.event_id,
            "timestamp": r.timestamp,
            "source_dataset": r.source_dataset,
            "source_file": r.source_file,
            "raw_line_number": r.raw_line_number,
            "hostname": r.hostname,
            "ip_address": r.ip_address,
            "username": r.username,
            "event_type": r.event_type,
            "event_template": r.event_template,
            "severity": r.severity,
            "message": r.message,
            "status": r.status,
            "anomaly_score": r.anomaly_score,
            "is_anomaly": r.is_anomaly,
            "anomaly_category": r.anomaly_category,
            "ground_truth_label": r.ground_truth_label,
        }
        for r in rows
    ]
    return pd.DataFrame(records)


def compute_eda_summary(
    db: Session,
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
) -> dict[str, Any]:
    """Generate comprehensive EDA metrics respecting nullable IP/user fields."""
    df = load_events_dataframe(db, dataset_id=dataset_id, uploaded_file_id=uploaded_file_id)
    if df.empty:
        return {
            "total_events": 0,
            "hourly_activity": [],
            "daily_activity": [],
            "event_type_distribution": [],
            "severity_distribution": [],
            "top_templates": [],
            "ip_available": False,
            "ip_activity": [],
            "username_available": False,
            "username_activity": [],
            "dataset_comparison": [],
            "missing_value_analysis": {},
            "event_sequence_transitions": [],
        }

    total_events = int(len(df))
    ts_series = pd.to_datetime(df["timestamp"], errors="coerce").dropna()

    hourly_activity = []
    daily_activity = []
    if not ts_series.empty:
        hour_counts = ts_series.dt.hour.value_counts().sort_index()
        hourly_activity = [
            {"hour": int(h), "count": int(c)} for h, c in hour_counts.items()
        ]
        day_counts = ts_series.dt.strftime("%Y-%m-%d").value_counts().sort_index()
        daily_activity = [
            {"date": str(d), "count": int(c)} for d, c in day_counts.items()
        ]

    ev_counts = df["event_type"].fillna("unknown").value_counts().head(15)
    event_type_dist = [
        {"event_type": str(k), "count": int(v)} for k, v in ev_counts.items()
    ]

    sev_counts = df["severity"].fillna("UNSPECIFIED").value_counts()
    severity_dist = [
        {"severity": str(k), "count": int(v)} for k, v in sev_counts.items()
    ]

    tmpl_counts = df["event_template"].fillna("").value_counts().head(15)
    top_templates = [
        {"template": str(k), "count": int(v)} for k, v in tmpl_counts.items() if k
    ]

    ip_series = df["ip_address"].dropna()
    ip_available = bool(len(ip_series) > 0)
    ip_activity = (
        [
            {"ip_address": str(k), "count": int(v)}
            for k, v in ip_series.value_counts().head(15).items()
        ]
        if ip_available
        else []
    )

    user_series = df["username"].dropna()
    username_available = bool(len(user_series) > 0)
    username_activity = (
        [
            {"username": str(k), "count": int(v)}
            for k, v in user_series.value_counts().head(15).items()
        ]
        if username_available
        else []
    )

    # Dataset-wise comparison
    dataset_comparison = []
    for ds_name, grp in df.groupby("source_dataset"):
        err_count = int(grp["severity"].isin(["ERROR", "CRITICAL"]).sum())
        anom_count = int(grp["is_anomaly"].sum())
        dataset_comparison.append(
            {
                "source_dataset": str(ds_name),
                "total_events": int(len(grp)),
                "error_warning_events": int(
                    grp["severity"].isin(["WARNING", "ERROR", "CRITICAL"]).sum()
                ),
                "error_rate_pct": round((err_count / len(grp)) * 100.0, 2),
                "anomalies_flagged": anom_count,
            }
        )

    # Missing-value breakdown
    inspect_cols = [
        "timestamp",
        "hostname",
        "ip_address",
        "username",
        "event_type",
        "severity",
        "status",
    ]
    missing_analysis = {}
    for col in inspect_cols:
        is_null = df[col].isna()
        if pd.api.types.is_datetime64_any_dtype(df[col]):
            null_cnt = int(is_null.sum())
        else:
            null_cnt = int((is_null | (df[col].fillna("").astype(str) == "")).sum())
        missing_analysis[col] = {
            "missing_count": null_cnt,
            "missing_pct": round((null_cnt / total_events) * 100.0, 2),
        }

    # Event bigram transitions
    seq_types = df["event_type"].fillna("unknown").tolist()
    bigrams = Counter(zip(seq_types[:-1], seq_types[1:]))
    event_sequences = [
        {"transition": f"{a} -> {b}", "count": int(cnt)}
        for (a, b), cnt in bigrams.most_common(15)
    ]

    return {
        "total_events": total_events,
        "hourly_activity": hourly_activity,
        "daily_activity": daily_activity,
        "event_type_distribution": event_type_dist,
        "severity_distribution": severity_dist,
        "top_templates": top_templates,
        "ip_available": ip_available,
        "ip_activity": ip_activity,
        "username_available": username_available,
        "username_activity": username_activity,
        "dataset_comparison": dataset_comparison,
        "missing_value_analysis": missing_analysis,
        "event_sequence_transitions": event_sequences,
    }


def export_eda_matplotlib_charts(eda_summary: dict[str, Any], output_dir: Path) -> list[Path]:
    """Render static Matplotlib PNG charts for offline inspection and PDF reports."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    output_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    sev_data = eda_summary.get("severity_distribution") or []
    if sev_data:
        fig, ax = plt.subplots(figsize=(6, 3.5))
        labels = [d["severity"] for d in sev_data]
        values = [d["count"] for d in sev_data]
        ax.bar(labels, values, color="#38bdf8")
        ax.set_title("Log Severity Distribution")
        ax.set_ylabel("Event Count")
        plt.xticks(rotation=25, ha="right")
        plt.tight_layout()
        out_path = output_dir / "eda_severity_distribution.png"
        fig.savefig(out_path, dpi=120)
        plt.close(fig)
        generated.append(out_path)

    hourly = eda_summary.get("hourly_activity") or []
    if hourly:
        fig, ax = plt.subplots(figsize=(6, 3.5))
        hours = [d["hour"] for d in hourly]
        counts = [d["count"] for d in hourly]
        ax.plot(hours, counts, marker="o", color="#f97316")
        ax.set_title("Hourly Log Activity")
        ax.set_xlabel("Hour of Day (UTC)")
        ax.set_ylabel("Event Count")
        ax.set_xticks(range(0, 24, 2))
        plt.tight_layout()
        out_path = output_dir / "eda_hourly_activity.png"
        fig.savefig(out_path, dpi=120)
        plt.close(fig)
        generated.append(out_path)

    return generated

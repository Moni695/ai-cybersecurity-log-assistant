"""Streamlit application main entrypoint — Modern SOC Overview & Quick-Action Hub."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import streamlit as st

from frontend.api_client import APIClient
from frontend.components.theme import (
    apply_soc_theme,
    render_kpi_sparkline_strip,
    render_progress_list_card,
    render_recent_alerts_card,
)
from frontend.components.widgets import render_sidebar_status

st.set_page_config(
    page_title="CyberLog SOC | AI Log Analysis Assistant",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

client = APIClient()
health = render_sidebar_status(client)
apply_soc_theme(
    "CyberLog Sentinel — SOC Hub",
    "Defensive LogHub Analytics • ML Anomaly Detection • Event Correlation • RAG Security Assistant",
    status_badge="System Ready" if health else "Backend Offline",
    icon="🛡️",
)

# Live KPI strip from backend
kpis: dict = {}
eda: dict = {}
incidents: list = []
latest_job: dict | None = None
if health:
    try:
        res = client.get_analysis_results()
        kpis = res.get("kpis", {})
        eda = res.get("eda", {})
        latest_job = res.get("latest_job")
        incidents = client.list_incidents().get("incidents", [])
    except Exception as exc:
        st.warning(f"Could not fetch live workspace metrics: {exc}")

total_events = int(kpis.get("total_log_records", 0))
anomalies = int(kpis.get("anomalies_detected", 0))
tot_inc = int(kpis.get("potential_incidents", 0))
high_risk = int(kpis.get("high_risk_findings", 0))
total_ds = int(kpis.get("total_datasets", 0))
dl_ds = int(kpis.get("downloaded_datasets", 0))

anom_rate = round((anomalies / total_events) * 100.0, 1) if total_events else 0.0
sec_count = (
    (latest_job or {})
    .get("summary", {})
    .get("category_breakdown", {})
    .get("potential_security_activity", 0)
)
hourly_vals = [h["count"] for h in (eda.get("hourly_activity") or [])][-7:] or [0, 0, 0, 0, 0, 0, 0]

render_kpi_sparkline_strip(
    [
        {
            "label": "Total Parsed Events",
            "value": f"{total_events:,}",
            "trend_text": f"{dl_ds}/{total_ds} sets",
            "color": "#3b82f6",
            "series": hourly_vals,
        },
        {
            "label": "Anomalies Flagged",
            "value": f"{anomalies:,}",
            "trend_text": f"{anom_rate}% rate",
            "color": "#ef4444",
            "series": [max(1, anomalies)] + [c for c in hourly_vals[-6:]],
        },
        {
            "label": "Security Rule Hits",
            "value": f"{sec_count:,}",
            "trend_text": "Heuristic+ML",
            "color": "#f59e0b",
            "series": [c["count"] for c in (eda.get("severity_distribution") or [])][:7] or [0] * 7,
        },
        {
            "label": "Correlated Incidents",
            "value": f"{tot_inc:,}",
            "trend_text": f"{high_risk} high+",
            "color": "#8b5cf6",
            "series": [int(i.get("risk_score", 0)) for i in incidents[:7]] or [0] * 7,
        },
        {
            "label": "LogHub Catalog",
            "value": f"{total_ds}",
            "trend_text": f"{dl_ds} ready",
            "color": "#10b981",
            "series": [d.get("total_events", 0) for d in (eda.get("dataset_comparison") or [])][:7] or [1] * 7,
        },
    ]
)

col_quick, col_nav = st.columns([1.15, 1.0], gap="medium")

with col_quick:
    with st.container(border=True):
        st.markdown("#### ⚡ Quick Upload & Instant SOC Analysis")
        st.caption("Upload any `.log`, `.txt`, `.csv`, `.json`, or `.zip/.tar.gz` log file to parse, score anomalies, and correlate incidents immediately.")
        q_file = st.file_uploader(
            "Drop log file here",
            type=["log", "txt", "csv", "json", "jsonl", "zip", "tar", "gz", "tgz"],
            key="home_quick_upload",
        )
        c_algo, c_btn = st.columns([1.2, 1.0])
        q_algo = c_algo.selectbox(
            "Detection Model",
            ["isolation_forest", "lof", "statistical"],
            key="home_quick_algo",
        )
        run_now = c_btn.button("🚀 Upload & Analyze", type="primary", use_container_width=True)
        if run_now:
            if q_file is None:
                st.warning("Please select a log file first.")
            else:
                try:
                    with st.spinner("Uploading, normalizing, running ML & correlating..."):
                        up = client.upload_log(q_file.name, q_file.getvalue(), auto_parse=True)
                        res = client.run_analysis(
                            {
                                "uploaded_file_id": up["uploaded_file_id"],
                                "algorithm": q_algo,
                                "contamination": 0.08,
                                "retrain": True,
                                "run_correlation": True,
                            }
                        )
                    st.success(
                        f"Processed {res['total_events_analyzed']} events — "
                        f"{len(res.get('incidents_created', []))} incident(s) created!"
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

with col_nav:
    render_recent_alerts_card(
        "Recent Incidents & Alerts",
        f"{len(incidents)} total",
        incidents,
    )

c1, c2 = st.columns(2, gap="medium")
with c1:
    ev_items = [
        {"label": e["event_type"], "value": e["count"], "display_value": f"{e['count']:,}"}
        for e in (eda.get("event_type_distribution") or [])
    ]
    render_progress_list_card(
        "Top Event Classifications",
        "Normalized Schema",
        ev_items,
        empty_msg="Upload a log file or parse a LogHub dataset to view event distributions.",
    )
with c2:
    ds_items = [
        {
            "label": d["source_dataset"],
            "value": d["total_events"],
            "display_value": f"{d['total_events']:,}",
            "color": "#3b82f6",
        }
        for d in (eda.get("dataset_comparison") or [])
    ]
    render_progress_list_card(
        "Ingested Log Sources",
        "Active Telemetry",
        ds_items,
        empty_msg="No datasets ingested yet. Open Dataset Manager or upload a file above.",
    )

st.caption(
    "Defensive Analytics Policy: Statistical anomalies identify baseline deviations and do not automatically confirm cyberattacks. "
    "Human analyst review is required for all triage actions."
)

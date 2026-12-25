"""Page 1: Modern Sentrix-Inspired SOC Dashboard with live KPIs, quick actions, and interactive charts."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient
from frontend.components.theme import (
    apply_soc_theme,
    render_area_activity_chart,
    render_bar_chart,
    render_kpi_sparkline_strip,
    render_pie_chart,
    render_progress_list_card,
    render_recent_alerts_card,
)
from frontend.components.widgets import render_sidebar_status, select_analysis_scope

st.set_page_config(
    page_title="SOC Dashboard | CyberLog",
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded",
)

client = APIClient()
health = render_sidebar_status(client)
apply_soc_theme(
    "SOC Security Operations Dashboard",
    "Real-time LogHub & uploaded telemetry • Anomaly classification • Correlated incident feed",
    status_badge="Live Telemetry" if health else "Offline",
    icon="📊",
)

# Scope & Quick Action Strip
bar_c1, bar_c2, bar_c3, bar_c4 = st.columns([2.2, 1.0, 1.0, 1.0])
with bar_c1:
    dataset_id, uploaded_file_id, scope_label = select_analysis_scope(client, "dash")
with bar_c2:
    st.markdown("<div class='desktop-spacer'></div>", unsafe_allow_html=True)
    if st.button("⚡ Run ML Analysis", type="primary", use_container_width=True):
        try:
            with st.spinner("Running ML detection & rules..."):
                client.run_analysis(
                    {
                        "dataset_id": dataset_id,
                        "uploaded_file_id": uploaded_file_id,
                        "algorithm": "isolation_forest",
                        "run_correlation": True,
                    }
                )
            st.toast("Analysis & correlation updated!", icon="✅")
            st.rerun()
        except Exception as exc:
            st.error(str(exc))
with bar_c3:
    st.markdown("<div class='desktop-spacer'></div>", unsafe_allow_html=True)
    if st.button("🔗 Correlate Events", use_container_width=True):
        try:
            res_c = client.correlate_incidents(
                {"dataset_id": dataset_id, "uploaded_file_id": uploaded_file_id}
            )
            st.toast(f"Built {res_c['incidents_created']} incident(s).", icon="🔗")
            st.rerun()
        except Exception as exc:
            st.error(str(exc))
with bar_c4:
    st.markdown("<div class='desktop-spacer'></div>", unsafe_allow_html=True)
    st.page_link("pages/3_Log_Explorer.py", label="Upload Logs", icon="📤", use_container_width=True)

try:
    res = client.get_analysis_results(dataset_id=dataset_id, uploaded_file_id=uploaded_file_id)
    kpis = res.get("kpis", {})
    eda = res.get("eda", {})
    latest_job = res.get("latest_job")
    incidents = client.list_incidents(
        dataset_id=dataset_id, uploaded_file_id=uploaded_file_id
    ).get("incidents", [])
except Exception as exc:
    st.error(f"Failed to load live dashboard metrics from FastAPI: {exc}")
    st.stop()

# Row 1: 5-Column Sparkline KPI Strip
total_events = int(kpis.get("total_log_records", 0))
anomalies = int(kpis.get("anomalies_detected", 0))
tot_inc = int(kpis.get("potential_incidents", 0))
high_risk = int(kpis.get("high_risk_findings", 0))
total_ds = int(kpis.get("total_datasets", 0))
dl_ds = int(kpis.get("downloaded_datasets", 0))

anom_rate = round((anomalies / total_events) * 100.0, 1) if total_events else 0.0
cats = (latest_job or {}).get("summary", {}).get("category_breakdown", {})
sec_hits = int(cats.get("potential_security_activity", 0))
stat_anom = int(cats.get("statistical_anomaly", 0))
normal_cnt = max(0, total_events - anomalies)
normal_pct = round((normal_cnt / total_events) * 100.0, 1) if total_events else 0.0

hourly = eda.get("hourly_activity", [])
hourly_series = [int(h["count"]) for h in hourly][-7:] or [0] * 7
sev_dist = eda.get("severity_distribution", [])
sev_series = [int(s["count"]) for s in sev_dist][-7:] or [0] * 7

render_kpi_sparkline_strip(
    [
        {
            "label": "Total Log Events",
            "value": f"{total_events:,}",
            "trend_text": f"{dl_ds}/{total_ds} sets",
            "color": "#3b82f6",
            "series": hourly_series,
        },
        {
            "label": "Anomalies Flagged",
            "value": f"{anomalies:,}",
            "trend_text": f"{anom_rate}%",
            "color": "#ef4444",
            "series": [stat_anom, sec_hits, anomalies, *hourly_series[-4:]],
        },
        {
            "label": "Security Activities",
            "value": f"{sec_hits:,}",
            "trend_text": "Rules+Context",
            "color": "#f59e0b",
            "series": sev_series,
        },
        {
            "label": "Correlated Incidents",
            "value": f"{tot_inc:,}",
            "trend_text": f"{high_risk} high+",
            "color": "#8b5cf6",
            "series": [int(i.get("risk_score", 0)) for i in incidents[:7]] or [0] * 7,
        },
        {
            "label": "Baseline Normal",
            "value": f"{normal_pct}%",
            "trend_text": f"{normal_cnt:,} ok",
            "color": "#10b981",
            "series": hourly_series,
        },
    ]
)

# Row 2: 2-Column Asymmetric Split (Signal Overview / Quick Actions + Smooth Area Chart)
row2_left, row2_right = st.columns([1.05, 1.15], gap="medium")

with row2_left:
    with st.container(border=True):
        st.markdown("##### 🎯 Source Signals & Anomaly Taxonomy")
        st.caption(f"Active Scope: **{scope_label}**")

        if cats:
            df_cat = pd.DataFrame(
                [
                    {"Category": k.replace("_", " ").title(), "Count": v}
                    for k, v in cats.items()
                ]
            )
            render_bar_chart(
                df_cat,
                x="Category",
                y="Count",
                color_col="Category",
                title="4-Tier Event Classification",
            )
        elif sev_dist:
            df_sev = pd.DataFrame(sev_dist)
            render_pie_chart(
                df_sev, names="severity", values="count", title="Severity Breakdown"
            )
        else:
            st.info("No classified records yet. Upload a log file or parse a dataset to begin.")

        if eda.get("ip_available") and eda.get("ip_activity"):
            top_ips_str = ", ".join(
                f"`{x['ip_address']}` ({x['count']})" for x in eda["ip_activity"][:4]
            )
            st.caption(f"🌐 **Top Source IPs:** {top_ips_str}")
        elif total_events > 0:
            st.caption("ℹ️ Current dataset contains no IP address fields (e.g., BGL/HDFS system logs).")

with row2_right:
    with st.container(border=True):
        st.markdown("##### 📈 Activity & Severity Timeline")
        if hourly:
            df_hr = pd.DataFrame(hourly)
            df_hr["hour_label"] = df_hr["hour"].apply(lambda h: f"{int(h):02d}:00")
            render_area_activity_chart(
                df_hr,
                x="hour_label",
                y="count",
                title=f"Hourly Event Activity ({scope_label})",
            )
        elif eda.get("daily_activity"):
            df_day = pd.DataFrame(eda["daily_activity"])
            render_area_activity_chart(
                df_day, x="date", y="count", title="Daily Event Activity"
            )
        else:
            st.info("No timestamped activity available yet for timeline plotting.")

# Row 3: 3-Column Bottom Cards (Top Event Types, Recent Alerts/Incidents, Connected Log Sources)
b1, b2, b3 = st.columns(3, gap="medium")

with b1:
    ev_items = [
        {"label": e["event_type"], "value": e["count"], "display_value": f"{e['count']:,}"}
        for e in (eda.get("event_type_distribution") or [])
    ]
    render_progress_list_card(
        "Top Event Types",
        "Explorer →",
        ev_items,
        empty_msg="No event types parsed yet.",
    )

with b2:
    render_recent_alerts_card(
        "Recent Incidents",
        f"{len(incidents)} active",
        incidents,
    )

with b3:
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
        "Analyzed Log Sources",
        "Datasets →",
        ds_items,
        empty_msg="No datasets analyzed yet.",
    )

if latest_job:
    st.caption(
        f"Latest Analysis Job: `{latest_job['job_uuid']}` • Algorithm: `{latest_job['algorithm_used']}` • "
        f"Completed: `{latest_job['completed_at']}`"
    )

"""Page 5: Incident Investigation, Timeline Visualization, Evidence & AI Guidance."""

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
    render_scatter_timeline,
    risk_badge_html,
)
from frontend.components.widgets import render_sidebar_status, select_analysis_scope

st.set_page_config(page_title="Incident Investigation", page_icon="🚨", layout="wide")
client = APIClient()
render_sidebar_status(client)
apply_soc_theme(
    "Incident Correlation & Investigation",
    "Inspect grouped event chains, correlation reasons, raw evidence, and AI triage steps",
    status_badge="Triage Queue",
    icon="🚨",
)

dataset_id, uploaded_file_id, _ = select_analysis_scope(client, "inc")

c1, c2, c3 = st.columns([2, 1, 1])
win_mins = c1.slider("Correlation Time Window (minutes)", 1, 60, 10)
min_events = c2.number_input("Min Events / Incident", min_value=2, max_value=20, value=3)
if c3.button("🔗 Run Event Correlation", type="primary"):
    try:
        with st.spinner("Correlating anomalies & security rule events..."):
            corr = client.correlate_incidents(
                {
                    "dataset_id": dataset_id,
                    "uploaded_file_id": uploaded_file_id,
                    "window_minutes": int(win_mins),
                    "min_events_per_incident": int(min_events),
                }
            )
        st.success(f"Correlation completed: {corr['incidents_created']} potential incident(s) built.")
    except Exception as exc:
        st.error(str(exc))

risk_filter = st.selectbox("Filter by Risk Level", ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"])

try:
    inc_resp = client.list_incidents(
        dataset_id=dataset_id, uploaded_file_id=uploaded_file_id, risk_level=risk_filter
    )
    incidents = inc_resp.get("incidents", [])
except Exception as exc:
    st.error(f"Could not fetch incidents: {exc}")
    st.stop()

if not incidents:
    st.info("No correlated incidents found yet. Run Anomaly Detection or Event Correlation above.")
    st.stop()

selected_label = st.selectbox(
    "Select Incident to Investigate",
    [f"{i['id']} | {i['incident_code']} ({i['risk_level']} - {i['risk_score']}) — {i['title']}" for i in incidents],
)
sel_inc_id = int(selected_label.split("|", 1)[0].strip())

detail = client.get_incident(sel_inc_id)
st.markdown(
    f"### {detail['incident_code']}: {detail['title']} &nbsp; {risk_badge_html(detail['risk_level'])}",
    unsafe_allow_html=True,
)
st.write(detail["description"])
st.info(f"**Correlation Rationale:** {detail['correlation_reason']}")

m1, m2, m3, m4 = st.columns(4)
m1.metric("Risk Score", f"{detail['risk_score']} / 100")
m2.metric("Grouped Events", detail["event_count"])
m3.metric("Primary IP", detail.get("primary_ip") or "N/A")
m4.metric("Primary User", detail.get("primary_username") or "N/A")

# Analyst review status control (human-in-the-loop)
s_col1, s_col2 = st.columns([2, 1])
new_status = s_col1.selectbox(
    "Analyst Triage Status",
    ["open_review", "investigating", "false_positive", "closed"],
    index=["open_review", "investigating", "false_positive", "closed"].index(
        detail.get("analyst_status", "open_review")
    ),
)
if s_col2.button("Save Analyst Status"):
    client.update_incident_status(sel_inc_id, new_status)
    st.success(f"Updated status to `{new_status}`.")

timeline = detail.get("timeline", [])
if timeline:
    st.subheader("Incident Timeline & Supporting Log Evidence")
    df_tl = pd.DataFrame(timeline)
    if df_tl["timestamp"].notna().any():
        render_scatter_timeline(
            df_tl.dropna(subset=["timestamp"]),
            x="timestamp",
            y="role_in_incident",
            color_col="severity",
            hover_cols=["ip_address", "username", "message"],
            title="Chronological Incident Event Timeline",
        )

    st.dataframe(
        df_tl[
            [
                "sequence_order",
                "timestamp",
                "role_in_incident",
                "grouping_signal",
                "ip_address",
                "username",
                "severity",
                "anomaly_score",
                "message",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )

st.markdown("---")
st.subheader("AI Incident Explanation & Investigation Recommendations")
if st.button("🤖 Generate / Refresh AI Explanation", type="primary"):
    with st.spinner("Analyzing correlated incident with RAG + LLM..."):
        ai_res = client.ai_explain(
            {"target_type": "incident", "incident_id": sel_inc_id, "use_rag": True}
        )
    detail["ai_explanation"] = ai_res

ai_exp = detail.get("ai_explanation")
if ai_exp:
    st.caption(f"Analysis Mode: `{ai_exp.get('mode', 'deterministic_fallback')}`")
    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown("**What Happened:**")
        st.write(ai_exp.get("what_happened"))
        st.markdown("**Why It Is Suspicious:**")
        st.write(ai_exp.get("why_suspicious"))
        st.markdown("**Confirmed Facts:**")
        for f in ai_exp.get("confirmed_facts", []):
            st.markdown(f"- {f}")
    with col_b:
        st.markdown("**Evidence Detected:**")
        st.write(ai_exp.get("evidence_detected"))
        st.markdown("**Possible Impact:**")
        st.write(ai_exp.get("possible_impact"))
        st.markdown("**Recommended Investigation Steps (Human Review):**")
        for step in ai_exp.get("analyst_investigation_steps", []):
            st.markdown(f"- {step}")
        st.markdown("**Additional Information Required:**")
        st.write(ai_exp.get("additional_information_required"))

    citations = ai_exp.get("citations", [])
    if citations:
        with st.expander("📚 Grounded RAG References"):
            for c in citations:
                st.markdown(f"- **{c.get('source_title')}** ({c.get('section')}) — {c.get('source_url')}")

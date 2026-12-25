"""Page 3: Log Explorer (Upload, Quality Reports, Multi-Facet Search, Raw & Parsed Views)."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient
from frontend.components.theme import apply_soc_theme
from frontend.components.widgets import render_sidebar_status, select_analysis_scope

st.set_page_config(page_title="Log Explorer", page_icon="🔍", layout="wide")
client = APIClient()
render_sidebar_status(client)
apply_soc_theme(
    "Log Explorer & Preprocessing",
    "Upload logs (.log, .txt, .csv, .json, archives), audit data quality, and filter normalized events",
    status_badge="Parser Registry",
    icon="🔍",
)

with st.expander("📤 Upload & Auto-Parse Custom Log File", expanded=False):
    up_file = st.file_uploader(
        "Choose log or archive file",
        type=["log", "txt", "csv", "json", "jsonl", "zip", "tar", "gz", "tgz"],
    )
    c1, c2 = st.columns(2)
    parser_choice = c1.selectbox(
        "Parser Override (optional)",
        [
            "auto",
            "openssh",
            "apache",
            "linux",
            "windows",
            "hdfs",
            "bgl",
            "hadoop",
            "spark",
            "zookeeper",
            "openstack",
            "structured_csv",
            "structured_json",
            "generic",
        ],
    )
    auto_parse = c2.checkbox("Parse immediately after upload", value=True)
    if up_file is not None and st.button("🚀 Upload & Process", type="primary"):
        try:
            with st.spinner("Uploading, validating, and normalizing..."):
                res = client.upload_log(
                    up_file.name,
                    up_file.getvalue(),
                    auto_parse=auto_parse,
                    parser_name=parser_choice,
                )
            st.success(f"Uploaded file ID `{res['uploaded_file_id']}` ({res['filename']})")
            if res.get("duplicate_of_existing_id"):
                st.warning(
                    f"Duplicate content detected: matches earlier upload ID `{res['duplicate_of_existing_id']}`."
                )
            if res.get("quality_report"):
                st.json(res["quality_report"])
        except Exception as exc:
            st.error(str(exc))

dataset_id, uploaded_file_id, _ = select_analysis_scope(client, "explorer")

# Show data quality report if an uploaded file is selected
if uploaded_file_id is not None:
    try:
        uploads = client.list_uploads().get("uploads", [])
        match = next((u for u in uploads if u["id"] == uploaded_file_id), None)
        if match and match.get("quality_report"):
            with st.expander("📋 Data Quality Audit Report", expanded=True):
                q = match["quality_report"]
                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Total Lines", q.get("total_records", 0))
                m2.metric("Parsed Records", q.get("parsed_records", 0))
                m3.metric("Failed Records", q.get("failed_records", 0))
                m4.metric("Duplicate Records", q.get("duplicate_records", 0))
                st.caption(
                    f"Detected Parser: `{q.get('detected_parser')}` | "
                    f"Timestamp Coverage: `{q.get('timestamp_coverage_pct')}%` | "
                    f"Extracted Fields: `{', '.join(q.get('extracted_fields', []))}`"
                )
    except Exception:
        pass

st.subheader("Search & Filter Normalized Logs")
f1, f2, f3, f4, f5 = st.columns(5)
search_q = f1.text_input("Keyword / Message Search")
event_type_f = f2.text_input("Event Type")
ip_f = f3.text_input("IP Address")
user_f = f4.text_input("Username")
sev_f = f5.selectbox("Severity", ["All", "INFO", "WARNING", "ERROR", "CRITICAL", "DEBUG"])

d1, d2, d3, d4 = st.columns([2, 2, 1, 1])
start_date = d1.text_input("Start Date (YYYY-MM-DD or ISO)", "")
end_date = d2.text_input("End Date (YYYY-MM-DD or ISO)", "")
only_anom = d3.checkbox("Anomalies Only", value=False)
page_num = d4.number_input("Page", min_value=1, value=1, step=1)

try:
    logs_resp = client.query_logs(
        {
            "dataset_id": dataset_id,
            "uploaded_file_id": uploaded_file_id,
            "search": search_q,
            "event_type": event_type_f,
            "ip_address": ip_f,
            "username": user_f,
            "severity": sev_f,
            "start_date": start_date or None,
            "end_date": end_date or None,
            "only_anomalies": only_anom,
            "page": int(page_num),
            "page_size": 50,
        }
    )
    records = logs_resp.get("records", [])
    st.caption(f"Total matching records: **{logs_resp.get('total', 0)}**")
    if records:
        tab_parsed, tab_raw = st.tabs(["Normalized Table", "Raw Message View"])
        with tab_parsed:
            df = pd.DataFrame(records)[
                [
                    "id",
                    "timestamp",
                    "source_dataset",
                    "ip_address",
                    "username",
                    "event_type",
                    "severity",
                    "anomaly_score",
                    "anomaly_category",
                    "message",
                ]
            ]
            st.dataframe(df, use_container_width=True, hide_index=True)
        with tab_raw:
            raw_lines = [
                f"[Line {r['raw_line_number']} | {r['source_file']}] {r['timestamp'] or ''} {r['message']}"
                for r in records
            ]
            st.code("\n".join(raw_lines), language="text")
    else:
        st.info("No log records match the current filters.")
except Exception as exc:
    st.error(f"Query failed: {exc}")

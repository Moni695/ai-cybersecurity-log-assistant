"""Page 7: ReportLab PDF and CSV Incident/Analysis Report Generator & Downloader."""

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

st.set_page_config(page_title="Reports", page_icon="📄", layout="wide")
client = APIClient()
render_sidebar_status(client)
apply_soc_theme(
    "Incident & Security Reports",
    "Generate audit-ready ReportLab PDF incident reports and CSV data exports",
    status_badge="PDF & CSV",
    icon="📄",
)

dataset_id, uploaded_file_id, _ = select_analysis_scope(client, "rep")

c1, c2, c3 = st.columns(3)
report_type = c1.selectbox(
    "Report Type",
    ["incident", "dataset_analysis", "anomaly_detection", "security_summary"],
    format_func=lambda x: x.replace("_", " ").title(),
)
export_format = c2.radio("Export Format", ["pdf", "csv"], horizontal=True)

incident_id = None
if report_type == "incident":
    try:
        incs = client.list_incidents(
            dataset_id=dataset_id, uploaded_file_id=uploaded_file_id
        ).get("incidents", [])
        if incs:
            inc_opts = ["All Incidents in Scope"] + [
                f"{i['id']} | {i['incident_code']}: {i['title']}" for i in incs
            ]
            chosen_inc = c3.selectbox("Specific Incident (Optional)", inc_opts)
            if chosen_inc != "All Incidents in Scope":
                incident_id = int(chosen_inc.split("|", 1)[0].strip())
    except Exception:
        pass

if st.button("📝 Generate Report", type="primary"):
    try:
        with st.spinner("Building report..."):
            created = client.generate_report(
                {
                    "report_type": report_type,
                    "export_format": export_format,
                    "dataset_id": dataset_id,
                    "uploaded_file_id": uploaded_file_id,
                    "incident_id": incident_id,
                }
            )
        st.success(f"Report `{created['report_id']}` generated ({created['file_size_bytes']} bytes).")
        file_bytes = client.download_report_bytes(created["report_id"])
        mime = "application/pdf" if export_format == "pdf" else "text/csv"
        st.download_button(
            label=f"⬇️ Download {created['report_id']}.{export_format}",
            data=file_bytes,
            file_name=f"{created['report_id']}.{export_format}",
            mime=mime,
        )
    except Exception as exc:
        st.error(f"Report generation failed: {exc}")

st.markdown("---")
st.subheader("Generated Report History")
try:
    reports = client.list_reports().get("reports", [])
    if reports:
        st.dataframe(pd.DataFrame(reports), use_container_width=True, hide_index=True)
        sel_rpt = st.selectbox(
            "Download Existing Report",
            [f"{r['report_id']} ({r['export_format'].upper()})" for r in reports],
        )
        rpt_id = sel_rpt.split(" ", 1)[0]
        rpt_fmt = next(r["export_format"] for r in reports if r["report_id"] == rpt_id)
        if st.button("Prepare Download"):
            data_bytes = client.download_report_bytes(rpt_id)
            st.download_button(
                label=f"⬇️ Save {rpt_id}.{rpt_fmt}",
                data=data_bytes,
                file_name=f"{rpt_id}.{rpt_fmt}",
                mime="application/pdf" if rpt_fmt == "pdf" else "text/csv",
            )
    else:
        st.info("No reports generated yet.")
except Exception as exc:
    st.error(f"Failed to list reports: {exc}")

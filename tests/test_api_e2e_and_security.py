"""End-to-end FastAPI integration tests, PDF/CSV reporting, and security negative checks."""

from app.core.security import sanitize_filename


def test_full_end_to_end_api_pipeline_upload_to_pdf(api_client):
    # 1. Health & Datasets
    h = api_client.get("/health")
    assert h.status_code == 200
    assert h.json()["database_connected"] is True

    ds = api_client.get("/datasets")
    assert ds.status_code == 200
    assert len(ds.json()["datasets"]) == 19

    # 2. Settings endpoint must NEVER expose secret values
    s_resp = api_client.get("/settings/info")
    assert s_resp.status_code == 200
    assert "OPENAI_API_KEY" not in s_resp.text

    # 3. Upload valid OpenSSH log sample (auto_parse=True)
    log_content = "\n".join(
        [
            "Dec 10 06:55:01 LabSZ sshd[24001]: Failed password for invalid user admin from 185.199.108.1 port 33001 ssh2",
            "Dec 10 06:55:05 LabSZ sshd[24001]: Failed password for invalid user admin from 185.199.108.1 port 33002 ssh2",
            "Dec 10 06:55:09 LabSZ sshd[24001]: Failed password for invalid user root from 185.199.108.1 port 33003 ssh2",
            "Dec 10 06:55:12 LabSZ sshd[24001]: Failed password for invalid user root from 185.199.108.1 port 33004 ssh2",
            "Dec 10 06:55:16 LabSZ sshd[24001]: Failed password for deploy from 185.199.108.1 port 33005 ssh2",
            "Dec 10 06:55:25 LabSZ sshd[24002]: Accepted password for deploy from 185.199.108.1 port 33006 ssh2",
            "Dec 10 06:57:00 LabSZ sshd[24003]: Accepted publickey for alice from 10.0.0.12 port 42000 ssh2",
            "Dec 10 06:58:00 LabSZ sshd[24004]: Accepted publickey for bob from 10.0.0.13 port 42001 ssh2",
        ]
    ).encode("utf-8")

    up = api_client.post(
        "/logs/upload?auto_parse=true",
        files={"file": ("ssh_test.log", log_content, "text/plain")},
    )
    assert up.status_code == 201
    up_data = up.json()
    up_id = up_data["uploaded_file_id"]
    assert up_data["quality_report"]["parsed_records"] == 8

    # 4. Query logs
    q_logs = api_client.get(f"/logs?uploaded_file_id={up_id}&ip_address=185.199.108.1")
    assert q_logs.status_code == 200
    assert q_logs.json()["total"] == 6

    # 5. Run ML + Security Analysis + Correlation
    run_res = api_client.post(
        "/analysis/run",
        json={
            "uploaded_file_id": up_id,
            "algorithm": "isolation_forest",
            "contamination": 0.1,
            "retrain": True,
            "run_correlation": True,
            "correlation_window_minutes": 10,
        },
    )
    assert run_res.status_code == 200
    assert run_res.json()["total_events_analyzed"] == 8

    # 6. Check results, anomalies & incidents
    res_check = api_client.get(f"/analysis/results?uploaded_file_id={up_id}")
    assert res_check.status_code == 200
    assert res_check.json()["kpis"]["potential_incidents"] >= 1

    anom_check = api_client.get(f"/analysis/anomalies?uploaded_file_id={up_id}")
    assert anom_check.status_code == 200

    inc_list = api_client.get(f"/incidents?uploaded_file_id={up_id}")
    assert inc_list.status_code == 200
    inc_id = inc_list.json()["incidents"][0]["id"]

    inc_detail = api_client.get(f"/incidents/{inc_id}")
    assert inc_detail.status_code == 200
    assert len(inc_detail.json()["timeline"]) >= 3

    # 7. AI Explain & Chat
    exp = api_client.post(
        "/ai/explain", json={"target_type": "incident", "incident_id": inc_id}
    )
    assert exp.status_code == 200
    assert "what_happened" in exp.json()

    chat = api_client.post(
        "/ai/chat",
        json={"question": "Which IP addresses generated the most events?", "uploaded_file_id": up_id},
    )
    assert chat.status_code == 200
    assert "185.199.108.1" in chat.json()["answer"]

    # 8. Generate & Download ReportLab PDF and CSV
    pdf_gen = api_client.post(
        "/reports/generate",
        json={"report_type": "incident", "export_format": "pdf", "uploaded_file_id": up_id, "incident_id": inc_id},
    )
    assert pdf_gen.status_code == 201
    rpt_id = pdf_gen.json()["report_id"]

    dl_pdf = api_client.get(f"/reports/download/{rpt_id}")
    assert dl_pdf.status_code == 200
    assert dl_pdf.content.startswith(b"%PDF-")

    csv_gen = api_client.post(
        "/reports/generate",
        json={"report_type": "anomaly_detection", "export_format": "csv", "uploaded_file_id": up_id},
    )
    assert csv_gen.status_code == 201
    dl_csv = api_client.get(f"/reports/download/{csv_gen.json()['report_id']}")
    assert dl_csv.status_code == 200
    assert b"anomaly_category" in dl_csv.content


def test_negative_upload_and_security_controls(api_client):
    # Disallowed extension
    r_bad_ext = api_client.post(
        "/logs/upload",
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert r_bad_ext.status_code == 400

    # Empty upload
    r_empty = api_client.post(
        "/logs/upload",
        files={"file": ("empty.log", b"", "text/plain")},
    )
    assert r_empty.status_code == 400

    # Oversized upload (> 1 MB test ceiling)
    r_big = api_client.post(
        "/logs/upload",
        files={"file": ("big.log", b"x" * (1024 * 1024 + 50), "text/plain")},
    )
    assert r_big.status_code == 413

    # Missing report returns 404
    assert api_client.get("/reports/download/RPT-DOES-NOT-EXIST").status_code == 404

    # Sanitization removes traversal
    assert sanitize_filename("../../etc/passwd") == "passwd"

"""Tests for security rule heuristics and time-window event correlation."""

from pathlib import Path

from app.ml.trainer import run_analysis_pipeline
from app.services.correlation_engine import correlate_events_into_incidents
from app.services.log_ingestion import ingest_log_file


def test_brute_force_and_success_correlation_ignores_unrelated_events(db_session, tmp_path: Path):
    ssh_log = tmp_path / "openssh_attack.log"
    lines = [
        # Attacker IP 203.0.113.50: 6 failed logins followed by 1 accepted login within 2 minutes
        "Dec 10 06:55:01 srv01 sshd[100]: Failed password for invalid user admin from 203.0.113.50 port 40001 ssh2",
        "Dec 10 06:55:10 srv01 sshd[100]: Failed password for invalid user admin from 203.0.113.50 port 40002 ssh2",
        "Dec 10 06:55:20 srv01 sshd[100]: Failed password for invalid user root from 203.0.113.50 port 40003 ssh2",
        "Dec 10 06:55:30 srv01 sshd[100]: Failed password for invalid user root from 203.0.113.50 port 40004 ssh2",
        "Dec 10 06:55:40 srv01 sshd[100]: Failed password for alice from 203.0.113.50 port 40005 ssh2",
        "Dec 10 06:55:50 srv01 sshd[100]: Failed password for alice from 203.0.113.50 port 40006 ssh2",
        "Dec 10 06:56:15 srv01 sshd[101]: Accepted password for alice from 203.0.113.50 port 40007 ssh2",
        # Unrelated legitimate IP occurring at the same time (must NOT be grouped with attacker)
        "Dec 10 06:55:25 srv01 sshd[102]: Accepted publickey for bob from 198.51.100.20 port 51000 ssh2",
        "Dec 10 06:55:45 srv01 sshd[103]: Accepted publickey for carol from 198.51.100.21 port 51001 ssh2",
    ]
    ssh_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ingest_log_file(db_session, ssh_log, source_dataset="OpenSSH")

    summary = run_analysis_pipeline(db_session, algorithm="isolation_forest", retrain=True)
    rule_ids = {f["rule_id"] for f in summary["security_findings"]}
    assert "SEC-001" in rule_ids
    assert "SEC-002" in rule_ids

    incidents = correlate_events_into_incidents(db_session, window_minutes=10, min_events_per_incident=3)
    assert len(incidents) >= 1
    attacker_inc = next((i for i in incidents if i.primary_ip == "203.0.113.50"), None)
    assert attacker_inc is not None
    assert attacker_inc.risk_level in {"HIGH", "CRITICAL"}
    assert "203.0.113.50" in attacker_inc.correlation_reason

    linked_ips = {lk.log_event.ip_address for lk in attacker_inc.events_link}
    assert "198.51.100.20" not in linked_ips
    assert "198.51.100.21" not in linked_ips

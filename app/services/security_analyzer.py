"""Evidence-based security event analysis rules paired with anomaly context."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import pandas as pd


@dataclass
class SecurityRuleConfig:
    """Configurable thresholds for security pattern detection."""

    auth_failure_threshold: int = 5
    access_denied_threshold: int = 5
    error_burst_threshold: int = 8
    connection_burst_threshold: int = 12
    window_minutes: int = 10


def _build_finding(
    rule_id: str,
    title: str,
    risk_level: str,
    confidence: float,
    evidence_df: pd.DataFrame,
    explanation: str,
) -> dict[str, Any]:
    """Build standardized security finding structure citing verified source log records."""
    sample_records = [
        {
            "log_id": int(r["id"]),
            "timestamp": r["timestamp"].isoformat() if pd.notna(r["timestamp"]) else None,
            "ip_address": r["ip_address"] if pd.notna(r["ip_address"]) else None,
            "username": r["username"] if pd.notna(r["username"]) else None,
            "event_type": r["event_type"] if pd.notna(r["event_type"]) else None,
            "message": str(r["message"])[:240],
        }
        for _, r in evidence_df.head(10).iterrows()
    ]
    return {
        "rule_id": rule_id,
        "title": title,
        "detection_method": "security_rule_engine",
        "detected_at": datetime.now(timezone.utc).isoformat(),
        "confidence_score": round(confidence, 3),
        "risk_level": risk_level,
        "evidence_count": int(len(evidence_df)),
        "evidence_log_ids": [int(x) for x in evidence_df["id"].tolist()],
        "sample_records": sample_records,
        "explanation": explanation,
    }


def analyze_security_events(
    events_df: pd.DataFrame,
    config: SecurityRuleConfig | None = None,
) -> dict[str, Any]:
    """Evaluate normalized events against defensive security rules with explicit evidence."""
    cfg = config or SecurityRuleConfig()
    if events_df.empty:
        return {"findings": [], "summary": {"total_findings": 0}}

    df = events_df.copy()
    df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
    findings: list[dict[str, Any]] = []

    auth_fail_mask = df["event_type"].isin(["auth_failure", "invalid_user"]) | df[
        "message"
    ].fillna("").str.lower().str.contains("failed password|authentication failure|invalid user")
    auth_success_mask = df["event_type"].isin(["auth_success", "session_opened"]) | df[
        "message"
    ].fillna("").str.lower().str.contains("accepted password|accepted publickey|session opened")
    denied_mask = df["event_type"].isin(["access_denied"]) | df["status"].isin(["401", "403"]) | df[
        "message"
    ].fillna("").str.lower().str.contains("permission denied|forbidden by rule|access denied")
    error_mask = df["severity"].isin(["ERROR", "CRITICAL"])

    # Rule 1 & 2: Repeated authentication failures + Failure followed by success
    auth_fails = df[auth_fail_mask]
    if not auth_fails.empty:
        group_col = "ip_address" if auth_fails["ip_address"].notna().any() else "source_file"
        for key, grp in auth_fails.groupby(group_col):
            if len(grp) >= cfg.auth_failure_threshold:
                findings.append(
                    _build_finding(
                        rule_id="SEC-001",
                        title=f"Repeated Authentication Failures from {key}",
                        risk_level="HIGH" if len(grp) >= cfg.auth_failure_threshold * 2 else "MEDIUM",
                        confidence=min(0.95, 0.55 + len(grp) * 0.03),
                        evidence_df=grp,
                        explanation=(
                            f"Observed {len(grp)} authentication failure events associated with "
                            f"{group_col}='{key}'. Requires verification for password-guessing or misconfigured client."
                        ),
                    )
                )

                # Check for subsequent success from same IP or targeted user
                if group_col == "ip_address" and pd.notna(key):
                    last_fail_ts = grp["_ts"].max()
                    succ_matches = df[auth_success_mask & (df["ip_address"] == key)]
                    if pd.notna(last_fail_ts) and not succ_matches.empty:
                        after_fails = succ_matches[
                            (succ_matches["_ts"] >= grp["_ts"].min())
                            & (succ_matches["_ts"] <= last_fail_ts + timedelta(minutes=cfg.window_minutes))
                        ]
                        if not after_fails.empty:
                            combined = pd.concat([grp, after_fails]).drop_duplicates(subset=["id"])
                            findings.append(
                                _build_finding(
                                    rule_id="SEC-002",
                                    title=f"Successful Authentication Following Repeated Failures ({key})",
                                    risk_level="CRITICAL",
                                    confidence=0.92,
                                    evidence_df=combined,
                                    explanation=(
                                        f"IP '{key}' recorded {len(grp)} failed login attempts followed by "
                                        f"{len(after_fails)} accepted login(s) within {cfg.window_minutes} minutes. "
                                        "Analyst verification is required to determine authorized access vs compromise."
                                    ),
                                )
                            )

    # Rule 3 & 9: Multi-username probing or high connection churn from single IP
    if df["ip_address"].notna().any():
        for ip, grp in df.dropna(subset=["ip_address"]).groupby("ip_address"):
            unique_users = grp["username"].dropna().nunique()
            if unique_users >= 4:
                findings.append(
                    _build_finding(
                        rule_id="SEC-003",
                        title=f"Multiple Target Usernames Probed by IP {ip}",
                        risk_level="HIGH",
                        confidence=0.84,
                        evidence_df=grp,
                        explanation=(
                            f"IP '{ip}' targeted {unique_users} distinct usernames across {len(grp)} events."
                        ),
                    )
                )
            elif len(grp) >= cfg.connection_burst_threshold and grp["event_type"].isin(["connection_closed", "ssh_event"]).sum() >= cfg.connection_burst_threshold:
                findings.append(
                    _build_finding(
                        rule_id="SEC-009",
                        title=f"Elevated Network/Connection Activity from {ip}",
                        risk_level="MEDIUM",
                        confidence=0.72,
                        evidence_df=grp,
                        explanation=(
                            f"IP '{ip}' generated {len(grp)} connection/session events in the analyzed window."
                        ),
                    )
                )

    # Rule 8: Repeated access-denied events
    denied_df = df[denied_mask]
    if len(denied_df) >= cfg.access_denied_threshold:
        group_col = "ip_address" if denied_df["ip_address"].notna().any() else "source_file"
        for key, grp in denied_df.groupby(group_col):
            if len(grp) >= cfg.access_denied_threshold:
                findings.append(
                    _build_finding(
                        rule_id="SEC-008",
                        title=f"Repeated Access-Denied Events ({key})",
                        risk_level="MEDIUM",
                        confidence=0.78,
                        evidence_df=grp,
                        explanation=(
                            f"Detected {len(grp)} access-denied / HTTP 401-403 events linked to '{key}'."
                        ),
                    )
                )

    # Rule 4 & 5: Abnormal error bursts / cascading service errors
    err_df = df[error_mask]
    if len(err_df) >= cfg.error_burst_threshold:
        for ds_or_file, grp in err_df.groupby("source_file"):
            if len(grp) >= cfg.error_burst_threshold:
                findings.append(
                    _build_finding(
                        rule_id="SEC-005",
                        title=f"High-Frequency Error Sequence in {ds_or_file}",
                        risk_level="MEDIUM",
                        confidence=0.75,
                        evidence_df=grp,
                        explanation=(
                            f"Detected {len(grp)} ERROR/CRITICAL records in '{ds_or_file}'. "
                            "May reflect service degradation, misconfiguration, or failure cascade."
                        ),
                    )
                )

    # Rule 7: Unexpected multi-host user activity
    if df["username"].notna().any() and df["hostname"].notna().any():
        for usr, grp in df.dropna(subset=["username"]).groupby("username"):
            hosts = grp["hostname"].dropna().nunique()
            if hosts >= 3:
                findings.append(
                    _build_finding(
                        rule_id="SEC-007",
                        title=f"Multi-Host Activity Detected for User '{usr}'",
                        risk_level="MEDIUM",
                        confidence=0.70,
                        evidence_df=grp,
                        explanation=(
                            f"Username '{usr}' appeared across {hosts} distinct hostnames."
                        ),
                    )
                )

    return {
        "findings": findings,
        "summary": {
            "total_findings": len(findings),
            "critical_count": sum(1 for f in findings if f["risk_level"] == "CRITICAL"),
            "high_count": sum(1 for f in findings if f["risk_level"] == "HIGH"),
            "medium_count": sum(1 for f in findings if f["risk_level"] == "MEDIUM"),
        },
    }

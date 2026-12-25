"""Multi-signal event correlation engine grouping related anomalies into explainable incidents."""

from datetime import timedelta
from typing import Any

import pandas as pd
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import Incident, IncidentEvent, LogEvent
from app.services.eda_service import load_events_dataframe
from app.services.security_analyzer import SecurityRuleConfig, analyze_security_events


def _risk_level_from_score(score: float) -> str:
    if score >= 85.0:
        return "CRITICAL"
    if score >= 65.0:
        return "HIGH"
    if score >= 40.0:
        return "MEDIUM"
    return "LOW"


def _assign_role(event_row: pd.Series) -> str:
    etype = str(event_row.get("event_type") or "").lower()
    sev = str(event_row.get("severity") or "").upper()
    if etype in {"auth_failure", "invalid_user"}:
        return "repeated_auth_failure"
    if etype in {"auth_success", "session_opened"}:
        return "subsequent_auth_success"
    if etype == "access_denied" or str(event_row.get("status") or "") in {"401", "403"}:
        return "restricted_access_attempt"
    if sev in {"ERROR", "CRITICAL"}:
        return "error_or_fault_event"
    return "corroborating_anomaly"


def correlate_events_into_incidents(
    db: Session,
    dataset_id: int | None = None,
    uploaded_file_id: int | None = None,
    window_minutes: int | None = None,
    min_events_per_incident: int = 3,
    clear_existing: bool = True,
) -> list[Incident]:
    """Correlate anomalies and security-rule events using explicit entity + time-window anchors.

    Never merges unrelated events solely because they occur near each other; requires
    shared IP address, shared username, shared hostname, or shared template anomaly cluster.
    """
    settings = get_settings()
    win_mins = window_minutes or settings.DEFAULT_CORRELATION_WINDOW_MINUTES

    if clear_existing:
        q = db.query(Incident)
        if dataset_id is not None:
            q = q.filter(Incident.dataset_id == dataset_id)
        elif uploaded_file_id is not None:
            q = q.filter(Incident.uploaded_file_id == uploaded_file_id)
        for existing in q.all():
            db.delete(existing)
        db.commit()

    df = load_events_dataframe(db, dataset_id=dataset_id, uploaded_file_id=uploaded_file_id)
    if df.empty:
        return []

    df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.sort_values(by=["_ts", "id"], kind="mergesort", na_position="last").reset_index(drop=True)

    sec_report = analyze_security_events(
        df, config=SecurityRuleConfig(window_minutes=win_mins)
    )
    sec_event_ids: set[int] = set()
    for f in sec_report["findings"]:
        sec_event_ids.update(f["evidence_log_ids"])

    # Candidate events: flagged anomalies OR security rule matches OR auth follow-ups
    candidates = df[
        (df["is_anomaly"] == True)  # noqa: E712
        | (df["id"].isin(sec_event_ids))
    ].copy()

    if candidates.empty:
        return []

    # Build deterministic correlation anchor key per candidate (never cross-entity merge)
    clusters: dict[tuple[str, str], list[pd.Series]] = {}
    for _, row in candidates.iterrows():
        if pd.notna(row["ip_address"]) and str(row["ip_address"]).strip():
            anchor = ("ip_address", str(row["ip_address"]).strip())
        elif pd.notna(row["username"]) and str(row["username"]).strip():
            anchor = ("username", str(row["username"]).strip())
        elif pd.notna(row["hostname"]) and str(row["hostname"]).strip():
            anchor = ("hostname", str(row["hostname"]).strip())
        else:
            tmpl = str(row.get("event_template") or row.get("event_type") or row["source_file"])
            anchor = ("source_template", f"{row['source_file']}::{tmpl[:80]}")
        clusters.setdefault(anchor, []).append(row)

    # Split each anchor cluster by configurable correlation time window
    created_incidents: list[Incident] = []
    inc_counter = db.query(Incident).count() + 1

    for (anchor_type, anchor_value), rows in clusters.items():
        windows: list[list[pd.Series]] = []
        current_win: list[pd.Series] = []
        for r in rows:
            if not current_win:
                current_win.append(r)
                continue
            prev_ts = current_win[-1]["_ts"]
            cur_ts = r["_ts"]
            if pd.notna(prev_ts) and pd.notna(cur_ts):
                if cur_ts - prev_ts <= timedelta(minutes=win_mins):
                    current_win.append(r)
                else:
                    windows.append(current_win)
                    current_win = [r]
            else:
                current_win.append(r)
        if current_win:
            windows.append(current_win)

        for grp_rows in windows:
            if len(grp_rows) < min_events_per_incident:
                continue
            grp_df = df.loc[[r.name for r in grp_rows]].copy()

            # Pull corroborating auth_success or restricted_access events from same IP within window
            if anchor_type == "ip_address" and grp_df["_ts"].notna().any():
                w_start = grp_df["_ts"].min()
                w_end = grp_df["_ts"].max() + timedelta(minutes=win_mins)
                extra = df[
                    (df["ip_address"] == anchor_value)
                    & (~df["id"].isin(grp_df["id"]))
                    & (df["_ts"] >= w_start)
                    & (df["_ts"] <= w_end)
                    & (df["event_type"].isin(["auth_success", "access_denied", "session_opened"]))
                ]
                if not extra.empty:
                    grp_df = (
                        pd.concat([grp_df, extra])
                        .sort_values(by=["_ts", "id"], kind="mergesort", na_position="last")
                        .drop_duplicates(subset=["id"])
                    )

            roles = [_assign_role(r) for _, r in grp_df.iterrows()]
            has_fail_then_succ = (
                "repeated_auth_failure" in roles and "subsequent_auth_success" in roles
            )
            has_sec_rule = any(int(eid) in sec_event_ids for eid in grp_df["id"].tolist())
            avg_ml_score = float(
                pd.to_numeric(grp_df["anomaly_score"], errors="coerce").fillna(0.5).mean()
            )

            risk_score = min(
                99.0,
                round(
                    30.0
                    + min(30.0, len(grp_df) * 2.5)
                    + (20.0 if has_sec_rule else 0.0)
                    + (18.0 if has_fail_then_succ else 0.0)
                    + avg_ml_score * 15.0,
                    2,
                ),
            )
            risk_level = _risk_level_from_score(risk_score)

            if has_fail_then_succ:
                title = f"Auth Failure Followed by Success ({anchor_type}={anchor_value})"
            elif has_sec_rule:
                title = f"Correlated Security Activity ({anchor_type}={anchor_value})"
            else:
                title = f"Correlated Anomaly Cluster ({anchor_type}={anchor_value})"

            correlation_reason = (
                f"Grouped {len(grp_df)} events sharing {anchor_type}='{anchor_value}' "
                f"within a {win_mins}-minute correlation window."
            )
            if has_fail_then_succ:
                correlation_reason += " Observed repeated authentication failures followed by accepted login."

            w_start_dt = (
                grp_df["_ts"].dropna().min().to_pydatetime()
                if grp_df["_ts"].notna().any()
                else None
            )
            w_end_dt = (
                grp_df["_ts"].dropna().max().to_pydatetime()
                if grp_df["_ts"].notna().any()
                else None
            )

            primary_ip = (
                anchor_value
                if anchor_type == "ip_address"
                else (
                    str(grp_df["ip_address"].dropna().iloc[0])
                    if grp_df["ip_address"].notna().any()
                    else None
                )
            )
            primary_user = (
                anchor_value
                if anchor_type == "username"
                else (
                    str(grp_df["username"].dropna().iloc[0])
                    if grp_df["username"].notna().any()
                    else None
                )
            )
            primary_host = (
                anchor_value
                if anchor_type == "hostname"
                else (
                    str(grp_df["hostname"].dropna().iloc[0])
                    if grp_df["hostname"].notna().any()
                    else None
                )
            )

            inc = Incident(
                incident_code=f"INC-{inc_counter:04d}",
                dataset_id=dataset_id,
                uploaded_file_id=uploaded_file_id,
                title=title[:250],
                description=(
                    f"{correlation_reason} Risk score={risk_score}/100 ({risk_level}). "
                    "Requires human analyst review."
                ),
                risk_level=risk_level,
                risk_score=risk_score,
                detection_method="rules+ml+correlation",
                correlation_reason=correlation_reason,
                primary_ip=primary_ip,
                primary_username=primary_user,
                primary_hostname=primary_host,
                event_count=int(len(grp_df)),
                window_start=w_start_dt,
                window_end=w_end_dt,
            )
            db.add(inc)
            db.flush()

            for seq_idx, (_, ev_row) in enumerate(grp_df.iterrows(), start=1):
                db.add(
                    IncidentEvent(
                        incident_id=inc.id,
                        log_event_id=int(ev_row["id"]),
                        sequence_order=seq_idx,
                        role_in_incident=_assign_role(ev_row),
                        grouping_signal=f"shared_{anchor_type} + {win_mins}m_window",
                    )
                )

            created_incidents.append(inc)
            inc_counter += 1

    db.commit()
    return created_incidents

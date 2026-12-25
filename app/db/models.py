"""SQLAlchemy ORM definitions for all 10 normalized tables."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.database import Base


def utc_now() -> datetime:
    """Return naive UTC datetime compatible with SQLite and MySQL."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


BIGINT_PK = BigInteger().with_variant(Integer, "sqlite")


class User(Base):
    """Optional analyst user account table."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    email: Mapped[str | None] = mapped_column(String(128), unique=True, nullable=True)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class Dataset(Base):
    """Official LogHub dataset inventory and download/processing state."""

    __tablename__ = "datasets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    source_url: Mapped[str] = mapped_column(String(512), nullable=False)
    sample_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    archive_filename: Mapped[str | None] = mapped_column(String(128), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    checksum_type: Mapped[str | None] = mapped_column(String(16), nullable=True)
    checksum_value: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_labeled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    download_status: Mapped[str] = mapped_column(
        String(32), default="not_downloaded", nullable=False
    )
    extraction_status: Mapped[str] = mapped_column(
        String(32), default="pending", nullable=False
    )
    processing_status: Mapped[str] = mapped_column(
        String(32), default="pending", nullable=False
    )
    bytes_downloaded: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    raw_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    extracted_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    processed_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    total_lines: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, onupdate=utc_now, nullable=False
    )


class UploadedFile(Base):
    """User-uploaded log files and ingestion data-quality reports."""

    __tablename__ = "uploaded_files"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_format: Mapped[str] = mapped_column(String(32), nullable=False)
    detected_parser: Mapped[str | None] = mapped_column(String(64), nullable=True)
    file_sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    parse_status: Mapped[str] = mapped_column(
        String(32), default="uploaded", nullable=False
    )
    total_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    parsed_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicate_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    quality_report_json: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True
    )
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class LogEvent(Base):
    """Normalized 14-field log records across LogHub datasets and custom uploads."""

    __tablename__ = "log_events"

    id: Mapped[int] = mapped_column(BIGINT_PK, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    dataset_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("datasets.id", ondelete="CASCADE"), nullable=True, index=True
    )
    uploaded_file_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("uploaded_files.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    timestamp: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True, index=True
    )
    source_dataset: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_file: Mapped[str] = mapped_column(String(255), nullable=False)
    raw_line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    event_type: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    event_template: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_anomaly: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False, index=True
    )
    anomaly_category: Mapped[str] = mapped_column(
        String(48), default="normal_event", nullable=False
    )
    ground_truth_label: Mapped[str | None] = mapped_column(String(32), nullable=True)
    record_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)

    __table_args__ = (
        Index("idx_log_dataset_ts", "dataset_id", "timestamp"),
        Index("idx_log_upload_ts", "uploaded_file_id", "timestamp"),
        Index("idx_log_ip_ts", "ip_address", "timestamp"),
        Index("idx_log_user_ts", "username", "timestamp"),
        Index("idx_log_anomaly_cat", "is_anomaly", "anomaly_category"),
    )


class AnalysisJob(Base):
    """Tracking table for parsing, ML, correlation, and download jobs."""

    __tablename__ = "analysis_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_uuid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    dataset_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("datasets.id", ondelete="SET NULL"), nullable=True
    )
    uploaded_file_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("uploaded_files.id", ondelete="SET NULL"), nullable=True
    )
    job_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False)
    algorithm_used: Mapped[str | None] = mapped_column(String(64), nullable=True)
    progress_pct: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    parameters_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    summary_metrics_json: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AnomalyResult(Base):
    """Per-event ML and rule-based anomaly detection outputs."""

    __tablename__ = "anomaly_results"

    id: Mapped[int] = mapped_column(BIGINT_PK, primary_key=True, autoincrement=True)
    job_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("analysis_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    log_event_id: Mapped[int] = mapped_column(
        BIGINT_PK,
        ForeignKey("log_events.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    algorithm: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    raw_score: Mapped[float] = mapped_column(Float, nullable=False)
    normalized_score: Mapped[float] = mapped_column(Float, nullable=False)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    anomaly_category: Mapped[str] = mapped_column(String(48), nullable=False)
    feature_contributions_json: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True
    )
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)

    log_event: Mapped[LogEvent] = relationship("LogEvent")


class Incident(Base):
    """Correlated potential security incidents grouped with explicit evidence."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    dataset_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("datasets.id", ondelete="SET NULL"), nullable=True
    )
    uploaded_file_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("uploaded_files.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    detection_method: Mapped[str] = mapped_column(String(64), nullable=False)
    correlation_reason: Mapped[str] = mapped_column(Text, nullable=False)
    primary_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    primary_username: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )
    primary_hostname: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    window_start: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    window_end: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    ai_explanation_json: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True
    )
    analyst_status: Mapped[str] = mapped_column(
        String(32), default="open_review", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)

    events_link: Mapped[list["IncidentEvent"]] = relationship(
        "IncidentEvent", back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentEvent(Base):
    """Junction linking correlated incidents to supporting log events."""

    __tablename__ = "incident_events"

    id: Mapped[int] = mapped_column(BIGINT_PK, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    log_event_id: Mapped[int] = mapped_column(
        BIGINT_PK,
        ForeignKey("log_events.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    sequence_order: Mapped[int] = mapped_column(Integer, nullable=False)
    role_in_incident: Mapped[str] = mapped_column(String(64), nullable=False)
    grouping_signal: Mapped[str] = mapped_column(String(128), nullable=False)

    incident: Mapped[Incident] = relationship("Incident", back_populates="events_link")
    log_event: Mapped[LogEvent] = relationship("LogEvent")


class ChatHistory(Base):
    """Persisted AI Security Assistant messages and cited RAG/DB evidence."""

    __tablename__ = "chat_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    dataset_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("datasets.id", ondelete="SET NULL"), nullable=True
    )
    uploaded_file_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("uploaded_files.id", ondelete="SET NULL"), nullable=True
    )
    incident_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    citations_json: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSON, nullable=True
    )
    evidence_refs_json: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class GeneratedReport(Base):
    """Metadata registry for generated PDF and CSV reports."""

    __tablename__ = "generated_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    report_type: Mapped[str] = mapped_column(String(32), nullable=False)
    export_format: Mapped[str] = mapped_column(String(16), nullable=False)
    dataset_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("datasets.id", ondelete="SET NULL"), nullable=True
    )
    uploaded_file_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("uploaded_files.id", ondelete="SET NULL"), nullable=True
    )
    incident_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    summary_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    generated_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)

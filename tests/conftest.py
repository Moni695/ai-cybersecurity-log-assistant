"""Shared Pytest fixtures providing isolated temporary SQLite DB and storage directories."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db.database import get_engine, get_session_factory, reset_database_engine
from app.db.init_db import init_database
from app.main import create_app
import app.services.rag_service as rag_mod


@pytest.fixture()
def isolated_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolate database, storage paths, ML models, and offline LLM/RAG modes per test."""
    db_path = tmp_path / "metadata" / "test_cyberlog.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("LLM_PROVIDER", "fallback")
    monkeypatch.setenv("VECTOR_BACKEND", "tfidf")
    monkeypatch.setenv("MAX_UPLOAD_MB", "1")
    monkeypatch.setenv("INGEST_CHUNK_SIZE", "500")

    get_settings.cache_clear()
    settings = get_settings()
    settings.DATA_DIR = tmp_path / "data"
    settings.RAW_DIR = tmp_path / "data" / "raw"
    settings.EXTRACTED_DIR = tmp_path / "data" / "extracted"
    settings.PROCESSED_DIR = tmp_path / "data" / "processed"
    settings.SAMPLES_DIR = tmp_path / "data" / "samples"
    settings.METADATA_DIR = tmp_path / "metadata"
    settings.VECTOR_STORE_DIR = tmp_path / "data" / "vector_store"
    settings.ML_MODELS_DIR = tmp_path / "ml_models"
    settings.REPORTS_DIR = tmp_path / "reports"
    settings.ensure_directories()

    rag_mod._rag_singleton = None
    reset_database_engine(settings.effective_database_url)
    init_database(seed_datasets=True)

    yield settings

    get_engine().dispose()
    get_settings.cache_clear()
    rag_mod._rag_singleton = None


@pytest.fixture()
def db_session(isolated_workspace):
    """Provide a scoped SQLAlchemy session against isolated test SQLite DB."""
    factory = get_session_factory()
    with factory() as session:
        yield session


@pytest.fixture()
def api_client(isolated_workspace):
    """Provide a FastAPI TestClient wired to the isolated workspace."""
    app = create_app()
    with TestClient(app) as client:
        yield client

"""Central application configuration loaded safely from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application settings sourced from environment variables or `.env`."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "AI Cybersecurity Log Analysis Assistant"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # Server & Networking
    API_HOST: str = "127.0.0.1"
    API_PORT: int = 8000
    API_BASE_URL: str = "http://127.0.0.1:8000"
    ALLOWED_ORIGINS: str = "http://localhost:8501,http://127.0.0.1:8501"

    # Database
    DATABASE_URL: str = ""

    # Paths (resolved relative to BASE_DIR)
    DATA_DIR: Path = Field(default=BASE_DIR / "data")
    RAW_DIR: Path = Field(default=BASE_DIR / "data" / "raw")
    EXTRACTED_DIR: Path = Field(default=BASE_DIR / "data" / "extracted")
    PROCESSED_DIR: Path = Field(default=BASE_DIR / "data" / "processed")
    SAMPLES_DIR: Path = Field(default=BASE_DIR / "data" / "samples")
    METADATA_DIR: Path = Field(default=BASE_DIR / "data" / "metadata")
    VECTOR_STORE_DIR: Path = Field(default=BASE_DIR / "data" / "vector_store")
    ML_MODELS_DIR: Path = Field(default=BASE_DIR / "ml_models")
    REPORTS_DIR: Path = Field(default=BASE_DIR / "reports")
    KNOWLEDGE_BASE_DIR: Path = Field(default=BASE_DIR / "knowledge_base")

    # Resource & Security Limits
    MAX_UPLOAD_MB: int = 100
    MAX_EXTRACT_MB: int = 2048
    INGEST_CHUNK_SIZE: int = 5000
    DEFAULT_CORRELATION_WINDOW_MINUTES: int = 10
    DEFAULT_CONTAMINATION: float = 0.05
    RATE_LIMIT_REQUESTS_PER_MINUTE: int = 120

    # LLM Provider Configuration
    LLM_PROVIDER: str = "auto"
    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o-mini"
    OPENAI_BASE_URL: str = ""
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash"
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.2"

    # RAG Configuration
    VECTOR_BACKEND: str = "chromadb"
    EMBEDDING_MODEL: str = "all-MiniLM-L6-v2"
    RAG_TOP_K: int = 4

    # Security Options
    ENABLE_AUTH: bool = False
    SECRET_KEY: str = "dev-local-placeholder-secret-change-in-env"

    @property
    def effective_database_url(self) -> str:
        """Return configured DATABASE_URL or default local SQLite path."""
        if self.DATABASE_URL and self.DATABASE_URL.strip():
            return self.DATABASE_URL.strip()
        db_path = (self.METADATA_DIR / "cyberlog.db").resolve()
        return f"sqlite:///{db_path.as_posix()}"

    @property
    def allowed_origins_list(self) -> list[str]:
        """Parse comma-separated CORS origins."""
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]

    def ensure_directories(self) -> None:
        """Create required project directories if they do not exist."""
        for directory in (
            self.DATA_DIR,
            self.RAW_DIR,
            self.RAW_DIR / "uploads",
            self.EXTRACTED_DIR,
            self.PROCESSED_DIR,
            self.SAMPLES_DIR,
            self.METADATA_DIR,
            self.VECTOR_STORE_DIR,
            self.ML_MODELS_DIR,
            self.REPORTS_DIR,
            self.KNOWLEDGE_BASE_DIR,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def active_llm_mode(self) -> str:
        """Determine active LLM mode without exposing credentials."""
        provider = self.LLM_PROVIDER.lower().strip()
        if provider == "fallback":
            return "fallback"
        if provider == "openai" and self.OPENAI_API_KEY.strip():
            return "openai"
        if provider == "gemini" and self.GEMINI_API_KEY.strip():
            return "gemini"
        if provider == "ollama":
            return "ollama"
        if provider == "auto":
            if self.OPENAI_API_KEY.strip():
                return "openai"
            if self.GEMINI_API_KEY.strip():
                return "gemini"
            return "fallback"
        return "fallback"

    def get_public_status(self) -> dict[str, Any]:
        """Return non-sensitive settings summary safe for API/UI consumption."""
        return {
            "app_name": self.APP_NAME,
            "app_version": self.APP_VERSION,
            "app_env": self.APP_ENV,
            "llm_configured_provider": self.LLM_PROVIDER,
            "llm_active_mode": self.active_llm_mode(),
            "openai_key_configured": bool(self.OPENAI_API_KEY.strip()),
            "gemini_key_configured": bool(self.GEMINI_API_KEY.strip()),
            "openai_model": self.OPENAI_MODEL,
            "gemini_model": self.GEMINI_MODEL,
            "ollama_model": self.OLLAMA_MODEL,
            "vector_backend": self.VECTOR_BACKEND,
            "embedding_model": self.EMBEDDING_MODEL,
            "max_upload_mb": self.MAX_UPLOAD_MB,
            "max_extract_mb": self.MAX_EXTRACT_MB,
            "ingest_chunk_size": self.INGEST_CHUNK_SIZE,
            "default_correlation_window_minutes": self.DEFAULT_CORRELATION_WINDOW_MINUTES,
            "default_contamination": self.DEFAULT_CONTAMINATION,
            "storage_paths": {
                "raw": str(self.RAW_DIR),
                "extracted": str(self.EXTRACTED_DIR),
                "processed": str(self.PROCESSED_DIR),
                "samples": str(self.SAMPLES_DIR),
                "metadata": str(self.METADATA_DIR),
                "models": str(self.ML_MODELS_DIR),
                "reports": str(self.REPORTS_DIR),
            },
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached singleton Settings instance and ensure workspace folders."""
    settings = Settings()
    settings.ensure_directories()
    return settings

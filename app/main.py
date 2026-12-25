"""FastAPI main application entrypoint."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import ai, analysis, datasets, health, incidents, logs, reports
from app.core.config import get_settings
from app.core.logging_config import configure_logging
from app.db.init_db import init_database


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize logging, required folders, database schema, and LogHub manifest."""
    settings = get_settings()
    configure_logging(settings.LOG_LEVEL)
    init_database(seed_datasets=True)
    yield


def create_app() -> FastAPI:
    """Create and configure the FastAPI REST application."""
    settings = get_settings()
    application = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "Defensive AI Cybersecurity Log Analysis Assistant powered by LogHub datasets, "
            "Scikit-learn anomaly detection, event correlation, RAG, and LLMs."
        ),
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["*"],
    )

    application.include_router(health.router)
    application.include_router(datasets.router)
    application.include_router(logs.router)
    application.include_router(analysis.router)
    application.include_router(incidents.router)
    application.include_router(ai.router)
    application.include_router(reports.router)

    return application


app = create_app()

"""FastAPI dependency wiring and rate limiting."""

from fastapi import HTTPException, Request

from app.core.config import get_settings
from app.core.security import InMemoryRateLimiter

_rate_limiter = InMemoryRateLimiter(
    max_requests=get_settings().RATE_LIMIT_REQUESTS_PER_MINUTE,
    window_seconds=60,
)


def enforce_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing basic per-client rate limiting."""
    client_host = request.client.host if request.client else "local"
    if not _rate_limiter.allow(client_host):
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please wait briefly before retrying.",
        )

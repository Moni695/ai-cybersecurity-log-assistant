"""Security utilities: upload validation, path traversal defense, rate limiting, and prompt sanitization."""

import re
import time
from collections import defaultdict, deque
from pathlib import Path
from threading import Lock


ALLOWED_LOG_EXTENSIONS = {
    ".log",
    ".txt",
    ".csv",
    ".json",
    ".jsonl",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
}

_SECRET_PATTERN = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|authorization|bearer)\s*([:=]|\s+)\s*(['\"]?)([A-Za-z0-9\-_\.=+/]{8,})\3"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_filename(filename: str) -> str:
    """Return a safe single-segment filename without traversal or special shell chars."""
    base = Path(filename or "uploaded.log").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    return cleaned or "uploaded.log"


def validate_upload_file(filename: str, size_bytes: int, max_upload_mb: int) -> str:
    """Validate uploaded log file name, extension, and byte ceiling.

    Returns sanitized filename if valid; raises ValueError otherwise.
    """
    safe_name = sanitize_filename(filename)
    lower_name = safe_name.lower()

    if lower_name.endswith(".tar.gz"):
        ext = ".gz"
    else:
        ext = Path(lower_name).suffix

    if ext not in ALLOWED_LOG_EXTENSIONS:
        raise ValueError(
            f"Unsupported file extension '{ext}'. Allowed: {sorted(ALLOWED_LOG_EXTENSIONS)}"
        )
    if size_bytes <= 0:
        raise ValueError("Uploaded file is empty (0 bytes).")
    max_bytes = max_upload_mb * 1024 * 1024
    if size_bytes > max_bytes:
        raise ValueError(
            f"Uploaded file ({size_bytes} bytes) exceeds limit of {max_upload_mb} MB."
        )
    return safe_name


def ensure_safe_path(base_dir: Path, target_path: Path) -> Path:
    """Verify target_path stays strictly inside base_dir (prevents path traversal / ZipSlip)."""
    resolved_base = base_dir.resolve()
    resolved_target = target_path.resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError as exc:
        raise ValueError(
            f"Unsafe path detected outside allowed directory: {target_path}"
        ) from exc
    return resolved_target


def sanitize_log_for_llm(text: str, max_len: int = 500) -> str:
    """Neutralize control chars/tags in untrusted log text before inserting into LLM prompts."""
    if not text:
        return "<untrusted_log_data></untrusted_log_data>"
    cleaned = _CONTROL_CHARS_RE.sub(" ", text)
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[truncated]"
    return f"<untrusted_log_data>{cleaned}</untrusted_log_data>"


def redact_sensitive_text(text: str) -> str:
    """Redact potential API keys, bearer tokens, or credentials from diagnostic output."""
    if not text:
        return text
    return _SECRET_PATTERN.sub(r"\1\2[REDACTED]", text)


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client identifier."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str) -> bool:
        """Record a request timestamp and return True if within rate limit."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            queue = self._hits[key]
            while queue and queue[0] < cutoff:
                queue.popleft()
            if len(queue) >= self.max_requests:
                return False
            queue.append(now)
            return True

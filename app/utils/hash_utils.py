"""Streaming file and record hashing helpers."""

import hashlib
from pathlib import Path


def compute_file_hash(file_path: Path, algorithm: str = "sha256", chunk_size: int = 65536) -> str:
    """Compute file digest using constant-memory streaming."""
    algo = algorithm.lower().strip()
    if algo not in {"sha256", "md5"}:
        raise ValueError(f"Unsupported checksum algorithm: {algorithm}")
    hasher = hashlib.new(algo)
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_bytes_sha256(data: bytes) -> str:
    """Compute SHA-256 hex digest of an in-memory bytes buffer."""
    return hashlib.sha256(data).hexdigest()


def compute_record_hash(*parts: str | None) -> str:
    """Compute stable SHA-256 fingerprint for deduplicating log entries."""
    normalized = "|".join((p or "").strip() for p in parts)
    return hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()

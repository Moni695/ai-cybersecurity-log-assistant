"""Safe archive extraction utilities with ZipSlip, symlink, and zip-bomb protections."""

import gzip
import shutil
import tarfile
import zipfile
from pathlib import Path

from app.core.security import ensure_safe_path


def safe_extract_archive(
    archive_path: Path,
    dest_dir: Path,
    max_total_bytes: int = 2 * 1024 * 1024 * 1024,
) -> list[Path]:
    """Safely extract `.zip`, `.tar`, `.tar.gz`, `.tgz`, or `.gz` archives into dest_dir.

    Validates every entry path against `dest_dir` to block ZipSlip traversal,
    rejects symlinks/hardlinks inside tar archives, and caps cumulative extracted bytes.
    """
    if not archive_path.exists():
        raise FileNotFoundError(f"Archive not found: {archive_path}")

    dest_dir.mkdir(parents=True, exist_ok=True)
    name_lower = archive_path.name.lower()
    extracted_files: list[Path] = []
    cumulative_bytes = 0

    if name_lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                target = ensure_safe_path(dest_dir, dest_dir / info.filename)
                cumulative_bytes += max(info.file_size, 0)
                if cumulative_bytes > max_total_bytes:
                    raise ValueError(
                        f"Archive uncompressed size exceeds limit ({max_total_bytes} bytes)."
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                extracted_files.append(target)
        return extracted_files

    if name_lower.endswith((".tar", ".tar.gz", ".tgz")):
        mode = "r:gz" if name_lower.endswith((".tar.gz", ".tgz")) else "r:"
        with tarfile.open(archive_path, mode) as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk():
                    raise ValueError(
                        f"Blocked unsafe symbolic/hard link in tar archive: {member.name}"
                    )
                target = ensure_safe_path(dest_dir, dest_dir / member.name)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue
                cumulative_bytes += max(member.size, 0)
                if cumulative_bytes > max_total_bytes:
                    raise ValueError(
                        f"Archive uncompressed size exceeds limit ({max_total_bytes} bytes)."
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    with src, target.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    extracted_files.append(target)
        return extracted_files

    if name_lower.endswith(".gz"):
        out_name = archive_path.stem
        target = ensure_safe_path(dest_dir, dest_dir / out_name)
        target.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(archive_path, "rb") as src, target.open("wb") as dst:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                cumulative_bytes += len(chunk)
                if cumulative_bytes > max_total_bytes:
                    raise ValueError(
                        f"Compressed .gz stream exceeds limit ({max_total_bytes} bytes)."
                    )
                dst.write(chunk)
        extracted_files.append(target)
        return extracted_files

    raise ValueError(f"Unsupported archive format: {archive_path.name}")

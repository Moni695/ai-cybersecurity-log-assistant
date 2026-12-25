"""Official LogHub dataset catalog, downloader with resume/checksums, and safe extraction."""

import json
import logging
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.database import get_session_factory
from app.db.init_db import seed_loghub_datasets
from app.db.models import AnalysisJob, Dataset
from app.utils.archive_utils import safe_extract_archive
from app.utils.hash_utils import compute_file_hash

logger = logging.getLogger(__name__)

ZENODO_API_RECORD_URL = "https://zenodo.org/api/records/8196385"

LOGHUB_LICENSE_AND_CITATIONS = {
    "repository_url": "https://github.com/logpai/loghub",
    "zenodo_doi": "https://zenodo.org/doi/10.5281/zenodo.1144100",
    "license_notice": (
        "LogHub datasets are freely available for academic and research purposes. "
        "Original dataset archives remain unmodified and preserve upstream attribution."
    ),
    "citations": [
        (
            "Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. "
            '"Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics." '
            "IEEE International Symposium on Software Reliability Engineering (ISSRE), 2023."
        ),
        (
            "Zhihan Jiang, Jinyang Liu, Junjie Huang, Yichen Li, Yintong Huo, Jiazhen Gu, "
            'Zhuangbin Chen, Jieming Zhu, Michael R. Lyu. "A Large-scale Evaluation for Log '
            'Parsing Techniques: How Far are We?" ACM SIGSOFT International Symposium on '
            "Software Testing and Analysis (ISSTA), 2024 (Loghub-2.0)."
        ),
    ],
}


def _dir_size_bytes(path: Path) -> int:
    """Compute recursive directory size in bytes."""
    if not path.exists():
        return 0
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def get_storage_summary() -> dict[str, Any]:
    """Return local storage usage across data folders and free disk capacity."""
    settings = get_settings()
    settings.ensure_directories()
    usage = shutil.disk_usage(settings.DATA_DIR)
    return {
        "raw_bytes": _dir_size_bytes(settings.RAW_DIR),
        "extracted_bytes": _dir_size_bytes(settings.EXTRACTED_DIR),
        "processed_bytes": _dir_size_bytes(settings.PROCESSED_DIR),
        "samples_bytes": _dir_size_bytes(settings.SAMPLES_DIR),
        "metadata_bytes": _dir_size_bytes(settings.METADATA_DIR),
        "disk_total_bytes": usage.total,
        "disk_used_bytes": usage.used,
        "disk_free_bytes": usage.free,
    }


def refresh_manifest_from_zenodo(db: Session, timeout: float = 15.0) -> dict[str, Any]:
    """Fetch live file sizes, download URLs, and checksums from the official Zenodo API."""
    settings = get_settings()
    seed_loghub_datasets(db)

    try:
        resp = requests.get(ZENODO_API_RECORD_URL, timeout=timeout)
        resp.raise_for_status()
        payload = resp.json()
    except Exception as exc:
        logger.warning("Could not refresh Zenodo manifest online: %s", exc)
        return {"refreshed": False, "reason": str(exc), "updated_count": 0}

    files = payload.get("files", [])
    by_filename = {f.get("key", "").lower(): f for f in files if f.get("key")}

    updated = 0
    datasets = db.query(Dataset).all()
    for ds in datasets:
        if not ds.archive_filename:
            continue
        meta = by_filename.get(ds.archive_filename.lower())
        if not meta:
            continue
        ds.size_bytes = meta.get("size") or ds.size_bytes
        checksum_raw = meta.get("checksum", "")
        if ":" in checksum_raw:
            ctype, cval = checksum_raw.split(":", 1)
            ds.checksum_type = ctype.strip().lower()
            ds.checksum_value = cval.strip().lower()
        dl_link = (meta.get("links") or {}).get("self")
        if dl_link:
            ds.source_url = dl_link
        updated += 1

    db.commit()

    manifest_path = settings.METADATA_DIR / "loghub_manifest.json"
    manifest_snapshot = {
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "source": ZENODO_API_RECORD_URL,
        "files": files,
    }
    manifest_path.write_text(json.dumps(manifest_snapshot, indent=2), encoding="utf-8")
    return {"refreshed": True, "updated_count": updated, "manifest_path": str(manifest_path)}


def _stream_download_with_resume(
    url: str,
    dest_path: Path,
    expected_size: int | None = None,
    progress_callback: Any | None = None,
    timeout: float = 30.0,
) -> int:
    """Download URL to `<dest_path>.part` supporting HTTP Range resume, then move atomically."""
    part_path = dest_path.with_name(dest_path.name + ".part")
    existing_bytes = part_path.stat().st_size if part_path.exists() else 0

    headers: dict[str, str] = {"User-Agent": "AI-Cyber-Log-Assistant/1.0"}
    if existing_bytes > 0:
        headers["Range"] = f"bytes={existing_bytes}-"

    with requests.get(url, headers=headers, stream=True, timeout=timeout) as resp:
        if resp.status_code == 416 and expected_size and existing_bytes >= expected_size:
            part_path.replace(dest_path)
            return existing_bytes

        resp.raise_for_status()
        if resp.status_code == 206:
            mode = "ab"
            total_bytes = existing_bytes + int(resp.headers.get("Content-Length") or 0)
            downloaded = existing_bytes
        else:
            mode = "wb"
            total_bytes = int(resp.headers.get("Content-Length") or expected_size or 0)
            downloaded = 0

        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with part_path.open(mode) as fh:
            for chunk in resp.iter_content(chunk_size=1024 * 64):
                if not chunk:
                    continue
                fh.write(chunk)
                downloaded += len(chunk)
                if progress_callback:
                    progress_callback(downloaded, total_bytes)

    part_path.replace(dest_path)
    return downloaded


def verify_and_extract_dataset(db: Session, dataset: Dataset) -> list[Path]:
    """Verify checksum of immutable raw archive (if available) and extract into data/extracted/."""
    settings = get_settings()
    if not dataset.raw_path:
        raise FileNotFoundError(f"Dataset '{dataset.name}' has no raw_path recorded.")

    raw_file = Path(dataset.raw_path)
    if not raw_file.exists():
        raise FileNotFoundError(f"Raw archive missing on disk: {raw_file}")

    if dataset.checksum_type and dataset.checksum_value:
        actual_hash = compute_file_hash(raw_file, algorithm=dataset.checksum_type)
        if actual_hash.lower() != dataset.checksum_value.lower():
            dataset.download_status = "failed"
            dataset.error_message = (
                f"Checksum mismatch ({dataset.checksum_type}): expected "
                f"{dataset.checksum_value}, got {actual_hash}"
            )
            db.commit()
            raise ValueError(dataset.error_message)

    name_lower = raw_file.name.lower()
    if name_lower.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".gz")):
        dataset.extraction_status = "extracting"
        db.commit()
        extract_dir = settings.EXTRACTED_DIR / dataset.name
        extracted = safe_extract_archive(
            raw_file,
            extract_dir,
            max_total_bytes=settings.MAX_EXTRACT_MB * 1024 * 1024,
        )
        dataset.extracted_path = str(extract_dir)
        dataset.extraction_status = "completed"
        db.commit()
        return extracted

    dataset.extracted_path = str(raw_file)
    dataset.extraction_status = "completed"
    db.commit()
    return [raw_file]


def download_single_dataset(
    db: Session,
    dataset_name: str,
    mode: str = "sample",
    skip_existing: bool = True,
) -> Dataset:
    """Download a single LogHub dataset (`sample` 2k log or `full` Zenodo archive)."""
    settings = get_settings()
    dataset = db.query(Dataset).filter(Dataset.name == dataset_name).first()
    if dataset is None:
        raise ValueError(f"Unknown LogHub dataset: {dataset_name}")

    if mode == "sample":
        if not dataset.sample_url:
            raise ValueError(f"Dataset '{dataset_name}' has no sample URL configured.")
        target_path = settings.SAMPLES_DIR / f"{dataset.name}_2k.log"
        if skip_existing and target_path.exists() and target_path.stat().st_size > 0:
            dataset.download_status = "completed"
            dataset.extraction_status = "completed"
            dataset.raw_path = str(target_path)
            dataset.extracted_path = str(target_path)
            dataset.bytes_downloaded = target_path.stat().st_size
            db.commit()
            return dataset

        dataset.download_status = "downloading"
        dataset.error_message = None
        db.commit()
        try:
            downloaded = _stream_download_with_resume(dataset.sample_url, target_path)
            dataset.raw_path = str(target_path)
            dataset.extracted_path = str(target_path)
            dataset.bytes_downloaded = downloaded
            dataset.download_status = "completed"
            dataset.extraction_status = "completed"
            db.commit()
        except Exception as exc:
            dataset.download_status = "failed"
            dataset.error_message = str(exc)
            db.commit()
            raise
        return dataset

    # Full official archive download
    archive_name = dataset.archive_filename or f"{dataset.name}.zip"
    raw_dest = settings.RAW_DIR / archive_name

    if skip_existing and raw_dest.exists() and raw_dest.stat().st_size > 0:
        dataset.raw_path = str(raw_dest)
        dataset.download_status = "completed"
        dataset.bytes_downloaded = raw_dest.stat().st_size
        db.commit()
        if dataset.extraction_status != "completed":
            verify_and_extract_dataset(db, dataset)
        return dataset

    # Pre-download disk space verification
    free_bytes = shutil.disk_usage(settings.RAW_DIR).free
    required_bytes = (dataset.size_bytes or 0) * 2  # archive + extracted buffer
    if required_bytes > 0 and free_bytes < required_bytes:
        msg = (
            f"Insufficient disk space for {dataset.name}: free={free_bytes} bytes, "
            f"recommended={required_bytes} bytes."
        )
        dataset.download_status = "failed"
        dataset.error_message = msg
        db.commit()
        raise RuntimeError(msg)

    dataset.download_status = "downloading"
    dataset.error_message = None
    db.commit()

    def _on_progress(downloaded_bytes: int, _total_bytes: int) -> None:
        dataset.bytes_downloaded = downloaded_bytes
        if downloaded_bytes % (5 * 1024 * 1024) < 65536:
            db.commit()

    try:
        downloaded = _stream_download_with_resume(
            dataset.source_url,
            raw_dest,
            expected_size=dataset.size_bytes,
            progress_callback=_on_progress,
        )
        dataset.raw_path = str(raw_dest)
        dataset.bytes_downloaded = downloaded
        dataset.download_status = "completed"
        db.commit()
        verify_and_extract_dataset(db, dataset)
    except Exception as exc:
        dataset.download_status = "failed"
        dataset.error_message = str(exc)
        db.commit()
        raise
    return dataset


def start_batch_download_job(
    db: Session,
    dataset_names: list[str] | None = None,
    download_all: bool = False,
    small_first: bool = True,
    skip_existing: bool = True,
    retry_failed: bool = False,
    mode: str = "sample",
) -> AnalysisJob:
    """Create and launch a background thread downloading requested LogHub datasets."""
    seed_loghub_datasets(db)
    query = db.query(Dataset)
    if retry_failed:
        query = query.filter(Dataset.download_status == "failed")
    elif not download_all and dataset_names:
        query = query.filter(Dataset.name.in_(dataset_names))

    targets = query.all()
    if small_first:
        targets.sort(key=lambda d: d.size_bytes if d.size_bytes is not None else 10**12)

    job = AnalysisJob(
        job_uuid=str(uuid.uuid4()),
        job_type="download",
        status="queued",
        progress_pct=0.0,
        parameters_json={
            "datasets": [d.name for d in targets],
            "mode": mode,
            "small_first": small_first,
            "skip_existing": skip_existing,
            "retry_failed": retry_failed,
        },
        started_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    target_names = [d.name for d in targets]

    def _worker(job_id: int, names: list[str]) -> None:
        factory = get_session_factory()
        with factory() as session:
            bg_job = session.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
            if bg_job is None:
                return
            bg_job.status = "running"
            session.commit()
            completed_items: list[str] = []
            failed_items: dict[str, str] = {}
            total = max(len(names), 1)
            for idx, name in enumerate(names, start=1):
                try:
                    download_single_dataset(
                        session, name, mode=mode, skip_existing=skip_existing
                    )
                    completed_items.append(name)
                except Exception as exc:
                    failed_items[name] = str(exc)
                bg_job.progress_pct = round((idx / total) * 100.0, 2)
                session.commit()

            bg_job.status = "completed" if not failed_items else "completed_with_errors"
            bg_job.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
            bg_job.summary_metrics_json = {
                "completed": completed_items,
                "failed": failed_items,
            }
            session.commit()

    thread = threading.Thread(
        target=_worker, args=(job.id, target_names), daemon=True
    )
    thread.start()
    return job

"""Unit tests for LogHub dataset manager, checksums, resume, and ZipSlip archive safety."""

import io
import zipfile
from pathlib import Path

import pytest

from app.db.models import Dataset
from app.services.dataset_manager import (
    download_single_dataset,
    get_storage_summary,
    verify_and_extract_dataset,
)
from app.utils.archive_utils import safe_extract_archive
from app.utils.hash_utils import compute_file_hash


def test_seed_catalog_contains_19_datasets(db_session):
    count = db_session.query(Dataset).count()
    assert count == 19
    names = {d.name for d in db_session.query(Dataset).all()}
    assert {"HDFS_v1", "BGL", "OpenSSH", "Apache", "Windows", "Proxifier"}.issubset(names)


def test_zip_slip_traversal_blocked(tmp_path: Path):
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../outside.txt", "malicious")

    dest = tmp_path / "extract"
    with pytest.raises(ValueError, match="Unsafe path detected"):
        safe_extract_archive(evil_zip, dest)
    assert not (tmp_path / "outside.txt").exists()


def test_safe_zip_extraction_and_checksum_verification(db_session, isolated_workspace):
    archive_path = isolated_workspace.RAW_DIR / "Proxifier.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Proxifier_2k.log", "[10.30 16:49:06] chrome.exe - ok\n")
    archive_path.write_bytes(buf.getvalue())

    ds = db_session.query(Dataset).filter(Dataset.name == "Proxifier").first()
    ds.raw_path = str(archive_path)
    ds.checksum_type = "sha256"
    ds.checksum_value = compute_file_hash(archive_path, "sha256")
    db_session.commit()

    extracted = verify_and_extract_dataset(db_session, ds)
    assert len(extracted) == 1
    assert extracted[0].name == "Proxifier_2k.log"
    assert ds.extraction_status == "completed"
    # Raw archive stays untouched
    assert archive_path.exists()

    # Checksum mismatch negative test
    ds.checksum_value = "0" * 64
    db_session.commit()
    with pytest.raises(ValueError, match="Checksum mismatch"):
        verify_and_extract_dataset(db_session, ds)


def test_skip_existing_sample_download(db_session, isolated_workspace):
    sample_file = isolated_workspace.SAMPLES_DIR / "OpenSSH_2k.log"
    sample_file.write_text("Dec 10 06:55:46 LabSZ sshd[1]: Accepted password for alice from 10.0.0.1 port 22 ssh2\n")

    ds = download_single_dataset(db_session, "OpenSSH", mode="sample", skip_existing=True)
    assert ds.download_status == "completed"
    assert ds.bytes_downloaded > 0
    storage = get_storage_summary()
    assert storage["samples_bytes"] > 0

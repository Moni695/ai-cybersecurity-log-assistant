"""Download lightweight official LogHub 2k sample logs for rapid local setup and testing."""

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.db.database import get_session_factory
from app.db.init_db import init_database
from app.services.dataset_manager import download_single_dataset


DEFAULT_SAMPLES = ["OpenSSH", "Apache", "Linux", "Proxifier", "BGL", "HDFS_v1"]


def main() -> None:
    parser = argparse.ArgumentParser(description="Download LogHub 2k sample datasets.")
    parser.add_argument(
        "--datasets",
        nargs="+",
        default=DEFAULT_SAMPLES,
        help="Dataset names to fetch 2k samples for.",
    )
    parser.add_argument(
        "--mode",
        choices=["sample", "full"],
        default="sample",
        help="Fetch lightweight 2k sample logs or full Zenodo archives.",
    )
    args = parser.parse_args()

    init_database(seed_datasets=True)
    factory = get_session_factory()
    with factory() as db:
        for name in args.datasets:
            try:
                ds = download_single_dataset(db, name, mode=args.mode, skip_existing=True)
                print(f"[OK] {ds.name}: {ds.download_status} -> {ds.extracted_path}")
            except Exception as exc:
                print(f"[ERROR] {name}: {exc}")


if __name__ == "__main__":
    main()

"""Train and serialize ML anomaly detection models on ingested or sample LogHub logs."""

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.core.config import get_settings
from app.db.database import get_session_factory
from app.db.init_db import init_database
from app.db.models import Dataset
from app.ml.trainer import run_analysis_pipeline
from app.services.log_ingestion import ingest_log_file


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest sample logs and train ML models.")
    parser.add_argument("--dataset", default="OpenSSH", help="Dataset name to parse & train on.")
    parser.add_argument(
        "--file",
        default="",
        help="Optional local log file path (e.g. data/samples/demo_openssh.log) for offline training.",
    )
    parser.add_argument("--max-lines", type=int, default=5000, help="Max lines to ingest.")
    parser.add_argument(
        "--algorithm",
        default="isolation_forest",
        choices=["isolation_forest", "lof", "statistical", "supervised_rf"],
    )
    args = parser.parse_args()

    settings = get_settings()
    init_database(seed_datasets=True)
    factory = get_session_factory()
    with factory() as db:
        if args.file:
            p = Path(args.file)
            if not p.exists():
                raise SystemExit(f"Local log file not found: {p}")
            quality = ingest_log_file(
                db, file_path=p, source_dataset=args.dataset, max_lines=args.max_lines
            )
            print("[OK] Quality Report:", json.dumps(quality, indent=2))
            summary = run_analysis_pipeline(db, algorithm=args.algorithm, retrain=True)
        else:
            ds = db.query(Dataset).filter(Dataset.name == args.dataset).first()
            if ds is None:
                raise SystemExit(f"Dataset '{args.dataset}' not found in catalog.")
            target = ds.extracted_path or ds.raw_path
            if not target:
                raise SystemExit(
                    f"Dataset '{args.dataset}' is not downloaded yet. Run `python scripts/download_samples.py` or pass `--file data/samples/demo_openssh.log`."
                )
            p = Path(target)
            if p.is_dir():
                files = sorted(f for f in p.rglob("*") if f.is_file())
                p = files[0]
            quality = ingest_log_file(
                db, file_path=p, source_dataset=ds.name, dataset_id=ds.id, max_lines=args.max_lines, clear_existing=True
            )
            print("[OK] Quality Report:", json.dumps(quality, indent=2))
            summary = run_analysis_pipeline(
                db, dataset_id=ds.id, algorithm=args.algorithm, retrain=True
            )
        print(f"[OK] Model artifacts saved to {settings.ML_MODELS_DIR}")
        print("[OK] Category Breakdown:", json.dumps(summary["category_breakdown"], indent=2))


if __name__ == "__main__":
    main()

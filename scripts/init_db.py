"""Initialize database tables and seed official LogHub dataset manifest."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.core.config import get_settings
from app.db.init_db import init_database


def main() -> None:
    settings = get_settings()
    init_database(seed_datasets=True)
    print(f"[OK] Database initialized at: {settings.effective_database_url}")


if __name__ == "__main__":
    main()

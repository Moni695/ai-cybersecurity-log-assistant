"""Build and verify the RAG cybersecurity knowledge index."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.services.rag_service import get_rag_service


def main() -> None:
    rag = get_rag_service()
    stats = rag.build_index(force_rebuild=True)
    print(f"[OK] RAG index built: {stats}")
    hits = rag.retrieve("What does repeated SSH authentication failure indicate?", top_k=2)
    for idx, hit in enumerate(hits, start=1):
        print(f"  Result {idx}: {hit['source_title']} (score={hit['score']})")


if __name__ == "__main__":
    main()

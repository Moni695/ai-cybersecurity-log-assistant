"""RAG Knowledge Base Service supporting ChromaDB, FAISS, and lightweight TF-IDF fallback."""

import logging
import re
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.core.config import get_settings

logger = logging.getLogger(__name__)


def _parse_knowledge_document(file_path: Path) -> tuple[dict[str, str], str]:
    """Extract header metadata (Source-Title, Source-URL, Category) and clean body text."""
    raw = file_path.read_text(encoding="utf-8", errors="replace")
    lines = raw.splitlines()
    meta = {
        "source_title": file_path.stem.replace("_", " ").title(),
        "source_url": f"local://knowledge_base/{file_path.name}",
        "category": "Cybersecurity Reference",
        "filename": file_path.name,
    }
    body_start = 0
    for idx, line in enumerate(lines[:10]):
        stripped = line.strip()
        if not stripped:
            body_start = idx + 1
            break
        if ":" in stripped and not stripped.startswith("#"):
            key, val = stripped.split(":", 1)
            k_norm = key.strip().lower().replace("-", "_")
            if k_norm in {"source_title", "source_url", "category"}:
                meta[k_norm] = val.strip()
                body_start = idx + 1
            else:
                break
        else:
            break

    body = "\n".join(lines[body_start:]).strip()
    body = re.sub(r"\n{3,}", "\n\n", body)
    return meta, body


def _chunk_text(text: str, chunk_size: int = 600, overlap: int = 100) -> list[str]:
    """Split text cleanly into overlapping character chunks preserving word boundaries."""
    if not text:
        return []
    if len(text) <= chunk_size:
        return [text]
    chunks: list[str] = []
    start = 0
    while start < len(text):
        end = min(len(text), start + chunk_size)
        if end < len(text):
            last_space = text.rfind(" ", start, end)
            if last_space > start + chunk_size // 2:
                end = last_space
        chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)
        if end >= len(text):
            break
        start = max(end - overlap, start + 1)
    return chunks


class RAGService:
    """Retrieval-Augmented Generation pipeline over curated cybersecurity documents."""

    def __init__(
        self,
        kb_dir: Path | None = None,
        vector_dir: Path | None = None,
        backend: str | None = None,
    ) -> None:
        settings = get_settings()
        self.kb_dir = kb_dir or settings.KNOWLEDGE_BASE_DIR
        self.vector_dir = vector_dir or settings.VECTOR_STORE_DIR
        self.requested_backend = (backend or settings.VECTOR_BACKEND).lower().strip()
        self.embedding_model_name = settings.EMBEDDING_MODEL

        self.chunks: list[dict[str, Any]] = []
        self.active_backend: str = "uninitialized"
        self._tfidf_vectorizer: TfidfVectorizer | None = None
        self._tfidf_matrix: Any = None
        self._embedder: Any = None
        self._chroma_collection: Any = None
        self._faiss_index: Any = None

    def load_documents(self) -> list[dict[str, Any]]:
        """Load, clean, and chunk all markdown/text files inside `knowledge_base/`."""
        self.chunks.clear()
        if not self.kb_dir.exists():
            return []

        files = sorted(
            [
                p
                for p in self.kb_dir.iterdir()
                if p.is_file() and p.suffix.lower() in {".md", ".txt"}
            ]
        )
        for fpath in files:
            meta, body = _parse_knowledge_document(fpath)
            for idx, chunk_text in enumerate(_chunk_text(body), start=1):
                section_match = re.search(r"^#{1,3}\s+(.+)$", chunk_text, re.MULTILINE)
                section = section_match.group(1).strip() if section_match else meta["category"]
                self.chunks.append(
                    {
                        "chunk_id": f"{fpath.stem}::chunk_{idx}",
                        "text": chunk_text,
                        "source_title": meta["source_title"],
                        "source_url": meta["source_url"],
                        "category": meta["category"],
                        "section": section,
                    }
                )
        return self.chunks

    def _build_tfidf_index(self) -> None:
        texts = [c["text"] for c in self.chunks]
        self._tfidf_vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
        self._tfidf_matrix = self._tfidf_vectorizer.fit_transform(texts)
        self.active_backend = "tfidf"

    def build_index(self, force_rebuild: bool = False) -> dict[str, Any]:
        """Chunk knowledge base and build persistent vector index (ChromaDB/FAISS or TF-IDF fallback)."""
        if not self.chunks or force_rebuild:
            self.load_documents()

        if not self.chunks:
            self.active_backend = "empty"
            return {"indexed_chunks": 0, "backend": "empty"}

        # Always keep TF-IDF index warm for fast fallback/hybrid retrieval
        self._build_tfidf_index()

        if self.requested_backend == "tfidf":
            return {"indexed_chunks": len(self.chunks), "backend": self.active_backend}

        try:
            from sentence_transformers import SentenceTransformer

            self._embedder = SentenceTransformer(self.embedding_model_name, device="cpu")
            texts = [c["text"] for c in self.chunks]
            embeddings = self._embedder.encode(texts, normalize_embeddings=True)

            if self.requested_backend == "faiss":
                import faiss

                dim = embeddings.shape[1]
                index = faiss.IndexFlatIP(dim)
                index.add(np.asarray(embeddings, dtype="float32"))
                self._faiss_index = index
                self.active_backend = "faiss"
            else:
                import chromadb

                self.vector_dir.mkdir(parents=True, exist_ok=True)
                client = chromadb.PersistentClient(path=str(self.vector_dir))
                collection = client.get_or_create_collection(name="cyber_knowledge_base")
                if force_rebuild or collection.count() != len(self.chunks):
                    existing_ids = collection.get().get("ids", [])
                    if existing_ids:
                        collection.delete(ids=existing_ids)
                    collection.add(
                        ids=[c["chunk_id"] for c in self.chunks],
                        documents=texts,
                        embeddings=embeddings.tolist(),
                        metadatas=[
                            {
                                "source_title": c["source_title"],
                                "source_url": c["source_url"],
                                "category": c["category"],
                                "section": c["section"],
                            }
                            for c in self.chunks
                        ],
                    )
                self._chroma_collection = collection
                self.active_backend = "chromadb"
        except Exception as exc:
            logger.warning(
                "Vector backend '%s' unavailable (%s); using local TF-IDF semantic fallback.",
                self.requested_backend,
                exc,
            )
            self.active_backend = "tfidf"

        return {"indexed_chunks": len(self.chunks), "backend": self.active_backend}

    def retrieve(self, query: str, top_k: int = 4) -> list[dict[str, Any]]:
        """Retrieve top-K relevant cybersecurity passages with verified source citations."""
        if not query or not query.strip():
            return []
        if self.active_backend == "uninitialized":
            self.build_index()
        if not self.chunks:
            return []

        k = max(1, min(top_k, len(self.chunks)))

        if self.active_backend == "chromadb" and self._chroma_collection is not None and self._embedder is not None:
            q_emb = self._embedder.encode([query], normalize_embeddings=True).tolist()
            res = self._chroma_collection.query(query_embeddings=q_emb, n_results=k)
            docs = (res.get("documents") or [[]])[0]
            metas = (res.get("metadatas") or [[]])[0]
            dists = (res.get("distances") or [[]])[0]
            ids = (res.get("ids") or [[]])[0]
            results = []
            for idx, doc_text in enumerate(docs):
                meta = metas[idx] if idx < len(metas) else {}
                score = round(max(0.0, 1.0 - float(dists[idx])), 4) if idx < len(dists) else 0.0
                results.append(
                    {
                        "chunk_id": ids[idx] if idx < len(ids) else f"chroma_{idx}",
                        "text": doc_text,
                        "source_title": meta.get("source_title", "Knowledge Base"),
                        "source_url": meta.get("source_url", ""),
                        "section": meta.get("section", ""),
                        "score": score,
                    }
                )
            return results

        if self.active_backend == "faiss" and self._faiss_index is not None and self._embedder is not None:
            q_emb = np.asarray(
                self._embedder.encode([query], normalize_embeddings=True), dtype="float32"
            )
            scores, indices = self._faiss_index.search(q_emb, k)
            results = []
            for score, idx in zip(scores[0], indices[0]):
                if idx < 0 or idx >= len(self.chunks):
                    continue
                chunk = self.chunks[idx]
                results.append({**chunk, "score": round(float(score), 4)})
            return results

        # TF-IDF cosine retrieval fallback
        if self._tfidf_vectorizer is None or self._tfidf_matrix is None:
            self._build_tfidf_index()
        q_vec = self._tfidf_vectorizer.transform([query])
        sims = cosine_similarity(q_vec, self._tfidf_matrix).flatten()
        top_indices = np.argsort(sims)[::-1][:k]
        results = []
        for idx in top_indices:
            if sims[idx] <= 0.0 and results:
                continue
            chunk = self.chunks[int(idx)]
            results.append({**chunk, "score": round(float(sims[idx]), 4)})
        return results


_rag_singleton: RAGService | None = None


def get_rag_service() -> RAGService:
    """Return cached RAGService instance."""
    global _rag_singleton
    if _rag_singleton is None:
        _rag_singleton = RAGService()
    return _rag_singleton

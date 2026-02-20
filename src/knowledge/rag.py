"""RAG engine for matching vulnerabilities with known crypto exploitations.

Index documents from knowledge/sources/ (markdown, txt) and URLs/repos.
When the agent finds a potential vulnerability via Nuclei, we search this
knowledge base to find similar past exploitations and inform the user of risk.

Uses LlamaIndex OllamaEmbedding for embeddinggemma:300m via local Ollama.
"""

import os
from pathlib import Path
from typing import Optional

from src.config import (
    KNOWLEDGE_EMBEDDINGS,
    KNOWLEDGE_SOURCES,
    OLLAMA_BASE_URL,
    OLLAMA_EMBEDDING_MODEL,
    RAG_EMBEDDING_MODEL,
    HF_TOKEN,
)

# Set HF token before sentence_transformers loads (suppresses "unauthenticated" warning)
if HF_TOKEN:
    os.environ.setdefault("HF_TOKEN", HF_TOKEN)
    os.environ.setdefault("HUGGING_FACE_HUB_TOKEN", HF_TOKEN)

# Fallback when not using Ollama
RAG_FALLBACK_MODEL = "sentence-transformers/all-MiniLM-L6-v2"


def _is_ollama_model(model_name: str) -> bool:
    """Check if the model name indicates Ollama (local) embedding."""
    return model_name.startswith("ollama/") or (
        "/" not in model_name and "embeddinggemma" in model_name.lower()
    )


def _get_ollama_embedding_model(model_name: str):
    """Get LlamaIndex OllamaEmbedding for embeddinggemma via local Ollama."""
    from llama_index.embeddings.ollama import OllamaEmbedding

    model = OLLAMA_EMBEDDING_MODEL
    if model_name.startswith("ollama/"):
        model = model_name.split("/", 1)[1]
    return OllamaEmbedding(
        model_name=model,
        base_url=OLLAMA_BASE_URL,
    )


class RAGEngine:
    """Retrieval-augmented generation for crypto exploitation knowledge."""

    def __init__(
        self,
        sources_path: Optional[Path] = None,
        embeddings_path: Optional[Path] = None,
        model_name: Optional[str] = None,
    ):
        self.sources_path = sources_path or KNOWLEDGE_SOURCES
        self.embeddings_path = embeddings_path or KNOWLEDGE_EMBEDDINGS
        self.model_name = model_name or RAG_EMBEDDING_MODEL
        self._ollama_embedding = None
        self._sentence_model = None
        self._index = None

    def _use_ollama(self) -> bool:
        return _is_ollama_model(self.model_name)

    def _get_ollama_embedding(self):
        """Lazy load LlamaIndex OllamaEmbedding (embeddinggemma:300m)."""
        if self._ollama_embedding is None:
            self._ollama_embedding = _get_ollama_embedding_model(self.model_name)
        return self._ollama_embedding

    def _get_sentence_model(self):
        """Lazy load sentence transformer. Only used when not using Ollama."""
        if self._sentence_model is None:
            from sentence_transformers import SentenceTransformer

            self._sentence_model = SentenceTransformer(RAG_FALLBACK_MODEL)
        return self._sentence_model

    def _encode(self, texts: list[str]):
        """Encode texts to embeddings; returns numpy-compatible array (n, dim)."""
        import numpy as np

        if self._use_ollama():
            ollama = self._get_ollama_embedding()
            # LlamaIndex get_text_embedding_batch returns list[list[float]]
            embs = ollama.get_text_embedding_batch(texts, show_progress=False)
            return np.array(embs, dtype="float32")
        model = self._get_sentence_model()
        return model.encode(texts)

    def _get_index(self):
        """Lazy load FAISS index."""
        if self._index is None:
            index_path = self.embeddings_path / "index.faiss"
            if index_path.exists():
                try:
                    import faiss

                    self._index = faiss.read_index(str(index_path))
                except Exception:
                    self._index = None
        return self._index

    def _load_documents(self) -> list[tuple[str, str]]:
        """Load documents from sources directory."""
        docs = []
        if not self.sources_path.exists():
            return docs
        for ext in (".md", ".txt", ".json"):
            for f in self.sources_path.rglob(f"*{ext}"):
                try:
                    text = f.read_text(encoding="utf-8", errors="ignore")
                    if text.strip():
                        docs.append((str(f.relative_to(self.sources_path)), text))
                except Exception:
                    pass
        return docs

    def index(self) -> int:
        """Index documents from sources. Returns number of chunks indexed."""
        docs = self._load_documents()
        if not docs:
            return 0
        try:
            import faiss
        except ImportError as e:
            raise ImportError("faiss-cpu required. pip install faiss-cpu") from e

        chunks = []
        for name, text in docs:
            for part in text.split("\n\n"):
                part = part.strip()
                if len(part) > 50:
                    chunks.append((name, part[:2000]))

        if not chunks:
            return 0

        texts = [c[1] for c in chunks]
        embeddings = self._encode(texts)
        if hasattr(embeddings, "shape"):
            dim = embeddings.shape[1]
        else:
            import numpy as np

            embeddings = np.array(embeddings, dtype="float32")
            dim = embeddings.shape[1]

        index = faiss.IndexFlatL2(dim)
        index.add(embeddings.astype("float32"))

        self.embeddings_path.mkdir(parents=True, exist_ok=True)
        faiss.write_index(index, str(self.embeddings_path / "index.faiss"))

        import json

        meta = [{"source": c[0], "text": c[1][:500]} for c in chunks]
        (self.embeddings_path / "chunks.json").write_text(
            json.dumps(meta, indent=2), encoding="utf-8"
        )

        self._index = index
        return len(chunks)

    def search(self, query: str, top_k: int = 5) -> list[str]:
        """Search for relevant exploitation knowledge."""
        try:
            index = self._get_index()
        except ImportError:
            return []
        if index is None:
            try:
                n = self.index()
            except ImportError:
                return []
            if n == 0:
                return []
            index = self._get_index()

        q_emb = self._encode([query])
        import numpy as np

        if not hasattr(q_emb, "astype"):
            q_emb = np.array(q_emb, dtype="float32")
        distances, indices = index.search(
            q_emb.astype("float32"), min(top_k, index.ntotal)
        )

        results = []
        meta_path = self.embeddings_path / "chunks.json"
        if not meta_path.exists():
            return results
        import json

        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        for idx in indices[0]:
            if 0 <= idx < len(meta):
                results.append(meta[idx].get("text", ""))
        return results

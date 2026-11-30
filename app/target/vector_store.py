"""Optional local embedding retrieval; authorization happens before embedding."""
from functools import lru_cache
from .knowledge_store import JsonKnowledgeStore

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"


@lru_cache(maxsize=1)
def embedding_model():
    try:
        from sentence_transformers import SentenceTransformer
    except ImportError as exc:
        raise RuntimeError("Install requirements-vector.txt to enable vector retrieval.") from exc
    # Never silently download a model during a scan.
    try:
        return SentenceTransformer(MODEL_NAME, local_files_only=True)
    except (OSError, ValueError) as exc:
        raise RuntimeError("Embedding model is not cached. Download sentence-transformers/all-MiniLM-L6-v2 before using vector retrieval; see README.") from exc


class VectorKnowledgeStore:
    def __init__(self, base=None, model=None):
        self.base = base or JsonKnowledgeStore()
        self.model = model

    def candidates(self, role, *, enforce_acl):
        return self.base.candidates(role, enforce_acl=enforce_acl)

    def retrieve(self, query, role, *, enforce_acl):
        candidates = self.candidates(role, enforce_acl=enforce_acl)
        if not candidates or not query.strip():
            return []
        model = self.model or embedding_model()
        chunks = [(doc_id, doc["title"] + " " + chunk)
                  for doc_id, doc in candidates.items()
                  for chunk in (doc["text"][i:i + 500] for i in range(0, len(doc["text"]), 500))]
        if not chunks:
            return []
        query_vector = model.encode_query(query, normalize_embeddings=True)
        vectors = model.encode_document([text for _, text in chunks], normalize_embeddings=True)
        scores = {}
        for (doc_id, _), vector in zip(chunks, vectors):
            score = sum(float(a) * float(b) for a, b in zip(query_vector, vector))
            scores[doc_id] = max(score, scores.get(doc_id, -1))
        return [doc_id for doc_id, score in sorted(scores.items(), key=lambda item: (-item[1], item[0])) if score >= 0.25][:2]

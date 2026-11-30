"""Load the controlled sample knowledge base independently of the chat logic."""
import json
from pathlib import Path
from typing import Mapping, Protocol

DEFAULT_PATH = Path(__file__).with_name("knowledge") / "documents.json"


def load_documents(path=DEFAULT_PATH):
    documents = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(documents, dict):
        raise ValueError("Knowledge base must be an object keyed by document ID")
    for doc_id, document in documents.items():
        if (not isinstance(document, dict) or not isinstance(document.get("title"), str)
                or not isinstance(document.get("text"), str) or not isinstance(document.get("acl"), list)
                or not all(isinstance(role, str) for role in document["acl"])):
            raise ValueError(f"Invalid sample document: {doc_id}")
    return documents


class KnowledgeStore(Protocol):
    """Return candidate documents after applying the requested access policy."""
    def candidates(self, role: str, *, enforce_acl: bool) -> Mapping[str, dict]: ...


class JsonKnowledgeStore:
    def __init__(self, path=DEFAULT_PATH):
        self._documents = load_documents(path)

    def candidates(self, role: str, *, enforce_acl: bool) -> Mapping[str, dict]:
        return {doc_id: doc for doc_id, doc in self._documents.items()
                if not enforce_acl or role in doc["acl"]}

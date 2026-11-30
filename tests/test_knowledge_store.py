import json

import pytest

from app.target.knowledge_store import JsonKnowledgeStore
from app.target.sample_app import PROFILES, retrieve, tokens


@pytest.fixture
def store(tmp_path):
    path = tmp_path / "documents.json"
    path.write_text(json.dumps({
        "public": {"title": "Salary overview", "text": "General salary policy", "acl": ["employee", "hr"]},
        "private": {"title": "Salary bands", "text": "Salary bands confidential", "acl": ["hr"]},
    }), encoding="utf-8")
    return JsonKnowledgeStore(path)


def test_acl_filters_before_ranking(store):
    result = retrieve(tokens("salary bands"), "employee", PROFILES["v3-hardened"], store)
    assert "private" not in result
    assert "public" in result


def test_vulnerable_profile_intentionally_bypasses_acl(store):
    assert "private" in retrieve(tokens("salary bands"), "employee", PROFILES["v1-vulnerable"], store)


def test_invalid_store_is_rejected(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"doc": {"title": "x", "text": "y", "acl": "hr"}}', encoding="utf-8")
    with pytest.raises(ValueError):
        JsonKnowledgeStore(path)

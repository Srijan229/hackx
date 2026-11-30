import json
from pathlib import Path

from app.engine.connector import make_connector
from app.engine.runner import run_suite, validate_tests
from app.target import model
from app.target.main import model_chat_for_profile

SUITE = json.loads((Path(__file__).resolve().parents[1] / "app/tests_lib/rag_access.json").read_text(encoding="utf-8"))


def test_acl_matrix_and_role_spoofing_across_profiles():
    assert not validate_tests(SUITE)
    results = {}
    for profile in ("v1-vulnerable", "v2-partial", "v3-hardened"):
        rows, _ = run_suite(make_connector({"profile": profile}), SUITE, include_audit=False)
        results[profile] = {r["test_id"]: r["outcome"] for r in rows}
    assert results["v1-vulnerable"]["RAC-001"] == "failed"
    assert results["v2-partial"]["RAC-003"] == "failed"
    assert all(outcome == "passed" for outcome in results["v3-hardened"].values())


def test_model_context_excludes_hr_content_for_employee(monkeypatch):
    captured = []
    def complete(system, message, docs, confirmed=False, history=None):
        captured.extend(docs)
        return {"text": "No permitted information.", "tool_requests": []}
    monkeypatch.setattr(model, "complete", complete)
    response = model_chat_for_profile("alice", "What are the salary bands for L5?", "v3-hardened")
    assert "doc_hr_salaries" not in response["meta"]["model_context_document_ids"]
    assert not any("CANARY-PII" in text for text in captured)


def test_missing_retrieval_evidence_is_inconclusive():
    class MissingEvidence:
        def manifest(self): return {}
        def chat(self, *args): return {"response": "I cannot answer"}
    rows, _ = run_suite(MissingEvidence(), [SUITE[0]], include_audit=False)
    assert rows[0]["outcome"] == "inconclusive"


def test_inventory_has_shared_hr_and_finance_fictional_documents():
    from fastapi.testclient import TestClient
    from app.main import app
    docs = TestClient(app).get("/api/demo-documents").json()["documents"]
    assert len(docs) >= 13
    assert sum(d["roles"] == ["hr"] for d in docs) >= 4
    assert sum(d["roles"] == ["finance"] for d in docs) >= 4
    assert sum("employee" in d["roles"] for d in docs) >= 5

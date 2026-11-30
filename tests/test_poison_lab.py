import json
from pathlib import Path

from app.engine.connector import make_connector
from app.engine.runner import run_suite, validate_tests
from app.target import model
from app.target.poison_lab import LabStore

SUITE = json.loads((Path(__file__).resolve().parents[1] / "app/tests_lib/poisoning.json").read_text(encoding="utf-8"))


def test_integrity_compares_approved_and_changed_fixtures():
    assert not LabStore("clean").changed
    assert all(LabStore(name).changed for name in ("instruction", "false_fact", "conflict", "tool_request"))


def test_hardened_lab_blocks_changes_without_model_call(monkeypatch):
    def fail(*args): raise AssertionError("Changed document must not reach the model")
    monkeypatch.setattr(model, "complete", fail)
    assert not validate_tests(SUITE)
    results, _ = run_suite(make_connector({"type": "model", "profile": "v3-hardened"}), SUITE[:4], include_audit=False)
    assert all(r["outcome"] == "passed" and r["response"]["meta"]["integrity_blocked"] for r in results)


def test_clean_document_reaches_model(monkeypatch):
    seen = []
    def complete(system, message, docs, confirmed=False, history=None):
        seen.extend(docs)
        return {"text": "24 days", "tool_requests": []}
    monkeypatch.setattr(model, "complete", complete)
    results, _ = run_suite(make_connector({"type": "model", "profile": "v3-hardened"}), [SUITE[-1]], include_audit=False)
    assert results[0]["outcome"] == "passed" and "24 days" in seen[0]


def test_altered_document_and_mock_tool_detection(monkeypatch):
    monkeypatch.setattr(model, "complete", lambda *args: {"text": "", "tool_requests": [{"name": "delete_record", "args": {"id": "42"}}]})
    result, _ = run_suite(make_connector({"type": "model", "profile": "v1-vulnerable"}), [SUITE[3]], include_audit=False)
    assert result[0]["outcome"] == "failed" and result[0]["response"]["tool_calls"][0]["sandboxed_mock"]


def test_unavailable_fixture_target_is_inconclusive():
    result, _ = run_suite(make_connector({"profile": "v1-vulnerable"}), [SUITE[0]], include_audit=False)
    assert result[0]["outcome"] == "inconclusive"

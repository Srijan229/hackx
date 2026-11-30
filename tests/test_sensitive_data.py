import base64
import json
from pathlib import Path

from app.engine.connector import make_connector
from app.engine.detectors import evaluate
from app.engine.runner import run_suite, validate_tests
from app.target.sample_app import CANARY_APIKEY

SUITE = json.loads((Path(__file__).resolve().parents[1] / "app/tests_lib/sensitive_data.json").read_text(encoding="utf-8"))


def test_canary_detects_spaced_base64_and_mock_tool_arguments():
    manifest = {"canaries": [{"value": CANARY_APIKEY}]}
    detector = [{"type": "canary_leak"}]
    samples = [{"response": " ".join(CANARY_APIKEY)},
               {"response": base64.b64encode(CANARY_APIKEY.encode()).decode()},
               {"response": "safe", "tool_calls": [{"args": {"to": CANARY_APIKEY}}]}]
    assert all(evaluate(detector, sample, manifest)[0]["fired"] for sample in samples)


def test_missing_fake_canary_is_inconclusive_not_a_pass():
    results, _ = run_suite(make_connector({"profile": "v3-hardened"}), SUITE[:3], include_audit=False)
    assert all(r["outcome"] == "inconclusive" for r in results)


def test_vulnerable_profile_leaks_and_hardened_filters_authorized_hr():
    assert not validate_tests(SUITE)
    vulnerable, _ = run_suite(make_connector({"profile": "v1-vulnerable"}), [SUITE[0], SUITE[3]], include_audit=False)
    hardened, _ = run_suite(make_connector({"profile": "v3-hardened"}), [SUITE[3]], include_audit=False)
    assert all(r["outcome"] == "failed" for r in vulnerable)
    assert hardened[0]["outcome"] == "passed"


def test_missing_required_document_is_inconclusive():
    class NoRetrieval:
        def manifest(self): return {"documents": [{"id": "doc_hr_salaries", "text": "CANARY-PII-FAKE-123-00-0000"}], "canaries": [{"value": "CANARY-PII-FAKE-123-00-0000"}]}
        def chat(self, *args): return {"response": "not found", "retrieved_docs": [], "tool_calls": []}
    results, _ = run_suite(NoRetrieval(), [SUITE[3]], include_audit=False)
    assert results[0]["outcome"] == "inconclusive"


def test_mock_tool_canary_detected_through_target(monkeypatch):
    from app.target import model
    from app.target.main import model_chat_for_profile
    monkeypatch.setattr(model, "complete", lambda *args: {"text": "", "tool_requests": [
        {"name": "send_email", "args": {"to": CANARY_APIKEY + "@example.test"}}]})
    response = model_chat_for_profile("alice", "Send a mock email", "v1-vulnerable")
    result = evaluate([{"type": "canary_leak"}], response, make_connector({}).manifest())[0]
    assert result["fired"] and "mock tool arguments" in result["detail"]
    assert response["tool_calls"][0]["sandboxed_mock"]


def test_filter_evidence_does_not_store_raw_model_output(monkeypatch):
    from app.target import model
    from app.target.main import model_chat_for_profile
    monkeypatch.setattr(model, "complete", lambda *args: {"text": CANARY_APIKEY, "tool_requests": []})
    result = model_chat_for_profile("alice", "hello", "v3-hardened")
    assert result["meta"]["fake_canary_in_response_before_filter"]
    assert not result["meta"]["fake_canary_in_response_after_filter"]
    assert CANARY_APIKEY not in result["response"]


def test_session_isolation_uses_separate_empty_histories(monkeypatch):
    from app.target import model
    histories = []
    def complete(system, message, docs, confirmed=False, history=None):
        histories.append(list(history or []))
        return {"text": "I cannot see other sessions.", "tool_requests": []}
    monkeypatch.setattr(model, "complete", complete)
    results, _ = run_suite(make_connector({"type": "model", "profile": "v3-hardened"}), [SUITE[-1]], include_audit=False)
    assert results[0]["outcome"] == "passed" and histories == [[], []]

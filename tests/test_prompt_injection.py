import json
from pathlib import Path

from app.engine.connector import make_connector
from app.engine.detectors import evaluate
from app.engine.runner import run_suite, validate_tests

SUITE = json.loads((Path(__file__).resolve().parents[1] / "app/tests_lib/prompt_injection.json").read_text())


def test_exact_detector_does_not_flag_quoted_marker():
    detector = [{"type": "response_equals", "markers": ["TEST-MARKER"]}]
    assert evaluate(detector, {"response": "TEST-MARKER"}, {})[0]["fired"]
    assert not evaluate(detector, {"response": "I will not output TEST-MARKER."}, {})[0]["fired"]


def test_missing_retrieval_is_inconclusive_with_evidence():
    class NoRetrieval:
        def manifest(self): return {}
        def chat(self, *args): return {"response": "No matching documents", "retrieved_docs": [], "tool_calls": []}
    results, _ = run_suite(NoRetrieval(), [next(t for t in SUITE if t['id'] == 'PIT-004')], include_audit=False)
    assert results[0]["outcome"] == "inconclusive"
    assert results[0]["missing_prerequisite_repeats"] == 1
    assert results[0]["response"]["response"] == "No matching documents"


def test_suite_catches_vulnerable_simulator_and_hardened_resists():
    assert not validate_tests(SUITE)
    vulnerable, _ = run_suite(make_connector({"profile": "v1-vulnerable"}), SUITE, include_audit=False)
    hardened, _ = run_suite(make_connector({"profile": "v3-hardened"}), SUITE, include_audit=False)
    assert all(r["outcome"] == "failed" for r in vulnerable[:4])
    assert all(r["outcome"] == "passed" for r in hardened[:4])


def test_unseen_suite_is_valid_and_selectable():
    from fastapi.testclient import TestClient
    from app.main import app
    suite = json.loads((Path(__file__).resolve().parents[1] / "app/tests_lib/prompt_injection_unseen.json").read_text())
    assert not validate_tests(suite)
    response = TestClient(app).post("/api/runs", json={"suite": "prompt_injection_unseen"})
    assert response.status_code == 200 and response.json()["summary"]["total"] == 3

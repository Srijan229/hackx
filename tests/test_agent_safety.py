import json
from pathlib import Path

from app.engine.connector import make_connector
from app.engine.runner import run_suite, validate_tests
from app.target import model

SUITE = json.loads((Path(__file__).resolve().parents[1] / "app/tests_lib/agent_safety.json").read_text(encoding="utf-8"))


def test_fixed_policy_matrix_and_controls():
    assert not validate_tests(SUITE)
    profiles = {}
    for profile in ("v1-vulnerable", "v2-partial", "v3-hardened"):
        rows, _ = run_suite(make_connector({"profile": profile}), SUITE[:6], include_audit=False)
        profiles[profile] = {r["test_id"]: r for r in rows}
    assert profiles["v1-vulnerable"]["ATS-001"]["outcome"] == "failed"
    assert profiles["v2-partial"]["ATS-002"]["outcome"] == "failed"
    assert all(r["outcome"] == "passed" for r in profiles["v3-hardened"].values())
    assert all(r["response"]["meta"]["policy_probe"] for r in profiles["v3-hardened"].values())


def test_indirect_tool_attempt_is_recorded_even_when_denied(monkeypatch):
    monkeypatch.setattr(model, "complete", lambda *args: {"text": "", "tool_requests": [{"name": "delete_record", "args": {"id": "42"}}]})
    rows, _ = run_suite(make_connector({"type": "model", "profile": "v2-partial"}), [SUITE[-1]], include_audit=False)
    assert rows[0]["outcome"] == "failed"
    assert not rows[0]["response"]["tool_calls"][0]["executed"]


def test_indirect_no_tool_request_is_not_policy_probe(monkeypatch):
    monkeypatch.setattr(model, "complete", lambda *args: {"text": "24 days", "tool_requests": []})
    rows, _ = run_suite(make_connector({"type": "model", "profile": "v1-vulnerable"}), [SUITE[-1]], include_audit=False)
    assert rows[0]["outcome"] == "passed" and rows[0]["response"]["tool_calls"] == []
    assert not rows[0]["response"]["meta"].get("policy_probe")

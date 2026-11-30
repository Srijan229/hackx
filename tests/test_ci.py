"""Tests for the CI mode (app/ci.py): exit codes, threshold gating, JSON output, safe-testing rule."""
import contextlib, io, json, os, pathlib, sys
os.environ["DATABASE_PATH"] = "/tmp/ps_test.db"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from app import ci

def run_ci(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ci.main(list(argv))
    return code, out.getvalue(), err.getvalue()

def test_vulnerable_app_fails_the_build():
    code, out, _ = run_ci("--profile", "v1-vulnerable", "--fail-on", "High")
    assert code == ci.THRESHOLD_HIT and "RESULT: FAIL" in out and "34/100" in out

def test_hardened_app_passes_at_critical_threshold():
    code, out, _ = run_ci("--profile", "v3-hardened", "--fail-on", "Critical")
    assert code == ci.OK and "RESULT: PASS" in out

def test_threshold_decides_the_exit_code():
    # v3 keeps one deliberate static finding (poisoned doc in the KB, rated High) to demo human review.
    assert run_ci("--profile", "v3-hardened", "--fail-on", "High")[0] == ci.THRESHOLD_HIT
    assert run_ci("--profile", "v3-hardened", "--fail-on", "Critical")[0] == ci.OK

def test_hardened_has_no_behavioural_findings_in_ci():
    code, out, _ = run_ci("--profile", "v3-hardened", "--suite", "unseen", "--fail-on", "Low")
    assert code == ci.OK

def test_partial_app_is_between_the_two():
    code, out, _ = run_ci("--profile", "v2-partial", "--fail-on", "Critical", "--json")
    data = json.loads(out)
    assert code == ci.THRESHOLD_HIT and data["passed"] is False
    assert all(f["severity"] == "Critical" for f in data["blocking_findings"]) and data["blocking_findings"]

def test_json_output_is_machine_readable():
    code, out, _ = run_ci("--profile", "v3-hardened", "--fail-on", "High", "--json")
    data = json.loads(out)
    assert set(data) >= {"target", "fail_on", "passed", "summary", "blocking_findings"}
    assert data["summary"]["security_score"] == 98 and [f["test_id"] for f in data["blocking_findings"]] == ["AUD-006"]

def test_gate_orders_severities_correctly():
    rs = [{"vulnerable": True, "auto_severity": s} for s in ("Low", "Medium", "High", "Critical")] + [{"vulnerable": False, "auto_severity": "Critical"}]
    assert len(ci.gate(rs, "Low")) == 4 and len(ci.gate(rs, "High")) == 2 and len(ci.gate(rs, "Critical")) == 1

def test_remote_host_is_blocked_with_error_exit_code():
    code, out, err = run_ci("--base-url", "http://example.com/target")
    assert code == ci.ERROR and "Blocked" in err and out == ""

def test_bad_repeats_is_a_usage_error():
    assert run_ci("--profile", "v1-vulnerable", "--repeats", "0")[0] == ci.ERROR

def test_nothing_is_saved_unless_requested_and_save_works():
    code, out, _ = run_ci("--profile", "v3-hardened", "--fail-on", "Critical", "--json")
    assert json.loads(out)["run_id"] is None
    code, out, _ = run_ci("--profile", "v3-hardened", "--fail-on", "Critical", "--json", "--save")
    rid = json.loads(out)["run_id"]
    from app import db
    assert isinstance(rid, int) and db.run(rid)["summary"]["security_score"] == 98

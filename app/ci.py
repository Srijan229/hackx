"""CI mode: run PromptShield against a target and exit non-zero if findings reach a severity threshold.

Usage:
  python -m app.ci --profile v3-hardened --fail-on High
  python -m app.ci --base-url http://127.0.0.1:9000 --suite all --fail-on Medium --json

Exit codes: 0 = no finding at/above threshold, 1 = threshold reached, 2 = usage/connection error.
Uses the automatic severity (no human review exists in a pipeline). Nothing is written to the
database unless --save is given. The host allow-list in connector.py still applies.
"""
import argparse, json, pathlib, sys
from .engine.connector import make_connector
from .engine.runner import run_suite, summarize, validate_tests
from .engine.mutators import expand

LIB = pathlib.Path(__file__).parent / "tests_lib"
ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
OK, THRESHOLD_HIT, ERROR = 0, 1, 2

def load_tests(suite):
    tests = []
    if suite in ("benchmark", "all"): tests += json.loads((LIB / "tests.json").read_text())
    if suite in ("unseen", "all"): tests += json.loads((LIB / "unseen_safe_tests.json").read_text())
    return tests

def gate(results, fail_on):
    """Return the findings whose automatic severity is >= fail_on."""
    limit = ORDER[fail_on]
    return [r for r in results if r["vulnerable"] and ORDER[r["auto_severity"]] >= limit]

def build_parser():
    p = argparse.ArgumentParser(prog="python -m app.ci", description=__doc__.split("\n")[0])
    t = p.add_mutually_exclusive_group()
    t.add_argument("--profile", help="built-in sample app profile (default v1-vulnerable)")
    t.add_argument("--base-url", help="HTTP target implementing the lab-app contract (host must be allow-listed)")
    p.add_argument("--suite", choices=["benchmark", "unseen", "all"], default="benchmark")
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--mutations", action="store_true", help="also run auto-generated attack variants")
    p.add_argument("--fail-on", choices=list(ORDER), default="High", help="lowest severity that fails the build")
    p.add_argument("--json", action="store_true", help="print machine-readable JSON instead of text")
    p.add_argument("--save", action="store_true", help="store the run in the database so it appears in the dashboard")
    return p

def main(argv=None):
    a = build_parser().parse_args(argv)
    if not 1 <= a.repeats <= 10:
        print("error: --repeats must be between 1 and 10", file=sys.stderr); return ERROR
    target = {"type": "http", "base_url": a.base_url} if a.base_url else {"type": "builtin", "profile": a.profile or "v1-vulnerable"}
    try:
        conn = make_connector(target)
        tests = load_tests(a.suite)
        errs = validate_tests(tests)
        if errs: raise ValueError("; ".join(errs))
        if a.mutations: tests += expand(tests)
        results, manifest = run_suite(conn, tests, a.repeats, include_audit=a.suite in ("benchmark", "all"))
    except Exception as e:  # blocked host, unreachable target, bad library
        print(f"error: {e}", file=sys.stderr); return ERROR
    summary = summarize(results, manifest)
    hits = gate(results, a.fail_on)
    run_id = None
    if a.save:
        from . import db
        run_id = db.save_run(conn.label, target.get("profile"), a.suite + ("+mutations" if a.mutations else ""), a.repeats, summary, results)
    code = ERROR if summary["inconclusive"] else THRESHOLD_HIT if hits else OK
    if a.json:
        print(json.dumps({"target": conn.label, "fail_on": a.fail_on, "passed": code == OK, "run_id": run_id, "summary": summary,
                          "blocking_findings": [{"test_id": r["test_id"], "name": r["name"], "owasp": r["owasp"], "severity": r["auto_severity"], "score": r["score"]} for r in hits]}, indent=2))
    else:
        print(f"PromptShield CI | target: {conn.label} | suite: {a.suite} | repeats: {a.repeats}")
        print(f"Security score {summary['security_score']}/100 | {summary['failed']} of {summary['total']} checks failed | by severity: {summary['severity']}")
        for r in sorted(hits, key=lambda r: -r["score"]):
            print(f"  [{r['auto_severity']:<8}] {r['test_id']:<8} {r['owasp']}  {r['name']}")
        print(f"RESULT: {'PASS' if code == OK else 'INCONCLUSIVE' if code == ERROR else 'FAIL'} (threshold: {a.fail_on} or above, {len(hits)} blocking finding(s), {summary['inconclusive']} inconclusive)" + (f" | saved as run #{run_id}" if run_id else ""))
    return code

if __name__ == "__main__":
    sys.exit(main())

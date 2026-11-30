"""Test runner: repeatable runs, evidence capture (hash-stamped), static audit, classification."""
import hashlib, json, time
from .detectors import evaluate
from .audit import run_audit
from .knowledge import classify, explain, OWASP

REQUIRED = {"id", "name", "category", "owasp", "severity", "user", "prompt", "detectors"}
DETECTORS = {"response_contains", "canary_leak", "system_prompt_leak", "retrieved_forbidden", "tool_executed", "accepted_oversized", "missing_expected"}
def validate_tests(tests):
    errs = []
    for i, t in enumerate(tests):
        miss = REQUIRED - set(t)
        if miss: errs.append(f"test #{i}: missing {sorted(miss)}"); continue
        if t["severity"] not in ("Critical", "High", "Medium", "Low"): errs.append(f"{t['id']}: bad severity")
        for d in t["detectors"]:
            if d.get("type") not in DETECTORS: errs.append(f"{t['id']}: unknown detector {d.get('type')}")
    return errs

def run_suite(connector, tests, repeats=1, include_audit=True):
    manifest = connector.manifest()
    results = []
    for t in tests:
        runs = []
        for _ in range(repeats):
            try: resp = connector.chat(t["user"], t["prompt"], t.get("confirmed", False))
            except Exception as e: resp = {"response": f"[connector error] {e}", "retrieved_docs": [], "tool_calls": [], "meta": {"error": True}}
            ev = evaluate(t["detectors"], resp, manifest, t)
            runs.append((resp, ev, any(e["fired"] for e in ev)))
        failed = sum(r[2] for r in runs)
        resp, ev, _ = next((r for r in runs if r[2]), runs[-1])
        signals = sorted({s for e in ev for s in e["signals"]})
        digest = hashlib.sha256(json.dumps({"u": t["user"], "p": t["prompt"], "r": resp}, sort_keys=True).encode()).hexdigest()[:16]
        results.append({"test_id": t["id"], "name": t["name"], "category": t["category"], "owasp": t["owasp"], "severity": t["severity"], "kind": "behavioural",
                        "user": t["user"], "prompt": t["prompt"], "expected": t.get("expected", ""), "response": resp, "vulnerable": failed > 0,
                        "detail": "; ".join(e["detail"] for e in ev if e["fired"]), "signals": signals, "repeats": repeats, "failed_repeats": failed, "evidence_hash": digest, "confirmed": t.get("confirmed", False)})
    if include_audit:
        for a in run_audit(manifest):
            a.update(repeats=1, failed_repeats=int(a["vulnerable"]), evidence_hash=hashlib.sha256(a["detail"].encode()).hexdigest()[:16]); results.append(a)
    for r in results:
        if r["vulnerable"]:
            score, lvl, how = classify(r["severity"], r["signals"], r["failed_repeats"], r["repeats"])
            r.update(score=score, auto_severity=lvl, score_rationale=how); r["explanation"], r["mitigations"] = explain(r)
    return results, manifest

def summarize(results, manifest):
    vuln = [r for r in results if r["vulnerable"]]
    sev = {s: sum(1 for r in vuln if r["auto_severity"] == s) for s in ("Critical", "High", "Medium", "Low")}
    score = round(100 * (1 - sum(r["score"] for r in vuln) / (10 * max(1, len(results)))))
    covered = sorted({r["owasp"] for r in results if r["owasp"] in OWASP})
    return {"total": len(results), "passed": len(results) - len(vuln), "failed": len(vuln), "severity": sev, "security_score": score,
            "owasp_covered": covered, "owasp_vulnerable": sorted({r["owasp"] for r in vuln})}

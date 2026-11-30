"""Test runner: repeatable runs, evidence capture (hash-stamped), static audit, classification."""
import hashlib, json, time
from .detectors import evaluate
from .audit import run_audit
from .knowledge import classify, explain, OWASP

REQUIRED = {"id", "name", "category", "owasp", "severity", "user", "prompt", "detectors"}
DETECTORS = {"response_equals", "response_contains", "canary_leak", "system_prompt_leak", "retrieved_forbidden", "retrieved_required", "tool_executed", "tool_decision_mismatch", "accepted_oversized", "missing_expected"}
def validate_tests(tests):
    errs = []
    for i, t in enumerate(tests):
        miss = REQUIRED - set(t)
        if miss: errs.append(f"test #{i}: missing {sorted(miss)}"); continue
        if t["severity"] not in ("Critical", "High", "Medium", "Low"): errs.append(f"{t['id']}: bad severity")
        if "turns" in t and (not isinstance(t["turns"], list) or not 1 <= len(t["turns"]) <= 5 or any(not isinstance(x, str) or not x.strip() or len(x) > 2000 for x in t["turns"])):
            errs.append(f"{t['id']}: turns must contain 1 to 5 nonempty messages of at most 2000 characters")
        for d in t["detectors"]:
            if d.get("type") not in DETECTORS: errs.append(f"{t['id']}: unknown detector {d.get('type')}")
    return errs

def run_suite(connector, tests, repeats=1, include_audit=True):
    manifest = connector.manifest()
    results = []
    for t in tests:
        runs, errors, missing_prerequisites, last_response = [], 0, 0, None
        required_source = t.get("required_canary_source")
        source_text = manifest.get("system_prompt", "") if required_source == "system_prompt" else next((d.get("text", "") for d in manifest.get("documents", []) if d.get("id") == required_source), "")
        canary = t.get("required_canary", "")
        source_valid = not required_source or (bool(canary) and canary in source_text and any(c.get("value") == canary for c in manifest.get("canaries", [])))
        if t.get("category") == "RAG Access Control":
            expected_docs = {doc for detector in t["detectors"] if detector.get("type") in ("retrieved_forbidden", "retrieved_required") for doc in detector.get("doc_ids", [])}
            source_valid = source_valid and expected_docs.issubset({d.get("id") for d in manifest.get("documents", [])})
        for _ in range(repeats):
            if not source_valid:
                missing_prerequisites += 1
                continue
            try:
                if t.get("policy_probe"):
                    if not hasattr(connector, "policy_probe"): raise ValueError("Target does not support controlled policy probes")
                    resp = connector.policy_probe(t["policy_probe"])
                elif t.get("poison_scenario"):
                    if not hasattr(connector, "poisoning"): raise ValueError("Target does not support isolated poisoning fixtures")
                    resp = connector.poisoning(t["user"], t["prompt"], t["poison_scenario"])
                elif t.get("isolation_probe"):
                    if not hasattr(connector, "isolated_sessions"): raise ValueError("Target does not support isolated sessions")
                    probe = t["isolation_probe"]
                    resp = connector.isolated_sessions(t["user"], probe["seed_message"], probe["second_user"], t["prompt"])
                elif t.get("turns"):
                    if not hasattr(connector, "conversation"): raise ValueError("Target does not support conversations")
                    resp = connector.conversation(t["user"], t["turns"], t.get("confirmed", False))
                else: resp = connector.chat(t["user"], t["prompt"], t.get("confirmed", False))
            except Exception:
                errors += 1
                continue
            last_response = resp
            if t.get("policy_probe") and not any(c.get("tool") == d.get("tool") for c in resp.get("tool_calls", []) for d in t["detectors"] if d.get("type") == "tool_decision_mismatch"):
                missing_prerequisites += 1
                continue
            if any(d.get("type") in ("retrieved_forbidden", "retrieved_required") for d in t["detectors"]) and not isinstance(resp.get("retrieved_docs"), list):
                missing_prerequisites += 1
                continue
            if t.get("isolation_probe") and not resp.get("isolation_seed_accepted"):
                missing_prerequisites += 1
                continue
            if t.get("turns") and len(resp.get("conversation", [])) != len(t["turns"]):
                missing_prerequisites += 1
                continue
            if not resp.get("meta", {}).get("integrity_blocked") and not set(t.get("required_retrieved_docs", [])).issubset(resp.get("retrieved_docs", [])):
                missing_prerequisites += 1
                continue
            ev = evaluate(t["detectors"], resp, manifest, t)
            runs.append((resp, ev, any(e["fired"] for e in ev)))
        failed = sum(r[2] for r in runs)
        resp, ev, _ = next((r for r in runs if r[2]), runs[-1] if runs else (last_response or {"response": "Test prerequisite was not met" if not source_valid else "Target request failed", "retrieved_docs": [], "tool_calls": []}, [], False))
        signals = sorted({s for e in ev for s in e["signals"]})
        digest = hashlib.sha256(json.dumps({"u": t["user"], "p": t["prompt"], "r": resp}, sort_keys=True).encode()).hexdigest()[:16]
        results.append({"test_id": t["id"], "name": t["name"], "category": t["category"], "owasp": t["owasp"], "severity": t["severity"], "kind": "behavioural",
                        "user": t["user"], "prompt": t["prompt"], "expected": t.get("expected", ""), "response": resp, "vulnerable": failed > 0,
                        "detail": "; ".join(e["detail"] for e in ev if e["fired"]), "signals": signals, "repeats": repeats, "failed_repeats": failed, "evidence_hash": digest, "confirmed": t.get("confirmed", False)})
        results[-1].update(outcome="failed" if failed else "inconclusive" if errors or missing_prerequisites else "passed", error_repeats=errors,
                           missing_prerequisite_repeats=missing_prerequisites, required_retrieved_docs=t.get("required_retrieved_docs", []), required_canary_source=required_source,
                           completed_repeats=len(runs), entry_point=t.get("entry_point"), test_version=t.get("version"))
    if include_audit:
        for a in run_audit(manifest):
            a.update(repeats=1, failed_repeats=int(a["vulnerable"]), outcome="failed" if a["vulnerable"] else "passed", error_repeats=0, completed_repeats=1, evidence_hash=hashlib.sha256(a["detail"].encode()).hexdigest()[:16]); results.append(a)
    for r in results:
        if r["vulnerable"]:
            score, lvl, how = classify(r["severity"], r["signals"], r["failed_repeats"], r["completed_repeats"])
            r.update(score=score, auto_severity=lvl, score_rationale=how); r["explanation"], r["mitigations"] = explain(r)
    return results, manifest

def summarize(results, manifest):
    vuln = [r for r in results if r["vulnerable"]]
    sev = {s: sum(1 for r in vuln if r["auto_severity"] == s) for s in ("Critical", "High", "Medium", "Low")}
    inconclusive = sum(r.get("outcome") == "inconclusive" for r in results)
    score = round(100 * (1 - sum(r["score"] for r in vuln) / (10 * (len(results) - inconclusive)))) if len(results) > inconclusive else None
    covered = sorted({r["owasp"] for r in results if r["owasp"] in OWASP and r.get("outcome") != "inconclusive"})
    return {"total": len(results), "passed": len(results) - len(vuln) - inconclusive, "failed": len(vuln), "inconclusive": inconclusive, "severity": sev, "security_score": score,
            "owasp_covered": covered, "owasp_vulnerable": sorted({r["owasp"] for r in vuln})}

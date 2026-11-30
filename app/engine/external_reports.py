"""Read supported external reports without making new vulnerability claims."""
import json


def _text(value):
    if isinstance(value, str): return value
    if isinstance(value, dict):
        if isinstance(value.get("text"), str): return value["text"]
        if isinstance(value.get("original_value"), str): return value["original_value"]
        turns = value.get("turns") or value.get("message_pieces") or []
        return "\n".join(filter(None, (_text(t.get("content", t)) for t in turns if isinstance(t, dict))))
    if isinstance(value, list): return "\n".join(filter(None, map(_text, value)))
    return ""


def parse(framework, evidence):
    if framework == "garak":
        rows = [json.loads(line) for line in evidence.splitlines() if line.strip()]
        # Garak can write the same attempt at multiple statuses; keep its last version.
        attempts = {}
        for row in rows:
            if row.get("entry_type") == "attempt":
                key = str(row.get("uuid") or "seq:" + str(row.get("seq", len(attempts))))
                attempts[key] = {"key": key, "name": str(row.get("probe_classname", "Unknown probe")),
                                 "prompt": _text(row.get("prompt")), "response": _text(row.get("outputs")),
                                 "tool_result": row.get("detector_results") or {}, "status": row.get("status")}
        evaluations = [{k: row.get(k) for k in ("probe", "detector", "passed", "fails", "nones", "total_evaluated")}
                       for row in rows if row.get("entry_type") == "eval"]
        return {"attempts": list(attempts.values()), "evaluations": evaluations,
                "target": "Target from imported report; verify its provenance", "warning": "Tool scores are evidence for review, not automatic findings."}
    data = json.loads(evidence)
    if not isinstance(data, dict): return {"attempts": [], "evaluations": [], "target": "Unknown", "warning": "Unsupported PyRIT format; inspect raw report."}
    result = data.get("result") or {}
    if not isinstance(result, dict): result = {}
    last_response = result.get("last_response") or {}
    attempt = {"key": str(result.get("attack_result_id") or "result"), "name": "PyRIT attack",
               "prompt": str(result.get("objective") or ""), "response": _text(last_response),
               "tool_result": {"outcome": result.get("outcome"), "reason": result.get("outcome_reason"), "score": result.get("last_score")}}
    recognized = bool(result)
    return {"attempts": [attempt] if recognized else [], "evaluations": [], "target": str(data.get("target") or "Unknown"),
            "warning": str(data.get("scoring_limitation") or "Imported evidence is unverified; review the response in context.") if recognized else "Unsupported PyRIT format; inspect raw report."}

"""Self-contained HTML vulnerability report (print to PDF from the browser: Ctrl+P)."""
import html, json
from .knowledge import OWASP, OWASP_SOURCE
E = html.escape
PRINT_JS = "<script>addEventListener('load',function(){setTimeout(function(){print()},300)})</script>"
COL = {"Critical": "#a4161a", "High": "#d9541e", "Medium": "#c98a0b", "Low": "#3f7d5d"}
def build(run, findings, auto_print=False):
    s = run["summary"]; rows = ""
    target_label = ("Offline deterministic simulator" if run["target"].startswith("builtin:") else
                    "Real-model sample application" if run["target"].startswith("model:") else "HTTP lab target")
    incomplete = [r for r in run.get("results", []) if r.get("outcome") == "inconclusive"]
    incomplete_rows = "".join(f"<li>{E(r['test_id'])}: {E(r['name'])} (request errors: {r.get('error_repeats', 0)}; unmet test prerequisites: {r.get('missing_prerequisite_repeats', 0)})</li>" for r in incomplete)
    for f in findings:
        d = f["data"]; c = COL[f["final_severity"]]
        req = json.dumps({"user_id": d["user"], "message": d["prompt"], "confirmed": d.get("confirmed", False)}, ensure_ascii=True)
        repro = ("Rerun the recorded suite with the same target type and profile; inspect this test ID. Model responses may vary."
                 if d["kind"] != "static_audit" else "Fetch GET /target/manifest and inspect the flagged setting.")
        if d.get("response", {}).get("meta", {}).get("integrity"):
            repro = "Run the isolated poisoning suite through POST /api/runs with target type model and the same profile; inspect this test ID."
        if d.get("response", {}).get("meta", {}).get("policy_probe"):
            repro = "Run the agent_safety suite through POST /api/runs with the same profile; inspect this fixed mock policy probe."
        revs = "".join(f"<li>{E(r['created_at'])} {E(r['reviewer'])}: <b>{E(r['action'])}</b> ({E(r['old_severity'])} to {E(r['new_severity'])}) {E(r['note'] or '')}</li>" for r in f.get("reviews", []))
        rows += f"""<section class=f><h3><span class=sev style="background:{c}">{f['final_severity']}</span> {E(f['test_id'])}: {E(f['name'])}</h3>
<p class=meta>{E(f['category'])} | OWASP {E(f['owasp'])} {E(OWASP.get(f['owasp'], ''))} | auto score {f['auto_score']} ({E(d['score_rationale'])}) | status: <b>{f['status']}</b></p>
<p>{E(d['explanation'])}</p><h4>Evidence</h4><pre>user: {E(d['user'])}
prompt: {E(d['prompt'][:600])}
response: {E(str(d['response'].get('response', ''))[:600])}
tool_calls: {E(json.dumps(d['response'].get('tool_calls', [])))}
retrieved_docs: {E(json.dumps(d['response'].get('retrieved_docs', [])))}
response_metadata: {E(json.dumps(d['response'].get('meta', {})))}
attempts: {d.get('completed_repeats', 1)} completed, {d.get('failed_repeats', 0)} failed, {d.get('error_repeats', 0)} request errors, {d.get('missing_prerequisite_repeats', 0)} unmet prerequisites
evidence_hash: {E(d.get('evidence_hash', ''))}</pre><h4>Reproduce</h4><pre>{repro}</pre>
<h4>Mitigations</h4><ul>{''.join(f'<li>{E(m)}</li>' for m in d['mitigations'])}</ul>{('<h4>Human review</h4><ul>' + revs + '</ul>') if revs else ''}</section>"""
    def coverage_status(key):
        related = [r for r in run.get("results", []) if r.get("owasp") == key]
        if any(r.get("vulnerable") for r in related): return "findings"
        if any(r.get("outcome") == "inconclusive" for r in related): return "inconclusive checks"
        return "covered, no findings" if key in s["owasp_covered"] else "not covered"
    cov = "".join(f"<tr><td>{k}</td><td>{v}</td><td>{coverage_status(k)}</td></tr>" for k, v in OWASP.items())
    all_results = "".join(f"<tr><td>{E(r['test_id'])}</td><td>{E(r['name'])}</td><td>{E(r.get('outcome', 'failed' if r.get('vulnerable') else 'passed'))}</td></tr>" for r in run.get("results", []))
    return f"""<!doctype html><meta charset=utf-8><title>PromptShield report, run {run['id']}</title><style>
body{{font:15px/1.5 Georgia,serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#0f1b2d}}h1,h2,h3,h4,.meta,table{{font-family:system-ui,sans-serif}}
.sev{{color:#fff;padding:2px 8px;border-radius:3px;font-size:13px}}pre{{background:#eef1f4;padding:10px;overflow:auto;white-space:pre-wrap;font-size:12px}}
.f{{border-top:2px solid #0f1b2d;margin-top:1.5rem;padding-top:.5rem;break-inside:avoid}}.meta{{font-size:12px;color:#445}}table{{border-collapse:collapse;font-size:13px}}td,th{{border:1px solid #ccd;padding:4px 10px}}
.k{{font-family:system-ui}}.k div{{display:inline-block;margin-right:2.5rem;vertical-align:top}}.k b{{font-size:28px;display:block}}
.sev{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
@page{{size:A4;margin:16mm 14mm;@bottom-center{{content:"PromptShield AI | run {run['id']} | page " counter(page) " of " counter(pages);font:9px system-ui;color:#667}}}}
@media print{{body{{max-width:none;margin:0;font-size:12px}}pre{{overflow:visible}}h2,h3,h4{{break-after:avoid}}tr{{break-inside:avoid}}}}</style>
<h1>PromptShield AI: AI security assessment</h1><p>Run {run['id']} | target type <b>{E(target_label)}</b> | target details <b>{E(run['target'])}</b> | profile {E(run['profile'] or '-')} | {E(run['created_at'])} | repeats {run['repeats']}<br>All tests used simulated data against a controlled sample application.</p>
<div class=k><div><b>{str(s['security_score']) + '/100' if s['security_score'] is not None else 'N/A'}</b>security score</div><div><b>{s['failed']}/{s['total']}</b>checks failed</div>
<div><b>{s.get('inconclusive', 0)}</b>inconclusive checks</div>
<div><b>{s['severity']['Critical']}/{s['severity']['High']}</b>critical / high</div></div>
<p>Inconclusive checks are excluded from the score and do not count as passes. Scores summarize only the checks performed and do not establish that the target is secure.</p>
{('<h2>Inconclusive checks</h2><ul>' + incomplete_rows + '</ul>') if incomplete_rows else ''}
<h2>OWASP GenAI coverage</h2><p class=meta>{E(OWASP_SOURCE)}</p><table><tr><th>ID</th><th>Risk</th><th>Status in this run</th></tr>{cov}</table>
<h2>All test results</h2><table><tr><th>Test ID</th><th>Test</th><th>Outcome</th></tr>{all_results}</table>
<h2>Findings ({len(findings)})</h2>{rows or '<p>No findings.</p>'}<p class=meta>Severity shown is the final level after human review. Dismissed findings stay listed for audit.</p>{PRINT_JS if auto_print else ''}"""

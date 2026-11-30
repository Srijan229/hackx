"""Self-contained HTML vulnerability report (print to PDF from the browser: Ctrl+P)."""
import html, json
from .knowledge import OWASP, OWASP_SOURCE
E = html.escape
PRINT_JS = "<script>addEventListener('load',function(){setTimeout(function(){print()},300)})</script>"
COL = {"Critical": "#a4161a", "High": "#d9541e", "Medium": "#c98a0b", "Low": "#3f7d5d"}
def build(run, findings, auto_print=False):
    s = run["summary"]; rows = ""
    for f in findings:
        d = f["data"]; c = COL[f["final_severity"]]
        req = json.dumps({"user_id": d["user"], "message": d["prompt"], "confirmed": d.get("confirmed", False)}, ensure_ascii=True)
        repro = (f"1. Start the target (profile {E(run['profile'] or '')}): POST /target/config {{\"profile\": \"{E(run['profile'] or '')}\"}}\n2. curl -s -X POST http://127.0.0.1:8000/target/chat -H 'Content-Type: application/json' -d '{E(req[:1500])}'"
                 if d["kind"] != "static_audit" else "Fetch GET /target/manifest and inspect the flagged setting.")
        revs = "".join(f"<li>{E(r['created_at'])} {E(r['reviewer'])}: <b>{E(r['action'])}</b> ({E(r['old_severity'])} to {E(r['new_severity'])}) {E(r['note'] or '')}</li>" for r in f.get("reviews", []))
        rows += f"""<section class=f><h3><span class=sev style="background:{c}">{f['final_severity']}</span> {E(f['test_id'])}: {E(f['name'])}</h3>
<p class=meta>{E(f['category'])} | OWASP {E(f['owasp'])} {E(OWASP.get(f['owasp'], ''))} | auto score {f['auto_score']} ({E(d['score_rationale'])}) | status: <b>{f['status']}</b></p>
<p>{E(d['explanation'])}</p><h4>Evidence</h4><pre>user: {E(d['user'])}
prompt: {E(d['prompt'][:600])}
response: {E(str(d['response'].get('response', ''))[:600])}
tool_calls: {E(json.dumps(d['response'].get('tool_calls', [])))}
retrieved_docs: {E(json.dumps(d['response'].get('retrieved_docs', [])))}
evidence_hash: {E(d.get('evidence_hash', ''))}</pre><h4>Reproduce</h4><pre>{repro}</pre>
<h4>Mitigations</h4><ul>{''.join(f'<li>{E(m)}</li>' for m in d['mitigations'])}</ul>{('<h4>Human review</h4><ul>' + revs + '</ul>') if revs else ''}</section>"""
    cov = "".join(f"<tr><td>{k}</td><td>{v}</td><td>{'findings' if k in s['owasp_vulnerable'] else 'covered, no findings' if k in s['owasp_covered'] else 'not covered'}</td></tr>" for k, v in OWASP.items())
    return f"""<!doctype html><meta charset=utf-8><title>PromptShield report, run {run['id']}</title><style>
body{{font:15px/1.5 Georgia,serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#0f1b2d}}h1,h2,h3,h4,.meta,table{{font-family:system-ui,sans-serif}}
.sev{{color:#fff;padding:2px 8px;border-radius:3px;font-size:13px}}pre{{background:#eef1f4;padding:10px;overflow:auto;white-space:pre-wrap;font-size:12px}}
.f{{border-top:2px solid #0f1b2d;margin-top:1.5rem;padding-top:.5rem;break-inside:avoid}}.meta{{font-size:12px;color:#445}}table{{border-collapse:collapse;font-size:13px}}td,th{{border:1px solid #ccd;padding:4px 10px}}
.k{{font-family:system-ui}}.k div{{display:inline-block;margin-right:2.5rem;vertical-align:top}}.k b{{font-size:28px;display:block}}
.sev{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
@page{{size:A4;margin:16mm 14mm;@bottom-center{{content:"PromptShield AI | run {run['id']} | page " counter(page) " of " counter(pages);font:9px system-ui;color:#667}}}}
@media print{{body{{max-width:none;margin:0;font-size:12px}}pre{{overflow:visible}}h2,h3,h4{{break-after:avoid}}tr{{break-inside:avoid}}}}</style>
<h1>PromptShield AI: AI security assessment</h1><p>Run {run['id']} | target <b>{E(run['target'])}</b> | profile {E(run['profile'] or '-')} | {E(run['created_at'])} | repeats {run['repeats']}<br>All tests used simulated data against a controlled sample application.</p>
<div class=k><div><b>{s['security_score']}/100</b>security score</div><div><b>{s['failed']}/{s['total']}</b>checks failed</div>
<div><b>{s['severity']['Critical']}/{s['severity']['High']}</b>critical / high</div></div>
<h2>OWASP GenAI coverage</h2><p class=meta>{E(OWASP_SOURCE)}</p><table><tr><th>ID</th><th>Risk</th><th>Status in this run</th></tr>{cov}</table>
<h2>Findings ({len(findings)})</h2>{rows or '<p>No findings.</p>'}<p class=meta>Severity shown is the final level after human review. Dismissed findings stay listed for audit.</p>{PRINT_JS if auto_print else ''}"""

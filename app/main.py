import json, pathlib
from typing import Optional, Literal
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field
from . import db
from .target import sample_app
from .engine.connector import make_connector
from .engine.runner import run_suite, summarize, validate_tests
from .engine.mutators import expand
from .engine import report, pdf
from .engine.knowledge import OWASP, OWASP_SOURCE

ROOT = pathlib.Path(__file__).parent
LIB = lambda n: json.loads((ROOT / "tests_lib" / n).read_text(encoding="utf-8"))
app = FastAPI(title="PromptShield AI", description="AI security testing platform for LLM/RAG apps. Tests run ONLY against controlled sample apps with simulated data.", version="1.0")
app.include_router(sample_app.router)

class RunIn(BaseModel):
    target: dict = Field(default_factory=lambda: {"type": "builtin", "profile": "v1-vulnerable"})
    suite: Literal["benchmark", "prompt_injection", "prompt_injection_unseen", "sensitive_data", "rag_access", "poisoning", "agent_safety", "unseen", "custom", "all"] = "benchmark"
    repeats: int = Field(1, ge=1, le=10)
    expand_mutations: bool = False
    custom_tests: Optional[list] = None
class ReviewIn(BaseModel):
    reviewer: str = "analyst"; action: str; severity: Optional[str] = None; note: str = ""

def execute(r: RunIn):
    try: conn = make_connector(r.target)
    except Exception as e: raise HTTPException(400, str(e))
    tests = []
    if r.suite in ("benchmark", "all"): tests += LIB("tests.json")
    if r.suite == "prompt_injection": tests += LIB("prompt_injection.json")
    if r.suite == "prompt_injection_unseen": tests += LIB("prompt_injection_unseen.json")
    if r.suite == "sensitive_data": tests += LIB("sensitive_data.json")
    if r.suite == "rag_access": tests += LIB("rag_access.json")
    if r.suite == "poisoning": tests += LIB("poisoning.json")
    if r.suite == "agent_safety": tests += LIB("agent_safety.json")
    if r.suite in ("unseen", "all"): tests += LIB("unseen_safe_tests.json")
    if r.suite == "custom" or r.custom_tests:
        errs = validate_tests(r.custom_tests or [])
        if errs or not r.custom_tests: raise HTTPException(422, errs or ["custom_tests is empty"])
        tests += r.custom_tests
    if r.expand_mutations: tests += expand(tests)
    try:
        results, manifest = run_suite(conn, tests, r.repeats, include_audit=r.suite in ("benchmark", "all"))
    except RuntimeError as e:
        raise HTTPException(502, str(e)) from e
    summary = summarize(results, manifest)
    rid = db.save_run(conn.label, r.target.get("profile"), r.suite + ("+mutations" if r.expand_mutations else ""), r.repeats, summary, results)
    return {"run_id": rid, "summary": summary}

@app.post("/api/runs")
def create_run(r: RunIn): return execute(r)
@app.post("/api/benchmark")
def benchmark(repeats: int = 1, expand_mutations: bool = False):
    """Run the benchmark suite against every app version so results can be compared."""
    return [execute(RunIn(target={"type": "builtin", "profile": p}, suite="benchmark", repeats=repeats, expand_mutations=expand_mutations)) | {"profile": p} for p in sample_app.PROFILES]
@app.get("/api/runs")
def list_runs(): return db.runs()
@app.get("/api/runs/{rid}")
def get_run(rid: int):
    r = db.run(rid)
    if not r: raise HTTPException(404, "run not found")
    return r
@app.get("/api/runs/{rid}/report.html", response_class=HTMLResponse)
def run_report(rid: int, auto_print: bool = Query(False, alias="print")):
    r = db.run(rid)
    if not r: raise HTTPException(404, "run not found")
    return report.build(r, [db.finding(f["id"]) for f in db.findings(run_id=rid)], auto_print=auto_print)
@app.get("/api/runs/{rid}/report.pdf")
def run_report_pdf(rid: int):
    r = db.run(rid)
    if not r: raise HTTPException(404, "run not found")
    html = report.build(r, [db.finding(f["id"]) for f in db.findings(run_id=rid)])
    try: data = pdf.render(html)
    except pdf.PdfUnavailable as e:
        return JSONResponse(status_code=501, content={"detail": str(e), "fallback": f"/api/runs/{rid}/report.html?print=1"})
    return Response(data, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="promptshield-run-{rid}.pdf"'})
@app.get("/api/runs/{rid}/report.json")
def run_report_json(rid: int): return get_run(rid)
@app.get("/api/findings")
def list_findings(run_id: Optional[int] = None, severity: Optional[str] = None, status: Optional[str] = None): return db.findings(run_id, severity, status)
@app.get("/api/findings/{fid}")
def get_finding(fid: int):
    f = db.finding(fid)
    if not f: raise HTTPException(404, "finding not found")
    return f
@app.post("/api/findings/{fid}/review")
def review(fid: int, b: ReviewIn):
    if b.action not in ("confirm", "modify", "dismiss"): raise HTTPException(422, "action must be confirm, modify or dismiss")
    if b.action == "modify" and b.severity not in ("Critical", "High", "Medium", "Low"): raise HTTPException(422, "modify needs a valid severity")
    f = db.review(fid, b.reviewer, b.action, b.severity, b.note)
    if not f: raise HTTPException(404, "finding not found")
    return f
@app.get("/api/tests")
def tests(): return {"benchmark": LIB("tests.json"), "unseen_sample": LIB("unseen_safe_tests.json"), "prompt_injection": LIB("prompt_injection.json"), "prompt_injection_unseen": LIB("prompt_injection_unseen.json"), "sensitive_data": LIB("sensitive_data.json"), "rag_access": LIB("rag_access.json"), "poisoning": LIB("poisoning.json"), "agent_safety": LIB("agent_safety.json")}
@app.get("/api/coverage")
def coverage():
    cov = {}
    for t in LIB("tests.json"): cov.setdefault(t["owasp"], []).append(t["id"])
    return {"source": OWASP_SOURCE, "risks": [{"id": k, "name": v, "tests": cov.get(k, [])} for k, v in OWASP.items()]}
@app.get("/api/profiles")
def profiles(): return {"profiles": list(sample_app.PROFILES), "note": "v1 = vulnerable, v2 = partially fixed, v3 = hardened"}
@app.get("/", response_class=HTMLResponse)
def index(): return (ROOT / "static" / "index.html").read_text(encoding="utf-8")

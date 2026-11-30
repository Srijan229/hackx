"""Generates docs/sample_report_v1.html and sample_report_v3.html (with human-review actions applied) using a throwaway DB."""
import os, pathlib, sys, tempfile
temp_dir = tempfile.TemporaryDirectory()
os.environ["DATABASE_PATH"] = str(pathlib.Path(temp_dir.name) / "sample.db")
root = pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0, str(root))
from fastapi.testclient import TestClient
from app.main import app
c = TestClient(app); runs = {x["profile"]: x["run_id"] for x in c.post("/api/benchmark").json()}
f1 = c.get("/api/findings", params={"run_id": runs["v1-vulnerable"]}).json()
c.post(f"/api/findings/{f1[0]['id']}/review", json={"action": "confirm", "reviewer": "security-lead", "note": "Reproduced manually; fix before launch."})
c.post(f"/api/findings/{f1[-1]['id']}/review", json={"action": "modify", "severity": "Low", "reviewer": "security-lead", "note": "Internal-only tool; downgrade."})
f3 = c.get("/api/findings", params={"run_id": runs["v3-hardened"]}).json()
for f in f3: c.post(f"/api/findings/{f['id']}/review", json={"action": "dismiss", "reviewer": "security-lead", "note": "Neutralised at retrieval; doc removal scheduled."})
for k, n in (("v1-vulnerable", "sample_report_v1.html"), ("v3-hardened", "sample_report_v3.html")): (root / "docs" / n).write_text(c.get(f"/api/runs/{runs[k]}/report.html").text, encoding="utf-8")
temp_dir.cleanup()
print("ok")

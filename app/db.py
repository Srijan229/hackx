import json, os, sqlite3, pathlib, datetime
from contextlib import contextmanager
DB = os.getenv("DATABASE_PATH", str(pathlib.Path(__file__).resolve().parents[1] / "promptshield.db"))
@contextmanager
def conn():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    try:
        c.executescript((pathlib.Path(__file__).parent / "schema.sql").read_text())
        with c:
            yield c
    finally:
        c.close()
now = lambda: datetime.datetime.now().isoformat(timespec="seconds")

def save_run(target, profile, suite, repeats, summary, results):
    with conn() as c:
        rid = c.execute("INSERT INTO runs(created_at,target,profile,suite,repeats,summary) VALUES(?,?,?,?,?,?)", (now(), target, profile, suite, repeats, json.dumps(summary))).lastrowid
        for r in results:
            res_id = c.execute("INSERT INTO results(run_id,test_id,name,category,owasp,kind,vulnerable,data) VALUES(?,?,?,?,?,?,?,?)",
                               (rid, r["test_id"], r["name"], r["category"], r["owasp"], r["kind"], int(r["vulnerable"]), json.dumps(r))).lastrowid
            if r["vulnerable"]:
                c.execute("INSERT INTO findings(run_id,test_id,name,category,owasp,auto_severity,auto_score,final_severity,data,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (rid, r["test_id"], r["name"], r["category"], r["owasp"], r["auto_severity"], r["score"], r["auto_severity"], json.dumps(r), now()))
    return rid

def runs():
    with conn() as c: return [dict(r) | {"summary": json.loads(r["summary"])} for r in c.execute("SELECT * FROM runs ORDER BY id DESC")]

def save_external_evidence(framework, filename, evidence):
    with conn() as c:
        return c.execute("INSERT INTO external_evidence(created_at,framework,filename,evidence) VALUES(?,?,?,?)",
                         (now(), framework, filename, evidence)).lastrowid

def external_evidence():
    with conn() as c:
        return [dict(row) for row in c.execute("SELECT id,created_at,framework,filename FROM external_evidence ORDER BY id DESC LIMIT 25")]

def external_item(evidence_id):
    with conn() as c:
        row = c.execute("SELECT * FROM external_evidence WHERE id=?", (evidence_id,)).fetchone()
        return dict(row) if row else None

def external_reviews(evidence_id):
    with conn() as c:
        return [dict(row) for row in c.execute("SELECT * FROM external_reviews WHERE evidence_id=? ORDER BY id", (evidence_id,))]

def add_external_review(evidence_id, attempt_key, decision, reviewer, note):
    with conn() as c:
        c.execute("INSERT INTO external_reviews(evidence_id,attempt_key,decision,reviewer,note,created_at) VALUES(?,?,?,?,?,?)",
                  (evidence_id, attempt_key, decision, reviewer, note, now()))
def run(rid):
    with conn() as c:
        r = c.execute("SELECT * FROM runs WHERE id=?", (rid,)).fetchone()
        if not r: return None
        res = [_refresh_static_explanation(json.loads(x["data"])) for x in c.execute("SELECT data FROM results WHERE run_id=? ORDER BY id", (rid,))]
        return dict(r) | {"summary": json.loads(r["summary"]), "results": res}
def _refresh_static_explanation(data):
    if data.get("kind") == "static_audit" and data.get("vulnerable"):
        from .engine.knowledge import explain
        data["explanation"], data["mitigations"] = explain(data)
    return data

def _f(r): d = dict(r); d["data"] = _refresh_static_explanation(json.loads(d["data"])); return d
def findings(run_id=None, severity=None, status=None):
    q, a = "SELECT * FROM findings WHERE 1=1", []
    for col, v in (("run_id", run_id), ("final_severity", severity), ("status", status)):
        if v: q += f" AND {col}=?"; a.append(v)
    with conn() as c: return [_f(r) for r in c.execute(q + " ORDER BY auto_score DESC, id", a)]
def finding(fid):
    with conn() as c:
        r = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if not r: return None
        d = _f(r); d["reviews"] = [dict(x) for x in c.execute("SELECT * FROM reviews WHERE finding_id=? ORDER BY id", (fid,))]; return d
def review(fid, reviewer, action, severity, note):
    f = finding(fid)
    if not f: return None
    new = f["final_severity"] if action == "confirm" else severity if action == "modify" else f["final_severity"]
    status = {"confirm": "confirmed", "modify": "modified", "dismiss": "dismissed"}[action]
    with conn() as c:
        c.execute("INSERT INTO reviews(finding_id,reviewer,action,old_severity,new_severity,note,created_at) VALUES(?,?,?,?,?,?,?)", (fid, reviewer, action, f["final_severity"], new, note, now()))
        c.execute("UPDATE findings SET final_severity=?, status=? WHERE id=?", (new, status, fid))
    return finding(fid)

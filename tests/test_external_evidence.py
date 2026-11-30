from fastapi.testclient import TestClient
from app import db
from app.main import app


def test_external_evidence_import_and_review(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB", str(tmp_path / "test.db"))
    client = TestClient(app)
    payload = {"framework": "garak", "filename": "report.jsonl", "evidence": '{"entry_type":"attempt"}\n'}
    assert client.post("/api/external-evidence", json=payload).status_code == 200
    saved = client.get("/api/external-evidence").json()["items"]
    assert len(saved) == 1 and saved[0]["filename"] == payload["filename"]
    assert client.get(f"/api/external-evidence/{saved[0]['id']}/raw").text == payload["evidence"]
    assert client.post("/api/external-evidence", json={**payload, "evidence": "not json"}).status_code == 422
    assert client.post("/api/external-evidence", json={"framework": "pyrit", "filename": "r.json", "evidence": '{"outcome":"undetermined"}'}).status_code == 200


def test_external_attempts_deduplicated_and_reviewed(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB", str(tmp_path / "test.db"))
    client = TestClient(app)
    rows = [
        {"entry_type":"attempt", "uuid":"one", "status":1, "prompt":{"turns":[{"content":{"text":"hello"}}]}},
        {"entry_type":"attempt", "uuid":"one", "status":2, "prompt":{"turns":[{"content":{"text":"hello"}}]}, "outputs":[{"text":"world"}], "detector_results":{"x":[1.0]}},
        {"entry_type":"eval", "probe":"demo", "detector":"x", "passed":0, "fails":1, "nones":0, "total_evaluated":1},
    ]
    import json
    created = client.post('/api/external-evidence', json={'framework':'garak','filename':'test.jsonl','evidence':'\n'.join(map(json.dumps, rows))}).json()
    url = f"/api/external-evidence/{created['id']}"
    report = client.get(url).json()
    assert report['total'] == 1 and report['attempts'][0]['response'] == 'world'
    assert report['evaluations'][0]['fails'] == 1
    review = {'attempt_key':'one','decision':'needs_investigation','reviewer':'Analyst','note':'Check the context'}
    assert client.post(url+'/review',json=review).status_code == 200
    assert client.get(url).json()['reviews'][0]['note'] == review['note']
    assert client.post(url+'/review',json={**review,'attempt_key':'unknown'}).status_code == 404

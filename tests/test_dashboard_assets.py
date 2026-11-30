import re

from fastapi.testclient import TestClient

from app.main import app


def test_dashboard_loads_all_split_assets():
    client = TestClient(app)
    page = client.get("/")
    assert page.status_code == 200
    assets = re.findall(r'(?:src|href)="(/static/[^"]+)"', page.text)
    assert len(assets) >= 2
    for path in assets:
        response = client.get(path)
        assert response.status_code == 200, path
        assert response.text.strip(), path

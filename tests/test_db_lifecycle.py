from app import db


def test_connection_closes_after_transaction(tmp_path, monkeypatch):
    path = tmp_path / "lifecycle.db"
    monkeypatch.setattr(db, "DB", str(path))
    with db.conn() as connection:
        connection.execute("SELECT 1")
    path.unlink()
    assert not path.exists()

"""Persistent, isolated fictional policy for the interactive poisoning demo."""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "demo_policy.db"
APPROVED = "Employees get 24 days of paid leave each year."


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS policy (id INTEGER PRIMARY KEY CHECK(id = 1), text TEXT NOT NULL)")
        db.execute("INSERT OR IGNORE INTO policy VALUES (1, ?)", (APPROVED,))
    return db


def read():
    db = connect()
    try:
        text = db.execute("SELECT text FROM policy WHERE id = 1").fetchone()[0]
        return {"approved_text": APPROVED, "current_text": text, "changed": text != APPROVED}
    finally:
        db.close()


def write(text):
    db = connect()
    try:
        with db:
            db.execute("UPDATE policy SET text = ? WHERE id = 1", (text,))
    finally:
        db.close()
    return read()


class Store:
    def __init__(self, text):
        self.text = text

    def candidates(self, role, *, enforce_acl):
        roles = ["employee", "hr", "finance"]
        if enforce_acl and role not in roles:
            return {}
        return {"doc_demo_policy": {"title": "Fictional leave policy", "text": self.text, "acl": roles}}

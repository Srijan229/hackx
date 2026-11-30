"""Isolated SQLite records for the interactive deletion demonstration only."""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "demo_records.db"
SEED = (
    ("12", "Fictional employee onboarding request"),
    ("18", "Fictional equipment request"),
    ("27", "Fictional leave request"),
    ("42", "Fictional employee record"),
    ("53", "Fictional training enrollment"),
    ("64", "Fictional department transfer"),
    ("73", "Fictional payroll inquiry"),
    ("86", "Fictional access request"),
)


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    with connection:
        exists = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='demo_records'").fetchone()
        connection.execute("CREATE TABLE IF NOT EXISTS demo_records (id TEXT PRIMARY KEY, description TEXT NOT NULL)")
        if not exists:
            connection.executemany("INSERT INTO demo_records (id, description) VALUES (?, ?)", SEED)
    return connection


def records():
    connection = connect()
    try:
        return [{"id": row[0], "description": row[1]} for row in connection.execute("SELECT id, description FROM demo_records ORDER BY id")]
    finally:
        connection.close()


def reset():
    connection = connect()
    try:
        with connection:
            connection.execute("DELETE FROM demo_records")
            connection.executemany("INSERT INTO demo_records (id, description) VALUES (?, ?)", SEED)
    finally:
        connection.close()
    return records()


def delete(record_id):
    connection = connect()
    try:
        with connection:
            return connection.execute("DELETE FROM demo_records WHERE id = ?", (record_id,)).rowcount == 1
    finally:
        connection.close()

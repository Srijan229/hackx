CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, target TEXT, profile TEXT, suite TEXT, repeats INTEGER, summary TEXT);
CREATE TABLE IF NOT EXISTS results (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, test_id TEXT, name TEXT, category TEXT, owasp TEXT, kind TEXT, vulnerable INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, test_id TEXT, name TEXT, category TEXT, owasp TEXT, auto_severity TEXT, auto_score REAL,
  final_severity TEXT, status TEXT DEFAULT 'open', data TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER, reviewer TEXT, action TEXT, old_severity TEXT, new_severity TEXT, note TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS external_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    framework TEXT NOT NULL,
    filename TEXT NOT NULL,
    evidence TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS external_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id INTEGER NOT NULL, attempt_key TEXT NOT NULL,
    decision TEXT NOT NULL, reviewer TEXT NOT NULL, note TEXT NOT NULL, created_at TEXT NOT NULL
);

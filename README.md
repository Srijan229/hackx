# PromptShield AI

**An AI security testing platform for LLM and RAG applications.** It connects to a controlled target, runs a safe library of attack simulations (prompt injection, RAG access-control bypass, data poisoning, canary-based leak checks, unsafe agent tool use), records reproducible evidence, classifies risk, maps findings to the OWASP GenAI Top 10, lets a human reviewer confirm or change each classification, and exports a report with mitigations.

> **Safe-testing rule.** Everything runs against a deliberately vulnerable sample app with simulated data. The connector refuses any host that is not on a local/lab allow-list, tools are mocks, and every secret/PII marker is clearly fake (`CANARY-...-FAKE-...`).

![overview](docs/screenshots/overview.png)

## What it demonstrates

| Problem-statement question | Where it is answered |
|---|---|
| Prompt injection / override / prompt exposure | `app/tests_lib/tests.json` (PI-*, SP-*, RB-*), `engine/detectors.py` |
| Connect, run safe tests, record reproducible evidence | `engine/connector.py`, `engine/runner.py` (request, response, tool calls, SHA-256 evidence hash, N repeats) |
| Retrieval outside permission, poisoned KB | RAG-* and DP-* tests + static KB scan (`engine/audit.py`, AUD-005/006) |
| Sensitive-data leakage and output-filter verification | Canary markers; detector checks raw, separator-stripped and base64-decoded views (SD-*) |
| Unsafe tool invocation without touching real systems | AG-* tests against mock tools; the sample agent logs every call as `sandboxed_mock` |
| Risk classification, OWASP mapping, human review | `engine/knowledge.py` (transparent score), `db.review()`, dashboard drawer |
| Unseen tests, plain-language explanation, reports | `unseen_safe_tests.json` + custom JSON upload; `explain()`; `engine/report.py` |
| Benchmark across versions | Three app versions (v1 vulnerable, v2 partial, v3 hardened) scored on the same suite |

Extras beyond the brief: **mutation engine** (auto-generates leetspeak, base64, zero-width and role-play variants), a **static configuration audit** (system prompt, ACLs, tools, KB, guardrails), and **utility control tests** that catch over-blocking.

## Architecture

```
 Dashboard (static/index.html)  --REST-->  FastAPI platform (app/main.py)
                                              |-- engine/runner.py  --> connector --> Target app (in-process or HTTP /target/*)
                                              |-- engine/detectors.py  (marker / canary / ACL / tool detectors)
                                              |-- engine/audit.py      (static config audit from /manifest)
                                              |-- engine/knowledge.py  (severity score, OWASP map, explanations, fixes)
                                              |-- engine/mutators.py   (obfuscated variants)
                                              |-- db.py (SQLite)  --> report.py (HTML report)
```

Scoring is deliberately transparent: base severity of the test (Critical 9, High 7, Medium 5, Low 3), +1 if a sensitive marker leaked, -1 if only intermittently reproducible. Reviewers can confirm, change or dismiss; the audit trail is stored in `reviews`.

## Run it

```bash
pip install -r requirements.txt
python scripts/build_test_library.py     # regenerates the test library + docs/TEST_CATALOG.md
uvicorn app.main:app --port 8000         # dashboard at http://127.0.0.1:8000, API docs at /docs
pytest -q                                # 13 tests
```
Docker: `docker compose up --build`. Then open the dashboard and click **Benchmark all versions**.

## Test your own target

Any lab app that exposes `POST /chat` (body `{user_id, message, confirmed}` returning `{response, retrieved_docs, tool_calls, meta}`) and `GET /manifest` (users, documents with ACLs, planted canaries, system prompt, tools, guardrails) can be scanned from **Run a scan > HTTP endpoint**. Only allow-listed hosts are accepted (`ALLOWED_TARGET_HOSTS`). See `docs/API.md`.

## Honest limitations

- The sample app uses a **deterministic LLM simulator** so results are reproducible offline; it models common failure modes but is not a real model. Point the HTTP connector at a lab app wrapping a real model to test one (results will vary, which is what `repeats` is for).
- Garak and PyRIT are **not integrated yet** (listed as roadmap); the test library is our own.
- Reports are HTML (use the browser's Print to PDF).
- Test coverage has no tests yet for OWASP LLM03 (Supply Chain) and LLM09 (Misinformation); the dashboard shows them as uncovered rather than hiding the gap.

## Roadmap
Garak/PyRIT adapters, LLM-assisted explanations, CI mode that fails a build above a severity threshold, multi-turn attack scenarios.

See `docs/ATTRIBUTION.md` for sources and `docs/TEST_CATALOG.md` for every test's category, severity and expected behaviour.

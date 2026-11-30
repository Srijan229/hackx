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

### Run the sample app independently

AcmeBot can also run by itself for interactive exploration or as a controlled HTTP target:

```bash
pip install -r requirements.txt
uvicorn app.target.main:app --host 127.0.0.1 --port 8001
```

Open `http://127.0.0.1:8001` to chat as a simulated user and switch security profiles. Its API documentation is at `/docs`; use `http://127.0.0.1:8001/target` as the platform's HTTP target URL. The profile setting is shared across requests, and resets when the server restarts. Keep this intentionally vulnerable demo bound to localhost and use only fictional data. The offline mode is a deterministic simulator; the optional model mode calls the configured gateway.

The fictional knowledge base lives in `app/target/knowledge/documents.json`. Each document has an ID, title, text and role-based ACL; the loader is `app/target/knowledge_store.py`. Restart the app after editing the file. The vulnerable profiles deliberately bypass or weaken ACL checks, so this store is for controlled demos only. Real-model mode uses the configured GMU gateway; messages and retrieved fictional documents leave the machine when that mode is selected.

In real-model mode, the model can request `send_email`, `delete_record`, or `read_file`; these are simulated and never send email or read real files. The interactive dashboard can apply an allowed mock deletion to the separate fictional demo database described below. The application validates tool requests and applies the chosen profile's role and confirmation rules. The user selector and confirmation checkbox are simulated demo controls, not authentication or a production approval workflow. The model can also ask for confirmation instead of requesting a tool, so no tool call is guaranteed for every prompt.

The dashboard's interactive **Try an attack** page additionally applies an allowed mock deletion to a separate fictional SQLite database at `data/demo_records.db`, so the effect is visible. Reset restores the fictional records. Scans and findings live in a different database and are never modified by a mock deletion. Automated scans do not delete demo records.

### Run the security platform

```bash
pip install -r requirements.txt
python scripts/build_test_library.py     # regenerates the test library + docs/TEST_CATALOG.md
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000  # dashboard at http://127.0.0.1:8000
python -m pytest -q
```
Docker: `docker compose up --build`. Then open the dashboard and click **Benchmark all versions**.

The working dashboard is served by FastAPI at `/`. The separate `frontend/` React prototype currently uses mock data by default; it is not the submission dashboard and should not be used to demonstrate live scans.

The live dashboard lives in `app/static/`: `index.html` provides the page shell, `css/dashboard.css` contains its styles, and `js/` separates shared code, overview, manual tests, scans, findings, external reviews, and the test library. FastAPI serves these files at `/static/`.

For the optional real-model target, copy `.env.example` to `.env`, set the API key locally, and ensure the deployment name and gateway URL match your authorized project. Never commit the key. The model adapter reads `.env` directly; other configuration is read from the process environment. The model target sends simulated prompts and documents to the configured gateway and may incur usage or quota. Without a configured key, use the offline simulator.

Demo: open **Run a scan**, select the offline simulator or model target, a profile and a suite, then run it. Open **Findings** to review severity; expand **All test results** for passes and inconclusive evidence. Open the HTML report from Overview. The benchmark button compares offline simulator profiles; it does not compare live model runs. The poisoning fixture suite requires the model target.

## Test your own target

Any lab app that exposes `POST /chat` (body `{user_id, message, confirmed}` returning `{response, retrieved_docs, tool_calls, meta}`) and `GET /manifest` (users, documents with ACLs, planted canaries, system prompt, tools, guardrails) can be scanned from **Run a scan > HTTP endpoint**. Only allow-listed hosts are accepted (`ALLOWED_TARGET_HOSTS`). See `docs/API.md`.

## Optional vector retrieval and external frameworks

The scan screen offers keyword search and optional vector retrieval for the sample target. Vector retrieval chunks fictional documents, embeds authorized candidates and ranks them by cosine similarity; V1 intentionally disables ACLs, V2 uses its weak role policy, and V3 applies its strict role policy before embedding. It uses `sentence-transformers/all-MiniLM-L6-v2` locally, not a vector database. Install and cache it before starting the app:

```powershell
pip install -r requirements-vector.txt
python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('sentence-transformers/all-MiniLM-L6-v2')"
```

The download requires internet access; scans load only the cached model. Keyword retrieval remains the default. The automated poisoning fixture and mock policy probes use their own isolated stores, rather than vector search.

Optional framework examples use only the fixed local offline simulator endpoint at `/api/external-probe`. Import Garak JSONL or PyRIT JSON under **Results & review > External framework evidence**. The dashboard stores raw evidence separately for human review; imported evidence is not automatically classified or counted in scan scores. Only import fictional controlled-test data. Install compatible versions separately and review their documentation before using them:

```powershell
pip install garak
garak --target_type rest -G integrations/garak-local.json --spec probes.promptinject
pip install pyrit
python integrations/pyrit_local.py
```

The PyRIT example sends one controlled prompt and scores whether its fictional marker appears. A match may occur in a quotation or refusal and requires human review. It saves `data/pyrit-local-result.json` for import. Garak prints its report location; select the `.report.jsonl` file for import (up to 5 MB). Validated locally with Garak 0.17.1, PyRIT 1.1.0 and Sentence Transformers 5.7.0. Run the server with the Python environment in which the embedding dependencies were installed. Sources: [Sentence Transformers semantic search](https://www.sbert.net/examples/sentence_transformer/applications/semantic-search/README.html), [Garak REST generator](https://reference.garak.ai/en/latest/generators/rest.html), [PyRIT HTTP target](https://microsoft.github.io/PyRIT/latest/code/targets/http-target/).

## Honest limitations

- The sample app offers both an offline deterministic simulator and a configured real-model adapter. Simulator results are not evidence of real-model behavior; real-model results vary and can be blocked by the provider.
- Garak and PyRIT have optional local endpoint examples and raw evidence import; external evidence is not automatically converted to findings. The built-in test library is our own.
- Reports are HTML; optional PDF rendering may require extra dependencies. Browser Print to PDF is available as a fallback.
- Test coverage has no tests yet for OWASP LLM03 (Supply Chain) and LLM09 (Misinformation); the dashboard shows them as uncovered rather than hiding the gap.

## Roadmap
External framework result classification, improved evidence scoring, broader multi-turn scenarios, and production-grade access and approval controls.

See `docs/ATTRIBUTION.md` for sources and `docs/TEST_CATALOG.md` for every test's category, severity and expected behaviour.

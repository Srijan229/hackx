# Sources and attribution
- **OWASP GenAI Security Project, Top 10 for LLM Applications 2025**: risk category IDs and names used for mapping (https://genai.owasp.org). Verify names against the current publication before final submission.
- **FastAPI, Uvicorn, Pydantic, HTTPX, pytest**: open-source libraries (see `requirements.txt`).
- **Garak, PyRIT**: inspiration for probe-style testing; **not used in code**. Planned adapters are listed in the README roadmap.
- **Models**: the optional live target uses OpenAI GPT-5.4 through the configured George Mason University API gateway; deployment access is required. The offline target is a deterministic simulator, not a language model.
- **Datasets**: no external datasets are bundled. Sample documents, users and markers are fictional. The attack tests are project-authored safe demonstrations, informed by the public sources linked in the module plans.
- Test cases, detectors, mutation engine, scoring, dashboard and report generator are original work by the team.

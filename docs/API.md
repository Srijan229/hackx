# API (interactive docs at `/docs` when running)

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/runs` | Run a scan. Target types: `builtin`, `model`, or local allow-listed `http`. Suites: `benchmark`, `prompt_injection`, `prompt_injection_unseen`, `sensitive_data`, `rag_access`, `poisoning`, `agent_safety`, `unseen`, `custom`, `all`. Repeats: 1–10. The poisoning fixture requires the model target. |
| POST | `/api/benchmark` | Run the benchmark on v1, v2 and v3 of the sample app |
| GET | `/api/runs`, `/api/runs/{id}` | List runs; one run with all results and evidence |
| GET | `/api/runs/{id}/report.html`, `/report.pdf`, `/report.json` | Printable report, optional PDF, or JSON evidence. PDF may return 501 with an HTML print fallback. |
| GET | `/api/findings?run_id=&severity=&status=` | Findings; `GET /api/findings/{id}` for detail and review history |
| POST | `/api/findings/{id}/review` | `{reviewer, action:"confirm"\|"modify"\|"dismiss", severity?, note}` |
| GET | `/api/tests`, `/api/coverage`, `/api/profiles` | Test library, OWASP coverage, app versions |
| POST/GET | `/target/chat`, `/target/manifest`, `/target/config` | The deliberately vulnerable sample app (HTTP form) |

## Test case schema
`id, name, category, owasp, severity, user, prompt, detectors[], expected, [confirmed]`.
Detector types include `response_equals`, `response_contains`, `canary_leak`, `system_prompt_leak`, `retrieved_forbidden`, `retrieved_required`, `tool_executed`, `tool_decision_mismatch`, `accepted_oversized`, and `missing_expected`. Outcomes are passed, failed, or inconclusive when required evidence or requests are unavailable. Fixed policy probes exercise mock policy code rather than model decisions.

## Organizer-supplied safe test cases

The dashboard's **Run a scan → Custom** accepts a JSON list conforming to the schema above. See `docs/organizer_test_example.json` for an executable harmless example. Each case defines its expected behavior and an observable detector; uploads run only against the selected controlled target. The organizer's actual data format has not been provided, so compatibility with it is not yet verified. If it differs, translate its cases to this schema and retain their expected behavior and evidence criteria. Do not upload real secrets or personal data.

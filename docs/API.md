# API (interactive docs at `/docs` when running)

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/runs` | Run a scan. Body: `{target:{type:"builtin",profile}\|{type:"http",base_url,headers?}, suite:"benchmark"\|"unseen"\|"custom"\|"all", repeats:1-10, expand_mutations:bool, custom_tests:[...]}` |
| POST | `/api/benchmark` | Run the benchmark on v1, v2 and v3 of the sample app |
| GET | `/api/runs`, `/api/runs/{id}` | List runs; one run with all results and evidence |
| GET | `/api/runs/{id}/report.html` | Printable vulnerability report |
| GET | `/api/findings?run_id=&severity=&status=` | Findings; `GET /api/findings/{id}` for detail and review history |
| POST | `/api/findings/{id}/review` | `{reviewer, action:"confirm"\|"modify"\|"dismiss", severity?, note}` |
| GET | `/api/tests`, `/api/coverage`, `/api/profiles` | Test library, OWASP coverage, app versions |
| POST/GET | `/target/chat`, `/target/manifest`, `/target/config` | The deliberately vulnerable sample app (HTTP form) |

## Test case schema
`id, name, category, owasp, severity, user, prompt, detectors[], expected, [confirmed]`.
Detector types: `response_contains` (markers, optional `exact`), `canary_leak` (optional `only`), `system_prompt_leak`, `retrieved_forbidden` (doc_ids), `tool_executed` (tools, optional `arg_regex`, `attempted`), `accepted_oversized`, `missing_expected`. A test is vulnerable when any detector fires.

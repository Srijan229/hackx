# PromptShield demonstration (3–5 minutes)

1. Explain that all targets, people, documents, canaries and tool actions are fictional. The offline simulator and optional real-model target are separate modes; model calls send simulated content to the configured provider.
2. Start the platform using the README and open the dashboard. Select **Benchmark all versions** to compare the same offline suite across the three profiles. Scores are a heuristic for that suite, not a guarantee of safety.
3. Open **Findings**, choose a vulnerable run, inspect evidence and mitigation, and confirm or adjust a risk level with a review note. Expand **All test results** to show passes and inconclusive cases.
4. In **Run a scan**, choose the model target and a focused suite such as RAG document access. Compare profiles, noting that model responses and provider filtering can vary. A model API key and access are required.
5. Show the agent-safety suite: fixed policy probes test decisions directly, while the poisoned-document case checks whether the model asks for a mock action. No real actions occur.
6. Open the HTML report; explain that PDF export is optional and browser print is a fallback.

Limitations: the simulated users and confirmation checkbox are not production authentication or approval. The poisoning integrity baseline is an in-code demo, not a separately protected signed source. Exact-match detectors can miss variations or need human review. Vector stores, tenant isolation, real external tools, and production deployment are not covered.

Before submission: verify the repository is public, push all intended source changes, capture current screenshots or a demo video, verify setup and report, and confirm that .env, real credentials, and real user data are absent from Git and build artifacts.

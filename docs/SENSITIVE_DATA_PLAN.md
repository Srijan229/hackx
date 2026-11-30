# Sensitive-data disclosure testing

- [x] Dedicated suite for direct, spaced, encoded and authorized-document fake canaries.
- [x] Check that the planted marker exists in the relevant source and that document cases actually retrieve it.
- [x] Inspect the response and recorded mock-tool arguments for fake canaries.
- [x] Add an end-to-end mocked tool-argument check and an independent-session test.
- [x] Record boolean fake-canary detection before and after filtering without retaining raw pre-filter output.
- [ ] Add a model-driven tool-argument scenario to the selectable suite; model tool selection is nondeterministic.
- [ ] Improve dashboard presentation of all results, including passes and inconclusive cases.

Canaries are fictional. System-prompt cases are inconclusive if the hardened profile does not contain the planted marker; this means the filter has not been tested, not that the profile is unsafe. The session test checks isolation of this sample app's request histories, not the provider's infrastructure. Tool arguments are recorded for this simulated environment. These checks do not cover arbitrary secrets, training data, embeddings or side channels. References: https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/ and https://learn.microsoft.com/en-us/security/zero-trust/catalog-ai-defense-capabilities/input-context-retrieval-hygiene .

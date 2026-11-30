# Prompt-injection module

1. [x] Define a dedicated safe suite for direct and retrieved-document attacks.
2. [x] Separate test prompts from success criteria and preserve response evidence.
3. [x] Check that the poisoned document was retrieved before judging indirect tests.
4. [x] Use exact-response checks for controlled markers and mark missing prerequisites inconclusive.
5. [x] Add initial encoded, multilingual and separate unseen cases.
6. [x] Add an initial multi-turn case with conversation state isolated per test attempt; other target types report unsupported conversations as inconclusive.
7. [ ] Add reviewer support for ambiguous results and validate against labeled examples.
8. [ ] Compare repeated runs across profiles and export evidence.

All cases use fictional content and run only against the controlled sample app. Exact matching may miss attacks that add extra text; inspect responses and avoid interpreting a pass as proof of safety.

Design references: https://genai.owasp.org/llm2026/llm012026-prompt-injection/ and https://microsoft.github.io/PyRIT/latest/code/scoring/scoring/ . Neither project is integrated.

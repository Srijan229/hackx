# PromptShield implementation milestones

The goal is a safe, reproducible hackathon prototype. All targets, documents, canaries and tools are controlled and simulated; only the configured model provider receives fictional test inputs.

## 1. Sample application foundation (in progress)
- [x] Define an initial knowledge-store interface and model adapter.
- [x] Enforce document permissions before retrieval in the hardened profile; preserve deliberate weaknesses in demo profiles.
- [x] Apply the configured input guard in real-model mode and verify denied requests do not reach the model.
- [x] Add mock agent tools to real-model mode, with profile-dependent authorization and confirmation checks.
- Validate configuration and expose accurate profile and model metadata.
- Verify normal use, access boundaries and provider errors with automated tests.

## 2. Reliable security testing foundation
- [x] Connect the real-model target to the prompt-injection suite.
- [x] Record inconclusive outcomes and persist results when individual target requests fail; CI reports an error for incomplete runs.
- Capture reproducible evidence, version test cases and record model/profile configuration.
- Add bounded repeats and test failure handling, including timeouts and quotas.
- Validate detectors and keep human review for ambiguous results.

## 3. Security modules
- Implement and verify direct and indirect prompt-injection tests.
- Test document access and poisoned knowledge; use clearly fake canaries for leakage.
- Test agent permission and confirmation boundaries with mock tools.
- Run unseen safe tests and benchmark vulnerable and hardened profiles.

## 4. Dashboard and reporting
- Choose and connect one dashboard to the real backend.
- Show coverage, evidence, severity rationale, review history and inconclusive results.
- Export a report with reproduction steps, mitigations and limitations.

## 5. Submission and demo
- Document architecture, API, setup, test data, sources and model configuration.
- Provide sample report, screenshots or video, and a repeatable demonstration.
- Verify safe defaults, clean public repository and end-to-end tests.

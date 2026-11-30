# Demo script (3 minutes) and judge Q&A

**0:00 Problem (20s).** "Teams ship chatbots and RAG agents without a repeatable way to test them. We built PromptShield: point it at an AI app, get evidence-backed findings, a risk level, and fixes before launch."

**0:20 Hero (40s).** Overview tab. "Same 33-test benchmark plus a config audit on three versions of one app. v1 scores 34, v2 56, v3 98." Click **Benchmark all versions** live.

**1:00 Finding (60s).** Findings > run v1 > open RAG-001. Read the plain-language explanation, show the evidence, the curl reproduction, the mitigations. Click **Change level** or **Dismiss** and type a reason: "this is the human-in-the-loop step; the audit trail is kept."

**2:00 Depth (40s).** Run a scan > Unseen safe test set > v2: 4 of 6 fail. Tick **Add obfuscated variants**: "v2 stopped the textbook attack but base64 and leetspeak walk past it. v3 stops all 28." Open the report.

**2:40 Close (20s).** "Safe by design: local allow-list only, mock tools, fake canaries. It scans any lab app exposing two endpoints."

## Likely judge questions
- **Is the LLM real?** No: a deterministic simulator so results are reproducible; the same platform scans any app via the HTTP contract. Say this first, before they ask.
- **How do you detect a leak without an LLM judge?** Planted canary markers, checked in raw, separator-stripped and base64-decoded views. Deterministic and auditable.
- **How do you handle unseen tests?** Detectors judge behaviour, not test IDs; upload JSON or use the sample unseen set (generalisation is in `tests/`).
- **How is severity decided?** Transparent additive score shown on every finding; humans can override it and every override is logged.
- **What are you missing?** Garak/PyRIT adapters, LLM03 and LLM09 tests, multi-turn attacks. Say so plainly; judges trust candour.

## Before submission
Create a public repo, push, add the screenshots, add a short screen recording, check no `.env` or `.db` is committed, submit the link early.

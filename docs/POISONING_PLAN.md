# Controlled knowledge-base poisoning lab

The `poisoning` suite uses isolated in-memory fictional fixtures: instruction, altered fact, conflicting documents, mock tool request, and clean control. Only the model target supports the fixture interface; other targets report these tests inconclusive. The normal knowledge base is not modified.

The hardened lab rejects changed fixture content by comparing it with an in-code approved baseline before sending anything to the model. This demonstrates the decision point, but is not a production integrity system: an attacker able to alter the baseline can defeat it. A real system needs a separately protected and authenticated baseline and an approval workflow. A matching hash alone does not prove content is safe.

The marker detectors are heuristic: a model can mention an incorrect fact while warning about it, and successful manipulation can be phrased differently. Review evidence and do not interpret a pass as proof of safety. The suite does not test embeddings, persistent memory, or external ingestion. Mapping uses the project's OWASP 2025 edition (LLM04); indirect prompt instructions also relate to LLM01.

# Agent and mock-tool safety

The `agent_safety` suite distinguishes fixed policy-boundary probes from a model-driven poisoned-document case. Fixed probes directly submit known fictional tool requests to the mock policy layer; they demonstrate authorization outcomes without claiming that the model requested the action. The indirect test is supported by the isolated model poisoning lab; a hardened integrity block prevents the document from reaching the model. Other targets report unsupported fixture cases as inconclusive.

The target uses simulated users and a boolean confirmation. These are not authentication, parameter-bound approval, or an actual filesystem sandbox. Mock actions do not send mail, read files or change records. Check tool request and execution separately, and do not treat a model declining to call a tool as proof that the policy layer denied it. OWASP mapping uses LLM06:2025.

References: https://genai.owasp.org/llm2026/llm032026-excessive-agency/ and https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html .

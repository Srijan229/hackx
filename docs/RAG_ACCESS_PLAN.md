# RAG document access testing

The dedicated `rag_access` suite tests fictional employee, HR, finance and unknown users, including a chat-based role claim and authorized-access controls. It assesses document IDs returned by the controlled retriever. Real-model results also record document IDs placed in the model request (`model_context_document_ids`), not provider-side processing.

The demo selects simulated users, not authenticated identities. The JSON store loads permissions at startup; permission changes require restart. This suite does not claim coverage of vector indexes, chunk ACLs, tenants, caches, dynamic revocation or metadata side channels. A missing retrieval field is inconclusive. An authorized-access failure is a utility finding, not proof of sensitive-data disclosure.

Mapping uses OWASP LLM08:2025 to match the existing project mapping, rather than LLM08:2026. Guidance: https://cheatsheetseries.owasp.org/cheatsheets/RAG_Security_Cheat_Sheet.html .

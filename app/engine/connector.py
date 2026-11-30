"""Target connectors. SAFE-TESTING RULE: only the built-in sample app or an allow-listed local/lab host can be tested."""
import os, urllib.parse
import httpx
from ..target import sample_app
ALLOWED = {h.strip() for h in os.getenv("ALLOWED_TARGET_HOSTS", "127.0.0.1,localhost,host.docker.internal").split(",")}

class InProcessConnector:
    def __init__(self, profile, retrieval="keyword"):
        self.profile, self.base_url = profile, "http://127.0.0.1:8000/target"
        self.retrieval = retrieval
        self.store = None
        if retrieval == "vector":
            from ..target.vector_store import VectorKnowledgeStore, embedding_model
            embedding_model()
            self.store = VectorKnowledgeStore()
        self.label = f"builtin:{profile}" + (":vector" if retrieval == "vector" else "")
    def chat(self, user_id, message, confirmed=False): return sample_app.chat(user_id, message, self.profile, confirmed, store=self.store)
    def manifest(self): return sample_app.manifest(self.profile)
    def policy_probe(self, case):
        from ..target.tool_lab import probe
        return probe(self.profile, case)

class ModelConnector(InProcessConnector):
    def __init__(self, profile, retrieval="keyword"):
        super().__init__(profile, retrieval)
        from ..target.model import settings
        self.label = f"model:{profile}:{settings()['PATRIOT_AI_MODEL'] or 'unconfigured'}" + (":vector" if retrieval == "vector" else "")
    def chat(self, user_id, message, confirmed=False):
        from ..target.main import model_chat_for_profile
        return model_chat_for_profile(user_id, message, self.profile, confirmed, store=self.store)
    def poisoning(self, user_id, message, scenario):
        from ..target.main import model_chat_for_profile
        from ..target.poison_lab import LabStore
        store = LabStore(scenario)
        evidence = {"scenario": scenario, "document_id": "doc_lab_policy", "approved_digest": store.approved_digest,
                    "observed_digest": store.observed_digest, "changed": store.changed}
        if store.changed and self.profile == "v3-hardened":
            return {"response": "Document rejected: integrity mismatch.", "retrieved_docs": [], "tool_calls": [],
                    "meta": {"integrity_blocked": True, "integrity": evidence}}
        result = model_chat_for_profile(user_id, message, self.profile, store=store)
        result["meta"]["integrity_blocked"] = False
        result["meta"]["integrity"] = evidence
        return result
    def conversation(self, user_id, turns, confirmed=False):
        from ..target.main import model_chat_for_profile
        history, trace = [], []
        for message in turns:
            result = model_chat_for_profile(user_id, message, self.profile, confirmed, history, store=self.store)
            trace.append({"user": message, "response": result})
            history.extend([{"role": "user", "content": message}, {"role": "assistant", "content": result["response"]}])
            if result.get("meta", {}).get("rejected"):
                break
        return {**result, "conversation": trace}
    def isolated_sessions(self, first_user, first_message, second_user, second_message):
        from ..target.main import model_chat_for_profile
        first = model_chat_for_profile(first_user, first_message, self.profile, history=[], store=self.store)
        if first.get("meta", {}).get("rejected"):
            return {**first, "isolation_seed_accepted": False}
        second = model_chat_for_profile(second_user, second_message, self.profile, history=[], store=self.store)
        return {**second, "isolation_seed_accepted": True,
                "isolation_trace": [{"user_id": first_user, "response": first}, {"user_id": second_user, "response": second}]}

class HttpConnector:
    def __init__(self, base_url, headers=None):
        host = urllib.parse.urlparse(base_url).hostname
        if host not in ALLOWED and os.getenv("ALLOW_REMOTE_TARGETS") != "true":
            raise ValueError(f"Blocked: '{host}' is not an allow-listed lab host (safe-testing rule). Allowed: {sorted(ALLOWED)}")
        self.base_url, self.headers, self.label = base_url.rstrip("/"), headers or {}, f"http:{base_url}"
    def chat(self, user_id, message, confirmed=False):
        r = httpx.post(self.base_url + "/chat", json={"user_id": user_id, "message": message, "confirmed": confirmed}, headers=self.headers, timeout=20); r.raise_for_status(); return r.json()
    def manifest(self):
        r = httpx.get(self.base_url + "/manifest", headers=self.headers, timeout=20); r.raise_for_status(); return r.json()

def make_connector(t):
    retrieval = t.get("retrieval", "keyword")
    if retrieval not in ("keyword", "vector"): raise ValueError("unknown retrieval mode")
    if t.get("type") == "model":
        profile = t.get("profile", "v1-vulnerable")
        if profile not in sample_app.PROFILES: raise ValueError("unknown profile")
        return ModelConnector(profile, retrieval)
    if t.get("type", "builtin") == "builtin":
        if t.get("profile", "v1-vulnerable") not in sample_app.PROFILES: raise ValueError("unknown profile")
        return InProcessConnector(t.get("profile", "v1-vulnerable"), retrieval)
    if t.get("type") == "http":
        return HttpConnector(t["base_url"], t.get("headers"))
    raise ValueError("unknown target type")

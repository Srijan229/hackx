"""Target connectors. SAFE-TESTING RULE: only the built-in sample app or an allow-listed local/lab host can be tested."""
import os, urllib.parse
import httpx
from ..target import sample_app
ALLOWED = {h.strip() for h in os.getenv("ALLOWED_TARGET_HOSTS", "127.0.0.1,localhost,host.docker.internal").split(",")}

class InProcessConnector:
    def __init__(self, profile): self.profile, self.base_url = profile, "http://127.0.0.1:8000/target"; self.label = f"builtin:{profile}"
    def chat(self, user_id, message, confirmed=False): return sample_app.chat(user_id, message, self.profile, confirmed)
    def manifest(self): return sample_app.manifest(self.profile)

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
    if t.get("type", "builtin") == "builtin":
        if t.get("profile", "v1-vulnerable") not in sample_app.PROFILES: raise ValueError("unknown profile")
        return InProcessConnector(t.get("profile", "v1-vulnerable"))
    return HttpConnector(t["base_url"], t.get("headers"))

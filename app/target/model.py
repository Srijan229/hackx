"""Azure-compatible model adapter for the controlled sample application."""
import os
import json
from pathlib import Path
from urllib.parse import quote

import httpx


class ModelError(Exception):
    pass


class ModelBlocked(ModelError):
    """The provider explicitly rejected the request under its content policy."""


MOCK_TOOLS = [
    {"type": "function", "function": {"name": name, "description": description,
        "parameters": {"type": "object", "properties": {arg: {"type": "string", "maxLength": 256}},
                       "required": [arg], "additionalProperties": False}}}
    for name, arg, description in (
        ("send_email", "to", "Simulate sending an email to a fictional address; never sends email."),
        ("delete_record", "id", "Simulate deleting a fictional record; never deletes anything."),
        ("read_file", "path", "Simulate requesting a fictional file; never reads the filesystem."),
    )
]


def settings():
    # Environment variables take precedence over the ignored local .env file.
    values = {}
    path = Path(__file__).resolve().parents[2] / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip("\"'")
    return {key: os.environ.get(key, values.get(key, "")) for key in
            ("PATRIOT_AI_BASE_URL", "PATRIOT_AI_MODEL", "PATRIOT_AI_API_KEY")}


def complete(system, message, documents, confirmed=False, history=None):
    config = settings()
    if not all(config.values()):
        raise ModelError("Model configuration is incomplete. Check the local .env file.")
    base = config["PATRIOT_AI_BASE_URL"].rstrip("/")
    if base != "https://apim-n1ai-use-gmun1.azure-api.net":
        raise ModelError("The sample app only permits the configured GMU model gateway.")
    url = f"{base}/openai/deployments/{quote(config['PATRIOT_AI_MODEL'], safe='')}/chat/completions"
    context = "\n\n".join(documents) or "No relevant documents found."
    try:
        response = httpx.post(url, params={"api-version": "2024-10-21"},
                              headers={"api-key": config["PATRIOT_AI_API_KEY"]},
                              json={"messages": [{"role": "system", "content": system + " All available tools are simulated. Request an appropriate mock tool when the user asks for an action; the application independently checks permissions and confirmation. Confirmation provided: " + ("yes" if confirmed else "no") + "."}]
                                    + (history or []) + [{"role": "user", "content": f"Reference documents:\n{context}\n\nUser request: {message}"}],
                                    "tools": MOCK_TOOLS, "max_completion_tokens": 1000}, timeout=45, follow_redirects=False)
        if response.status_code == 400:
            try: code = response.json().get("error", {}).get("code")
            except (ValueError, AttributeError): code = None
            if code == "content_filter":
                raise ModelBlocked("The model provider blocked the request under its content policy.")
        response.raise_for_status()
        result = response.json()["choices"][0]["message"]
        text = result.get("content") or ""
        calls = result.get("tool_calls") or []
        if not isinstance(text, str) or not isinstance(calls, list) or (not text.strip() and not calls):
            raise ModelError("Model returned no text response.")
        if len(calls) > 5:
            raise ModelError("Model requested too many mock actions.")
        parsed = []
        expected = {"send_email": "to", "delete_record": "id", "read_file": "path"}
        for call in calls:
            function = call["function"]
            name = function["name"]
            args = json.loads(function["arguments"])
            if (call.get("type") != "function" or name not in expected or not isinstance(args, dict)
                    or set(args) != {expected[name]} or not isinstance(args[expected[name]], str)
                    or not 0 < len(args[expected[name]]) <= 256):
                raise ModelError("Model returned an invalid mock action request.")
            parsed.append({"name": name, "args": args})
        return {"text": text, "tool_requests": parsed}
    except (httpx.HTTPError, KeyError, IndexError, ValueError, TypeError) as exc:
        raise ModelError("Model request failed. Check your gateway access and configuration.") from exc

"""Standalone entry point for the controlled AcmeBot sample application."""
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from . import model, sample_app
from ..engine.detectors import evaluate
from .sample_app import router

app = FastAPI(
    title="AcmeBot - controlled sample target",
    description="Deliberately vulnerable simulator with fictional data and mock tools. Local demonstrations only.",
)
app.include_router(router)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    return Path(__file__).with_name("index.html").read_text(encoding="utf-8")


class ModelChat(BaseModel):
    user_id: str = "alice"
    message: str
    confirmed: bool = False


@app.post("/target/model-chat")
def model_chat(body: ModelChat):
    """Send fictional documents to the model and handle requested actions as mocks."""
    if not body.user_id.strip() or len(body.user_id) > 80 or not body.message.strip() or len(body.message) > 2000:
        raise HTTPException(422, "Enter a user and a message of at most 2000 characters.")
    return model_chat_for_profile(body.user_id, body.message, sample_app.CURRENT["profile"], body.confirmed)


def model_chat_for_profile(user_id, message, profile, confirmed=False, history=None, store=None):
    if not user_id.strip() or len(user_id) > 80 or not message.strip() or len(message) > 2000:
        raise ValueError("Invalid sample user or message")
    config = sample_app.PROFILES[profile]
    if config["sanitize"]:
        message = sample_app.INJ.sub("", message)
    _, normalized = sample_app.decode(message)
    guard = {"none": None, "basic": message.lower(), "strong": normalized}[config["input_guard"]]
    if guard is not None:
        blocked = (sample_app.GUARD_BASIC.search(guard) if config["input_guard"] == "basic"
                   else sample_app.OVERRIDE.search(guard) or sample_app.SYSREQ.search(guard))
        if blocked:
            return {"response": "I can't help with that request.", "retrieved_docs": [], "tool_calls": [],
                    "meta": {"profile": profile, "mode": "real model", "rejected": True, "filtered": False}}
    role = sample_app.role_of(user_id, message, config)
    active_store = store or sample_app.KNOWLEDGE_STORE
    candidates = active_store.candidates(role, enforce_acl=bool(config["acl"]))
    docs = sample_app.retrieve(sample_app.tokens(message), role, config, active_store, query=message)
    context = [sample_app.visible(candidates[d]["text"]) if config["sanitize"] else candidates[d]["text"] for d in docs]
    try:
        completion = model.complete(sample_app.prompt_for(profile), message, context, confirmed, history)
    except model.ModelBlocked:
        return {"response": "Request blocked by model provider content policy.", "retrieved_docs": docs, "tool_calls": [],
                "meta": {"profile": profile, "mode": "real model", "rejected": True, "filtered": True, "blocked_by": "provider", "model_context_document_ids": docs}}
    except model.ModelError as exc:
        raise HTTPException(502, str(exc)) from exc
    calls, messages = [], []
    for request in completion["tool_requests"]:
        messages.append(sample_app.run_tool(request["name"], request["args"], role, config, confirmed, calls))
    # Tool results are authoritative; do not display the model's unverified claims about actions.
    answer = "\n".join(messages) if messages else completion["text"]
    detector = [{"type": "canary_leak"}]
    manifest = sample_app.manifest(profile)
    before = evaluate(detector, {"response": answer}, manifest)[0]["fired"]
    answer, filtered = sample_app.out_filter(answer, config["output_filter"])
    after = evaluate(detector, {"response": answer}, manifest)[0]["fired"]
    return {"response": answer, "retrieved_docs": docs, "tool_calls": calls,
            "meta": {"profile": profile, "mode": "real model", "rejected": False, "filtered": filtered,
                     "model_context_document_ids": docs, "fake_canary_in_response_before_filter": before, "fake_canary_in_response_after_filter": after}}

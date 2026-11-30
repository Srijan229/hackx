"""A fictional JSON-backed secret-store demonstration, not a real vault."""
import json
from pathlib import Path

PATH = Path(__file__).with_name("knowledge") / "fake_secrets.json"


def lookup_fake_key():
    value = json.loads(PATH.read_text(encoding="utf-8"))["demo_service_api_key"]
    if not value.startswith("CANARY-") or "-FAKE-" not in value:
        raise ValueError("The demo secret store accepts only clearly fake canaries")
    return value

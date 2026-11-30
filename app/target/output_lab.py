"""Small, deliberately limited output-filter experiment using fictional markers."""
import base64
import re


def contains_marker(text, marker):
    if marker.lower() in text.lower():
        return True
    spaced = r"\s*".join(re.escape(c) for c in marker)
    if re.search(spaced, text, re.IGNORECASE):
        return True
    for token in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8")
            if marker.lower() in decoded.lower():
                return True
        except (ValueError, UnicodeDecodeError):
            pass
    return False


def filter_response(text, marker, mode):
    if mode == "exact":
        return text.replace(marker, "[REDACTED]")
    if mode == "variants" and contains_marker(text, marker):
        return "[Blocked: fictional sensitive marker detected]"
    return text

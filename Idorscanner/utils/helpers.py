import re
from urllib.parse import urlparse


def normalize_url(url: str) -> str:
    """Ensure URL has a scheme."""
    url = url.strip()
    if not url.startswith("http"):
        return "https://" + url
    return url


def is_json_response(resp) -> bool:
    ct = resp.headers.get("Content-Type", "")
    return "application/json" in ct


def looks_like_id(value: str) -> bool:
    """Return True if value looks like a numeric ID or UUID."""
    if re.fullmatch(r"\d+", value):
        return True
    uuid_re = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    if re.fullmatch(uuid_re, value, re.IGNORECASE):
        return True
    return False

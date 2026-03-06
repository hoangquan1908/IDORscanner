import re
from urllib.parse import urlparse, urlunparse
from utils.payloads import ID_PAYLOADS, UUID_PAYLOADS


_NUM_RE  = re.compile(r"/(\d+)(?=/|$)")
_UUID_RE = re.compile(
    r"/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$)",
    re.IGNORECASE,
)


def mutate_path(url: str) -> list[tuple]:
    """
    Yield (segment, original_value, payload, mutated_url) for each
    numeric or UUID segment found in the URL path.
    """
    parsed = urlparse(url)
    results = []

    # Numeric segments
    for m in _NUM_RE.finditer(parsed.path):
        original = m.group(1)
        for p in ID_PAYLOADS:
            if p == original:
                continue
            new_path = parsed.path[:m.start()] + f"/{p}" + parsed.path[m.end():]
            new_url = urlunparse(parsed._replace(path=new_path))
            results.append(("path_num", original, p, new_url))

    # UUID segments
    for m in _UUID_RE.finditer(parsed.path):
        original = m.group(1)
        for p in UUID_PAYLOADS:
            if p.lower() == original.lower():
                continue
            new_path = parsed.path[:m.start()] + f"/{p}" + parsed.path[m.end():]
            new_url = urlunparse(parsed._replace(path=new_path))
            results.append(("path_uuid", original, p, new_url))

    return results

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from utils.payloads import ID_KEYS, ID_PAYLOADS, UUID_PAYLOADS
from utils.helpers import looks_like_id


def mutate_query(url: str) -> list[tuple]:
    """
    Yield (param_key, original_value, payload, mutated_url) for each
    query param whose name matches ID_KEYS or whose value looks like an ID.
    """
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)

    results = []
    for k, vals in qs.items():
        original = vals[0]
        is_id_key = k.lower() in ID_KEYS
        is_id_val = looks_like_id(original)

        if not (is_id_key or is_id_val):
            continue

        # Choose payload set based on value type
        payloads = ID_PAYLOADS
        if "-" in original and len(original) == 36:
            payloads = UUID_PAYLOADS

        for p in payloads:
            if str(p) == str(original):
                continue
            new_qs = {**qs, k: [p]}
            new_query = urlencode(new_qs, doseq=True)
            new_url = urlunparse(parsed._replace(query=new_query))
            results.append((k, original, p, new_url))

    return results

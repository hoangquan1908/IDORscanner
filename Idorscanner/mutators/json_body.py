import copy
import json
import requests
from utils.helpers import is_json_response, looks_like_id
from utils.payloads import ID_KEYS, ID_PAYLOADS, UUID_PAYLOADS
from utils.http import HEADERS, TIMEOUT


def mutate_json_body(url: str) -> list[tuple]:
    """
    Fetch the URL, walk any JSON response body, and yield
    (json_path, original_value, payload, mutated_body) for each
    field that looks like an object ID.
    """
    results = []

    try:
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
    except requests.RequestException:
        return results

    if not is_json_response(r):
        return results

    try:
        data = r.json()
    except ValueError:
        return results

    def walk(obj, path: str = ""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                cur = f"{path}.{k}" if path else k
                is_id_key = k.lower() in ID_KEYS
                is_id_val = isinstance(v, (str, int)) and looks_like_id(str(v))

                if is_id_key or is_id_val:
                    payloads = ID_PAYLOADS
                    if isinstance(v, str) and "-" in v and len(v) == 36:
                        payloads = UUID_PAYLOADS

                    for p in payloads:
                        if str(p) == str(v):
                            continue
                        clone = copy.deepcopy(data)
                        # Navigate to the right nested object and set value
                        ref = clone
                        parts = cur.split(".")
                        for part in parts[:-1]:
                            ref = ref[part]
                        ref[parts[-1]] = int(p) if isinstance(v, int) else p
                        results.append((cur, v, p, clone))

                walk(v, cur)

        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                walk(item, f"{path}[{i}]")

    walk(data)
    return results

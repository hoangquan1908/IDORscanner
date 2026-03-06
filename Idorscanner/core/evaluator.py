import json


def is_idor(baseline: tuple, current: tuple, threshold: float = 0.05) -> bool:
    """
    Determine if a response indicates a potential IDOR.

    Logic:
    - Status codes must match (both 200-range)
    - Body length must be within `threshold` (5%) of baseline
    - If body is identical to baseline -> NOT idor (same content returned)
    - If status is 403/401 -> blocked, not idor
    """
    base_code, base_len, base_body = baseline
    cur_code, cur_len, cur_body = current

    # Request failed entirely
    if cur_code == -1 or base_code == -1:
        return False

    # Baseline itself failed
    if base_code not in range(200, 300):
        return False

    # Server blocked or auth required
    if cur_code in (401, 403, 404):
        return False

    # Status codes must match
    if base_code != cur_code:
        return False

    # Identical body = same object returned, not a different one
    if base_body and base_body == cur_body:
        return False

    # Body length similarity check
    if base_len == 0:
        return cur_len > 0

    diff = abs(cur_len - base_len) / base_len
    return diff <= threshold


def similarity_score(baseline: tuple, current: tuple) -> float:
    """Return body length similarity ratio (0.0 - 1.0)."""
    _, base_len, _ = baseline
    _, cur_len, _ = current
    if base_len == 0 and cur_len == 0:
        return 1.0
    if base_len == 0:
        return 0.0
    diff = abs(cur_len - base_len) / base_len
    return max(0.0, 1.0 - diff)

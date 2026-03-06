import requests
from requests import Response
from utils.http import HEADERS, TIMEOUT


def _session(extra_headers: dict = None, cookies: dict = None) -> requests.Session:
    s = requests.Session()
    s.headers.update(HEADERS)
    if extra_headers:
        s.headers.update(extra_headers)
    if cookies:
        s.cookies.update(cookies)
    return s


def send_get(
    url: str,
    extra_headers: dict = None,
    cookies: dict = None,
    allow_redirects: bool = True,
) -> tuple[int, int, str]:
    """
    Returns (status_code, body_length, body_text).
    Returns (-1, 0, "") on network error.
    """
    try:
        s = _session(extra_headers, cookies)
        r = s.get(url, timeout=TIMEOUT, allow_redirects=allow_redirects)
        return r.status_code, len(r.text), r.text
    except requests.RequestException:
        return -1, 0, ""


def send_post(
    url: str,
    body: dict,
    extra_headers: dict = None,
    cookies: dict = None,
) -> tuple[int, int, str]:
    """
    POST JSON body. Returns (status_code, body_length, body_text).
    """
    try:
        s = _session(extra_headers, cookies)
        s.headers["Content-Type"] = "application/json"
        r = s.post(url, json=body, timeout=TIMEOUT)
        return r.status_code, len(r.text), r.text
    except requests.RequestException:
        return -1, 0, ""

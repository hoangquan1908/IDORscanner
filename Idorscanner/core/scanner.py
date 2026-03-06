import json
import os
from datetime import datetime
from colorama import Fore, Style, init

from core.requester import send_get, send_post
from core.evaluator import is_idor
from mutators.query import mutate_query
from mutators.path import mutate_path
from mutators.json_body import mutate_json_body

init(autoreset=True)

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "output")


def _log_finding(tag: str, detail: str):
    print(f"  {Fore.RED}[IDOR]{Style.RESET_ALL} [{Fore.YELLOW}{tag}{Style.RESET_ALL}] {detail}")


def _log_info(msg: str):
    print(f"  {Fore.CYAN}[~]{Style.RESET_ALL} {msg}")


def _log_ok(msg: str):
    print(f"  {Fore.GREEN}[+]{Style.RESET_ALL} {msg}")


def scan(
    url: str,
    extra_headers: dict = None,
    cookies: dict = None,
    exploit: bool = False,
    output_file: str = None,
) -> list[dict]:
    """
    Run a full IDOR scan on a single URL.
    Returns list of finding dicts.
    """
    findings = []

    print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
    print(f"  Target : {url}")
    print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")

    # Baseline
    baseline = send_get(url, extra_headers=extra_headers, cookies=cookies)
    base_code, base_len, _ = baseline

    if base_code == -1:
        print(f"  {Fore.RED}[!] Failed to reach target. Skipping.{Style.RESET_ALL}")
        return findings

    _log_ok(f"Baseline: HTTP {base_code}, {base_len} bytes")

    # --- Query params ---
    mutations = mutate_query(url)
    if mutations:
        _log_info(f"Testing {len(mutations)} query mutations...")
        for k, original, payload, mutated_url in mutations:
            res = send_get(mutated_url, extra_headers=extra_headers, cookies=cookies)
            if is_idor(baseline, res):
                _log_finding("QUERY", f"?{k}={original} → {payload}  ({mutated_url})")
                finding = {
                    "type": "QUERY",
                    "url": url,
                    "mutated_url": mutated_url,
                    "param": k,
                    "original": original,
                    "payload": payload,
                    "status": res[0],
                    "length": res[1],
                }
                findings.append(finding)
                if exploit:
                    _run_exploit(url, "query", k, extra_headers, cookies, findings)
    else:
        _log_info("No query param mutations applicable.")

    # --- Path params ---
    mutations = mutate_path(url)
    if mutations:
        _log_info(f"Testing {len(mutations)} path mutations...")
        for seg, original, payload, mutated_url in mutations:
            res = send_get(mutated_url, extra_headers=extra_headers, cookies=cookies)
            if is_idor(baseline, res):
                _log_finding("PATH", f"{original} → {payload}  ({mutated_url})")
                finding = {
                    "type": "PATH",
                    "url": url,
                    "mutated_url": mutated_url,
                    "segment": seg,
                    "original": original,
                    "payload": payload,
                    "status": res[0],
                    "length": res[1],
                }
                findings.append(finding)
                if exploit:
                    _run_exploit(url, "path", original, extra_headers, cookies, findings)
    else:
        _log_info("No path param mutations applicable.")

    # --- JSON body ---
    mutations = mutate_json_body(url)
    if mutations:
        _log_info(f"Testing {len(mutations)} JSON body mutations...")
        for json_path, original, payload, body in mutations:
            res = send_post(url, body, extra_headers=extra_headers, cookies=cookies)
            if is_idor(baseline, res):
                _log_finding("JSON", f"{json_path}: {original} → {payload}")
                finding = {
                    "type": "JSON",
                    "url": url,
                    "json_path": json_path,
                    "original": original,
                    "payload": payload,
                    "body": body,
                    "status": res[0],
                    "length": res[1],
                }
                findings.append(finding)
    else:
        _log_info("No JSON body mutations applicable.")

    # --- Summary ---
    if findings:
        print(f"\n  {Fore.RED}[!] {len(findings)} potential IDOR finding(s) on {url}{Style.RESET_ALL}")
    else:
        print(f"\n  {Fore.GREEN}[✓] No IDOR detected on {url}{Style.RESET_ALL}")

    # --- Save results ---
    _save_results(url, findings, output_file)

    return findings


def _run_exploit(
    url: str,
    mode: str,
    param: str,
    extra_headers: dict,
    cookies: dict,
    findings: list,
):
    """
    Exploit mode: enumerate IDs 1-50 and dump accessible objects.
    """
    from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
    import re

    print(f"\n  {Fore.MAGENTA}[EXPLOIT] Enumerating IDs for {mode}:{param}...{Style.RESET_ALL}")
    dumped = []

    for i in range(1, 51):
        sid = str(i)

        if mode == "query":
            parsed = urlparse(url)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            qs[param] = [sid]
            new_url = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
        elif mode == "path":
            new_url = re.sub(r"/\d+", f"/{sid}", url, count=1)
        else:
            continue

        code, length, body = send_get(new_url, extra_headers=extra_headers, cookies=cookies)
        if code in range(200, 300) and length > 0:
            print(f"    {Fore.GREEN}[{sid}]{Style.RESET_ALL} HTTP {code} — {length} bytes")
            dumped.append({"id": sid, "url": new_url, "status": code, "length": length, "body": body[:500]})

    if dumped:
        print(f"  {Fore.MAGENTA}[EXPLOIT] {len(dumped)} objects enumerated.{Style.RESET_ALL}")
        findings.append({"type": "EXPLOIT_DUMP", "param": param, "objects": dumped})


def _save_results(url: str, findings: list, output_file: str = None):
    """Write findings to a JSON file in output/."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    if output_file:
        path = output_file
    else:
        safe = url.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_")
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(OUTPUT_DIR, f"{safe}_{ts}.json")

    payload = {
        "target": url,
        "timestamp": datetime.now().isoformat(),
        "findings_count": len(findings),
        "findings": findings,
    }

    with open(path, "w") as f:
        json.dump(payload, f, indent=2)

    print(f"  {Fore.CYAN}[*] Results saved → {path}{Style.RESET_ALL}")

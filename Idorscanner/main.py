#!/usr/bin/env python3
"""
idorscanner — IDOR / BOLA Vulnerability Scanner
"""

import sys
import os
import argparse
from colorama import Fore, Style, init

init(autoreset=True)

# Allow running from project root
sys.path.insert(0, os.path.dirname(__file__))

from utils.helpers import normalize_url
from core.scanner import scan


BANNER = (
    f"\n{Fore.CYAN}"
    r"  ___ ____  ___  ____    ____" + "\n"
    r" |_ _|  _ \/ _ \|  _ \  / ___|  ___ __ _ _ __  _ __   ___ _ __" + "\n"
    r"  | || | | | | | | |_) | \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|" + "\n"
    r"  | || |_| | |_| |  _ <   ___) | (_| (_| | | | | | | |  __/ |" + "\n"
    r" |___|____/ \___/|_| \_\ |____/ \___\__,_|_| |_|_| |_|\___|_|" + "\n"
    f"{Style.RESET_ALL}\n"
    "  IDOR / BOLA Scanner v2.0  —  For authorized testing only\n"
)


def parse_headers(raw: list[str]) -> dict:
    """Parse 'Key: Value' header strings into a dict."""
    headers = {}
    for h in raw or []:
        if ":" in h:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()
    return headers


def parse_cookies(raw: str) -> dict:
    """Parse 'key=value; key2=value2' cookie string."""
    cookies = {}
    if not raw:
        return cookies
    for part in raw.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            cookies[k.strip()] = v.strip()
    return cookies


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        prog="idorscanner",
        description="IDOR / BOLA vulnerability scanner",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument("-u", "--url",
        help="Single target URL\n  e.g. https://example.com/api/user/1")
    parser.add_argument("-l", "--list",
        help="File containing one URL per line")
    parser.add_argument("-H", "--header", action="append", metavar="HEADER",
        help="Custom header (repeatable)\n  e.g. -H 'Authorization: Bearer TOKEN'")
    parser.add_argument("-c", "--cookies",
        help="Cookie string\n  e.g. 'session=abc123; token=xyz'")
    parser.add_argument("--exploit", action="store_true",
        help="Enable exploit mode: enumerate IDs 1-50 after detection")
    parser.add_argument("-o", "--output",
        help="Output JSON file path (default: auto-generated in output/)")
    parser.add_argument("--threshold", type=float, default=0.05,
        help="Response length similarity threshold (default: 0.05 = 5%%)")

    args = parser.parse_args()

    if not args.url and not args.list:
        parser.print_help()
        sys.exit(1)

    extra_headers = parse_headers(args.header)
    cookies = parse_cookies(args.cookies)

    # Patch threshold into evaluator
    import core.evaluator as ev
    _orig_is_idor = ev.is_idor
    def _patched(b, c, threshold=args.threshold):
        return _orig_is_idor(b, c, threshold)
    ev.is_idor = _patched

    targets = []
    if args.url:
        targets.append(normalize_url(args.url))

    if args.list:
        if not os.path.exists(args.list):
            print(f"{Fore.RED}[!] File not found: {args.list}{Style.RESET_ALL}")
            sys.exit(1)
        with open(args.list) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(normalize_url(line))

    if not targets:
        print(f"{Fore.RED}[!] No valid targets.{Style.RESET_ALL}")
        sys.exit(1)

    print(f"{Fore.CYAN}[*] Targets loaded : {len(targets)}{Style.RESET_ALL}")
    if extra_headers:
        print(f"{Fore.CYAN}[*] Custom headers : {list(extra_headers.keys())}{Style.RESET_ALL}")
    if cookies:
        print(f"{Fore.CYAN}[*] Cookies        : {list(cookies.keys())}{Style.RESET_ALL}")
    if args.exploit:
        print(f"{Fore.MAGENTA}[*] Exploit mode   : ON (ID range 1-50){Style.RESET_ALL}")

    all_findings = []
    for url in targets:
        findings = scan(
            url,
            extra_headers=extra_headers,
            cookies=cookies,
            exploit=args.exploit,
            output_file=args.output if len(targets) == 1 else None,
        )
        all_findings.extend(findings)

    print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
    total = len([f for f in all_findings if f.get("type") != "EXPLOIT_DUMP"])
    if total:
        print(f"  {Fore.RED}[!] Total IDOR findings : {total}{Style.RESET_ALL}")
    else:
        print(f"  {Fore.GREEN}[✓] No IDOR vulnerabilities detected.{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")


if __name__ == "__main__":
    main()

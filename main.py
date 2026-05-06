#!/usr/bin/env python3
"""
Web Vulnerability Scanner – Entry Point
========================================
Detects SQL Injection and XSS vulnerabilities.

Usage:
    python main.py <url> [options]

Examples:
    python main.py https://example.com
    python main.py https://example.com --output report.html
    python main.py https://example.com --delay 1.5 --timeout 15
    python main.py https://example.com --output results.json --verbose

⚠  LEGAL NOTICE: Only scan websites you own or have written permission to test.
"""

import sys
import argparse

# ── Dependency check ──────────────────────────────────────────────────────────
try:
    import requests          # noqa: F401
    from bs4 import BeautifulSoup  # noqa: F401
except ImportError:
    print("[!] Missing dependencies. Run:  pip install -r requirements.txt")
    sys.exit(1)

from scanner.core import VulnScanner
from scanner.findings import Colors


# ── Banner ────────────────────────────────────────────────────────────────────

def print_banner() -> None:
    C = Colors
    print(f"""{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════════════╗
║         Web Vulnerability Scanner v1.0               ║
║         SQLi + XSS Detection Engine                  ║
╚══════════════════════════════════════════════════════╝{C.RESET}
{C.YELLOW}⚠  Only scan sites you own or have written permission to test.{C.RESET}
""")


# ── CLI ───────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln_scanner",
        description="Web Vulnerability Scanner – SQLi & XSS Detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python main.py https://example.com
  python main.py https://example.com --output report.html
  python main.py https://example.com --output results.json
  python main.py https://example.com --delay 1.0 --timeout 15 --verbose

⚠  LEGAL NOTICE: Only test websites you own or have written permission to scan.
        """,
    )
    parser.add_argument("url",
                        help="Target URL (e.g. https://example.com)")
    parser.add_argument("--delay", type=float, default=0.5, metavar="SEC",
                        help="Delay between requests in seconds (default: 0.5)")
    parser.add_argument("--timeout", type=int, default=10, metavar="SEC",
                        help="Request timeout in seconds (default: 10)")
    parser.add_argument("--output", metavar="FILE",
                        help="Save report to FILE (.html or .json)")
    parser.add_argument("--verbose", action="store_true",
                        help="Print every request being made")
    return parser


def normalise_url(raw: str) -> str:
    if not raw.startswith(("http://", "https://")):
        return "https://" + raw
    return raw


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    print_banner()

    target  = normalise_url(args.url)
    scanner = VulnScanner(
        target=target,
        delay=args.delay,
        timeout=args.timeout,
        verbose=args.verbose,
    )

    try:
        scanner.scan()
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[!] Scan interrupted by user.{Colors.RESET}")

    # ── Save report ──────────────────────────────────────────────────────────
    if args.output:
        if args.output.endswith(".json"):
            scanner.save_report("json", args.output)
        else:
            out = args.output if args.output.endswith(".html") else args.output + ".html"
            scanner.save_report("html", out)


if __name__ == "__main__":
    main()

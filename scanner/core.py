"""
scanner/core.py
===============
VulnScanner — top-level orchestrator that wires together the
HTTP client, crawler, SQLi detector, XSS detector, and reporters.
"""

from __future__ import annotations

import time
import urllib.parse
from datetime import datetime
from typing import List

from .http_client import HttpClient
from .crawler     import Crawler
from .findings    import Finding, FindingPrinter, Colors
from payloads.sqli import SQLiDetector
from payloads.xss  import XSSDetector
from reports.html_report import HTMLReporter
from reports.json_report import JSONReporter


class VulnScanner:
    """Main scanning engine."""

    def __init__(
        self,
        target:  str,
        delay:   float = 0.5,
        timeout: int   = 10,
        verbose: bool  = False,
    ) -> None:
        self.target     = target.rstrip("/")
        self.delay      = delay
        self.verbose    = verbose
        self.start_time = datetime.now()
        self.findings:  List[Finding] = []

        # Shared components
        self._client   = HttpClient(timeout=timeout, verbose=verbose)
        self._crawler  = Crawler(self._client)
        self._sqli     = SQLiDetector(self._client, self.findings, delay)
        self._xss      = XSSDetector(self._client, self.findings, delay)
        self._printer  = FindingPrinter()

    # ── Public ────────────────────────────────────────────────────────────────

    def scan(self) -> List[Finding]:
        """Run all scan phases and print a summary. Returns list of findings."""
        C = Colors
        print(f"{C.BOLD}[*] Target   :{C.RESET} {self.target}")
        print(f"{C.BOLD}[*] Started  :{C.RESET} {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{C.BOLD}[*] Delay    :{C.RESET} {self.delay}s between requests\n")

        # Phase 1 — Crawl
        print(f"{C.CYAN}[Phase 1] Crawling target for forms and parameterised URLs...{C.RESET}")
        forms      = self._crawler.get_forms(self.target)
        param_urls = self._crawler.get_param_urls(self.target)

        # Also include target itself if it has a query string
        parsed = urllib.parse.urlparse(self.target)
        if parsed.query and self.target not in param_urls:
            param_urls.append(self.target)

        print(f"  Found {len(forms)} form(s)  |  {len(param_urls)} URL(s) with params")

        # Phase 2 — SQL Injection
        print(f"\n{C.CYAN}[Phase 2] Testing for SQL Injection...{C.RESET}")
        if param_urls:
            print(f"  → Testing {len(param_urls)} URL(s)")
            for url in param_urls:
                self._sqli.test_url(url)

        if forms:
            print(f"  → Testing {len(forms)} form(s)")
            for form in forms:
                self._sqli.test_form(form)

        # Phase 3 — XSS
        print(f"\n{C.CYAN}[Phase 3] Testing for Cross-Site Scripting (XSS)...{C.RESET}")
        if param_urls:
            print(f"  → Testing {len(param_urls)} URL(s)")
            for url in param_urls:
                self._xss.test_url(url)

        if forms:
            print(f"  → Testing {len(forms)} form(s)")
            for form in forms:
                self._xss.test_form(form)

        # Summary
        elapsed = (datetime.now() - self.start_time).seconds
        self._printer.print_summary(self.findings, self._client.count, elapsed)

        return self.findings

    def save_report(self, fmt: str, path: str) -> None:
        """Save findings report. fmt = 'html' | 'json'."""
        meta = {
            "target":     self.target,
            "scanned_at": self.start_time.isoformat(),
            "requests":   self._client.count,
        }
        if fmt == "json":
            JSONReporter().save(self.findings, meta, path)
        else:
            HTMLReporter().save(self.findings, meta, path)

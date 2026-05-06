"""
scanner/findings.py
===================
Finding dataclass and console output helpers (colours, banners, summary).
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import List


# ── ANSI colours ─────────────────────────────────────────────────────────────

class Colors:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    WHITE  = "\033[97m"


# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    vuln_type:  str
    severity:   str          # "HIGH" | "MEDIUM" | "LOW"
    url:        str
    parameter:  str
    payload:    str
    evidence:   str = ""
    timestamp:  str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        return asdict(self)


# ── Console printer ───────────────────────────────────────────────────────────

class FindingPrinter:
    """Prints findings and summary tables to stdout."""

    @staticmethod
    def print_finding(f: Finding) -> None:
        C = Colors
        sev_color = C.RED if f.severity == "HIGH" else C.YELLOW
        print(f"\n  {sev_color}{C.BOLD}[VULN FOUND]{C.RESET}")
        print(f"  Type      : {C.BOLD}{f.vuln_type}{C.RESET}")
        print(f"  Severity  : {sev_color}{f.severity}{C.RESET}")
        print(f"  URL       : {f.url}")
        print(f"  Parameter : {C.CYAN}{f.parameter}{C.RESET}")
        print(f"  Payload   : {C.YELLOW}{f.payload[:80]}{C.RESET}")
        if f.evidence:
            print(f"  Evidence  : {C.DIM}{f.evidence[:120]}{C.RESET}")

    @staticmethod
    def print_summary(findings: List[Finding], requests_sent: int,
                      elapsed_seconds: int) -> None:
        C = Colors
        sqli = sum(1 for f in findings if "SQL" in f.vuln_type)
        xss  = sum(1 for f in findings if "XSS" in f.vuln_type)
        total = len(findings)

        print(f"\n{'═' * 54}")
        print(f"{C.BOLD}  SCAN SUMMARY{C.RESET}")
        print(f"{'═' * 54}")
        print(f"  Requests sent   : {requests_sent}")
        print(f"  Time elapsed    : {elapsed_seconds}s")
        print(f"  SQL Injections  : {(C.RED if sqli else C.GREEN)}{sqli}{C.RESET}")
        print(f"  XSS Findings    : {(C.RED if xss  else C.GREEN)}{xss}{C.RESET}")
        print(f"  Total findings  : {(C.RED if total else C.GREEN)}{total}{C.RESET}")
        print(f"{'═' * 54}\n")

        if not findings:
            print(f"  {C.GREEN}✓ No vulnerabilities detected.{C.RESET}")
            print(f"  {C.DIM}(This does not guarantee the site is secure.){C.RESET}\n")

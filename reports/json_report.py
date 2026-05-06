"""
reports/json_report.py
======================
Serialises findings to a machine-readable JSON file.
"""

from __future__ import annotations

import json
from typing import List

from scanner.findings import Finding, Colors


class JSONReporter:
    """Writes findings to a JSON file."""

    def save(self, findings: List[Finding], meta: dict, path: str) -> None:
        report = {
            **meta,
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"  {Colors.GREEN}[+] JSON report saved → {path}{Colors.RESET}")

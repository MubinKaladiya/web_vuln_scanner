"""
scanner/http_client.py
======================
Thin wrapper around requests.Session that tracks request count,
handles errors gracefully, and enforces a shared timeout/user-agent.
"""

from __future__ import annotations

from typing import Optional

import requests

from .findings import Colors

_UA = "Mozilla/5.0 (VulnScanner/1.0 Security Research)"


class HttpClient:
    """Stateful HTTP client shared across scanner modules."""

    def __init__(self, timeout: int = 10, verbose: bool = False) -> None:
        self.timeout  = timeout
        self.verbose  = verbose
        self.count    = 0                          # total requests sent

        self._session = requests.Session()
        self._session.headers["User-Agent"] = _UA

    # ── Public helpers ────────────────────────────────────────────────────────

    def get(self, url: str, **kwargs) -> Optional[requests.Response]:
        """Send GET request; returns Response or None on error."""
        if self.verbose:
            print(f"  {Colors.DIM}GET  {url[:100]}{Colors.RESET}")
        return self._send("GET", url, **kwargs)

    def post(self, url: str, data: dict, **kwargs) -> Optional[requests.Response]:
        """Send POST request; returns Response or None on error."""
        if self.verbose:
            print(f"  {Colors.DIM}POST {url[:100]}{Colors.RESET}")
        return self._send("POST", url, data=data, **kwargs)

    # ── Internal ──────────────────────────────────────────────────────────────

    def _send(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        try:
            resp = self._session.request(
                method,
                url,
                timeout=self.timeout,
                allow_redirects=True,
                **kwargs,
            )
            self.count += 1
            return resp
        except requests.exceptions.ConnectionError:
            print(f"  {Colors.DIM}[!] Connection error: {url[:80]}{Colors.RESET}")
        except requests.exceptions.Timeout:
            print(f"  {Colors.DIM}[!] Timeout: {url[:80]}{Colors.RESET}")
        except requests.exceptions.RequestException as exc:
            print(f"  {Colors.DIM}[!] Request error: {exc}{Colors.RESET}")
        return None

"""
scanner/crawler.py
==================
Crawls a target page to extract:
  - HTML forms (action, method, input fields)
  - Internal links that contain query-string parameters
"""

from __future__ import annotations

import urllib.parse
from typing import List

from bs4 import BeautifulSoup

from .http_client import HttpClient


# ── Data shapes ───────────────────────────────────────────────────────────────

def _make_form(action: str, method: str, inputs: list[dict]) -> dict:
    return {"action": action, "method": method.lower(), "inputs": inputs}


# ── Crawler ───────────────────────────────────────────────────────────────────

class Crawler:
    """Extracts attack-surface elements (forms, parameterised URLs) from a page."""

    def __init__(self, client: HttpClient) -> None:
        self._client = client

    # ── Public API ────────────────────────────────────────────────────────────

    def get_forms(self, url: str) -> List[dict]:
        """
        Return a list of form descriptors found at *url*.

        Each descriptor:
            {
                "action": str,          # absolute URL
                "method": "get"|"post",
                "inputs": [
                    {"name": str, "type": str, "value": str},
                    ...
                ]
            }
        """
        resp = self._client.get(url)
        if not resp:
            return []

        soup  = BeautifulSoup(resp.text, "html.parser")
        forms = []

        for form in soup.find_all("form"):
            action = form.get("action", "").strip()
            method = form.get("method", "get").strip()
            action = urllib.parse.urljoin(url, action) if action else url

            inputs = self._extract_inputs(form)
            if inputs:                         # skip forms with no named fields
                forms.append(_make_form(action, method, inputs))

        return forms

    def get_param_urls(self, base_url: str) -> List[str]:
        """
        Return all same-domain links found at *base_url* that carry
        at least one query parameter.
        """
        resp = self._client.get(base_url)
        if not resp:
            return []

        soup        = BeautifulSoup(resp.text, "html.parser")
        base_domain = urllib.parse.urlparse(base_url).netloc
        seen: set[str] = set()

        for tag in soup.find_all("a", href=True):
            href   = urllib.parse.urljoin(base_url, tag["href"])
            parsed = urllib.parse.urlparse(href)

            if parsed.netloc == base_domain and parsed.query:
                seen.add(href)

        return list(seen)

    # ── Private helpers ───────────────────────────────────────────────────────

    @staticmethod
    def _extract_inputs(form_tag) -> List[dict]:
        inputs = []
        for tag in form_tag.find_all(["input", "textarea", "select"]):
            name  = tag.get("name", "").strip()
            itype = tag.get("type", "text").lower()
            value = tag.get("value", "test")
            if name:
                inputs.append({"name": name, "type": itype, "value": value})
        return inputs

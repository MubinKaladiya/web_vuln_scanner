"""
reports/html_report.py
======================
Generates a dark-themed, self-contained HTML vulnerability report.
"""

from __future__ import annotations

from typing import List
from scanner.findings import Finding, Colors


class HTMLReporter:
    """Renders findings as a styled HTML file."""

    def save(self, findings: List[Finding], meta: dict, path: str) -> None:
        html = self._render(findings, meta)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        print(f"  {Colors.GREEN}[+] HTML report saved → {path}{Colors.RESET}")

    # ── Private ───────────────────────────────────────────────────────────────

    def _render(self, findings: List[Finding], meta: dict) -> str:
        target     = meta.get("target", "")
        scanned_at = meta.get("scanned_at", "")
        requests   = meta.get("requests", 0)
        sqli_n = sum(1 for f in findings if "SQL" in f.vuln_type)
        xss_n  = sum(1 for f in findings if "XSS" in f.vuln_type)
        total  = len(findings)

        rows = self._build_rows(findings)
        find_color = "#ff4444" if total else "#44aa66"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vuln Scan Report – {target}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;700;800&display=swap');
  :root {{
    --bg:      #0a0a0f;
    --surface: #111118;
    --border:  #1e1e2e;
    --accent:  #00d4ff;
    --red:     #ff4444;
    --green:   #44aa66;
    --text:    #e0e0f0;
    --dim:     #666680;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    background: var(--bg);
    color: var(--text);
    font-family: 'Syne', sans-serif;
    padding: 40px 28px;
    max-width: 1200px;
    margin: 0 auto;
  }}
  h1 {{ font-size: 2rem; font-weight: 800; color: var(--accent); margin-bottom: 4px; }}
  .meta {{
    color: var(--dim);
    font-size: .82rem;
    margin-bottom: 32px;
    font-family: 'JetBrains Mono', monospace;
  }}
  /* Stats bar */
  .stats {{ display: flex; gap: 14px; margin-bottom: 36px; flex-wrap: wrap; }}
  .stat {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 24px;
    flex: 1;
    min-width: 130px;
  }}
  .stat .val {{ font-size: 2rem; font-weight: 800; color: var(--accent); }}
  .stat .lbl {{
    font-size: .7rem;
    color: var(--dim);
    text-transform: uppercase;
    letter-spacing: .1em;
    margin-top: 2px;
  }}
  /* Table */
  .table-wrap {{
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }}
  table {{ width: 100%; border-collapse: collapse; background: var(--surface); }}
  th {{
    background: #0d0d1a;
    padding: 11px 14px;
    text-align: left;
    font-size: .7rem;
    text-transform: uppercase;
    letter-spacing: .12em;
    color: var(--dim);
  }}
  td {{
    padding: 11px 14px;
    border-top: 1px solid var(--border);
    font-size: .82rem;
    vertical-align: top;
  }}
  tr:hover td {{ background: rgba(255,255,255,.025); }}
  .mono {{
    font-family: 'JetBrains Mono', monospace;
    font-size: .75rem;
    word-break: break-all;
  }}
  .payload {{ color: #ffcc44; }}
  .badge {{
    display: inline-block;
    padding: 3px 10px;
    border-radius: 20px;
    font-size: .68rem;
    font-weight: 700;
    color: #fff;
    white-space: nowrap;
  }}
  .none {{
    text-align: center;
    padding: 48px;
    color: var(--green);
    font-size: 1rem;
  }}
  .footer {{
    margin-top: 22px;
    color: var(--dim);
    font-size: .78rem;
  }}
</style>
</head>
<body>
<h1>🔍 Vulnerability Scan Report</h1>
<p class="meta">
  Target: {target} &nbsp;|&nbsp;
  Scanned: {scanned_at[:19].replace("T"," ")} &nbsp;|&nbsp;
  Requests: {requests}
</p>

<div class="stats">
  <div class="stat">
    <div class="val">{requests}</div>
    <div class="lbl">Requests</div>
  </div>
  <div class="stat">
    <div class="val" style="color:{find_color}">{total}</div>
    <div class="lbl">Total Findings</div>
  </div>
  <div class="stat">
    <div class="val" style="color:{('#ff4444' if sqli_n else '#44aa66')}">{sqli_n}</div>
    <div class="lbl">SQL Injection</div>
  </div>
  <div class="stat">
    <div class="val" style="color:{('#ff4444' if xss_n else '#44aa66')}">{xss_n}</div>
    <div class="lbl">XSS</div>
  </div>
</div>

<div class="table-wrap">
<table>
  <thead>
    <tr>
      <th>Type</th>
      <th>Severity</th>
      <th>URL</th>
      <th>Parameter</th>
      <th>Payload</th>
      <th>Evidence</th>
    </tr>
  </thead>
  <tbody>
    {rows}
  </tbody>
</table>
</div>

<p class="footer">
  ⚠ This scanner detects common patterns only.
  Always verify findings manually before taking action.
</p>
</body>
</html>"""

    @staticmethod
    def _build_rows(findings: List[Finding]) -> str:
        if not findings:
            return "<tr><td colspan='6' class='none'>✓ No vulnerabilities found.</td></tr>"

        rows = []
        for f in findings:
            color = "#ff4444" if f.severity == "HIGH" else "#ffaa00"
            rows.append(f"""
    <tr>
      <td><span class="badge" style="background:{color}">{f.vuln_type}</span></td>
      <td>{f.severity}</td>
      <td class="mono">{f.url[:90]}</td>
      <td class="mono">{f.parameter}</td>
      <td class="mono payload">{f.payload[:65]}</td>
      <td class="mono">{f.evidence[:90]}</td>
    </tr>""")
        return "\n".join(rows)

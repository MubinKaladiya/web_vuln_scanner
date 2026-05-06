# Web Vulnerability Scanner

A structured Python tool for detecting **SQL Injection** and **XSS** vulnerabilities in web applications.

> ⚠️ **Legal Notice:** Only scan websites you own or have **explicit written permission** to test.  
> Unauthorized scanning is illegal under CFAA, Computer Misuse Act, and similar laws worldwide.

---

## Project Structure

```
vuln_scanner/
├── main.py                   # Entry point & CLI
├── requirements.txt          # Dependencies
├── README.md                 # This file
│
├── scanner/
│   ├── __init__.py
│   ├── core.py               # VulnScanner orchestrator class
│   ├── crawler.py            # Form & URL crawling
│   ├── http_client.py        # HTTP session wrapper
│   └── findings.py           # Finding data model & printer
│
├── payloads/
│   ├── __init__.py
│   ├── sqli.py               # SQL injection payloads & error patterns
│   └── xss.py                # XSS payloads
│
└── reports/
    ├── __init__.py
    ├── html_report.py        # HTML report generator
    └── json_report.py        # JSON report generator
```

---

## Installation

```bash
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic scan
python main.py https://example.com

# Save HTML report
python main.py https://example.com --output report.html

# Save JSON report
python main.py https://example.com --output report.json

# Custom delay & timeout (useful to avoid rate limiting)
python main.py https://example.com --delay 1.5 --timeout 15

# Verbose output
python main.py https://example.com --verbose
```

---

## How It Works

| Phase | What happens |
|-------|-------------|
| **1 – Crawl** | Extracts all `<form>` elements and links with query parameters from the target page |
| **2 – SQLi** | Injects 18 payloads into every parameter; checks responses for 20+ DB error signatures |
| **3 – XSS**  | Injects 15 payloads into every parameter; checks if payload reflects unescaped in response |

---

## Output

- **Console** — colour-coded live findings + summary table  
- **HTML** — dark-themed report with stats dashboard and findings table  
- **JSON** — machine-readable format for integration with other tools  

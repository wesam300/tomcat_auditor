# Tomcat Security Auditor

Security scanning tool for Apache Tomcat servers: port discovery, Manager interface, CVEs (e.g. Ghostcat), bypass checks, and report generation.

## Requirements

- Python 3.8+
- `requests`, `colorama` (see `requirements.txt`)

## Install

```bash
pip install -r requirements.txt
```

## Usage

```bash
python main.py --target <hostname_or_ip> [--scheme https] [--output-dir ./reports]
```

Examples:

```bash
python main.py --target example.com
python main.py --target 192.168.1.50 --scheme http --output-dir ./reports
```

## What It Checks

- Common Tomcat ports (8080, 8443, 8009 AJP, etc.)
- Manager / Host Manager interfaces
- Allowed HTTP methods (PUT, DELETE, TRACE, etc.)
- Security and identification headers (Server, X-Powered-By, etc.)
- Default and risky applications (examples, manager, etc.)
- Bypass attempts (X-Forwarded-For, etc.)
- Known CVEs (e.g. Ghostcat CVE-2020-1938)
- Text and HTML report output

## Documentation

- `docs/VERIFICATION_GUIDE.md` — How to verify report findings manually.
- `REPORT_VALIDITY_AND_BUGBOUNTY.md` — Report validity and bug bounty usage notes.

## License / Use

For educational and authorized security testing only. Do not use against systems without permission.

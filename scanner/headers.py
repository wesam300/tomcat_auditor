"""
Security Headers Scanner
────────────────────────
Checks for the presence (or absence) of recommended security headers.
"""

from typing import List
import requests

from .base import BaseScannerModule, Finding
from config import (
    EXPECTED_SECURITY_HEADERS,
    RISK_MEDIUM,
    RISK_LOW,
    RISK_INFO,
    REQUEST_TIMEOUT,
    USER_AGENT,
    TOMCAT_SERVER_PATTERNS,
)


class HeadersScanner(BaseScannerModule):
    """Check for missing security headers and information disclosure."""

    name = "Security Headers Scanner"
    description = "Evaluates presence of recommended security headers and detects information disclosure."

    def run(self) -> List[Finding]:
        url = f"{self.base_url}/"
        headers = {"User-Agent": USER_AGENT}

        try:
            resp = requests.get(
                url, headers=headers, timeout=REQUEST_TIMEOUT,
                allow_redirects=True, verify=False,
            )
        except requests.exceptions.RequestException as exc:
            self.add_finding(
                title="Cannot reach target for header analysis",
                risk_level=RISK_INFO,
                description=f"Connection to {url} failed: {exc}",
                recommendation="Verify network connectivity.",
            )
            return self.findings

        response_headers = resp.headers

        # ── Check for missing security headers ─────────────────────────────
        missing_headers = []
        present_headers = []

        for hdr_spec in EXPECTED_SECURITY_HEADERS:
            header = hdr_spec["header"]
            value = response_headers.get(header)
            if value:
                present_headers.append({"header": header, "value": value})
            else:
                missing_headers.append(hdr_spec)

        if missing_headers:
            missing_names = [h["header"] for h in missing_headers]
            worst_risk = RISK_LOW
            for h in missing_headers:
                if h["risk_if_missing"] == RISK_MEDIUM:
                    worst_risk = RISK_MEDIUM
                    break

            detail_lines = []
            for h in missing_headers:
                detail_lines.append(
                    f"  ✗ {h['header']} — {h['description']} "
                    f"[{h['risk_if_missing']}]"
                )
            for h in present_headers:
                detail_lines.append(f"  ✓ {h['header']}: {h['value']}")

            self.add_finding(
                title=f"{len(missing_headers)} security header(s) missing",
                risk_level=worst_risk,
                description=(
                    "The following recommended security headers are absent: "
                    + ", ".join(missing_names) + "."
                ),
                detail="\n".join(detail_lines),
                recommendation=(
                    "Add the missing security headers. For Apache reverse proxy, "
                    "use 'Header set' directives. For Tomcat, configure a "
                    "HttpHeaderSecurityFilter in web.xml."
                ),
                evidence={
                    "missing": [h["header"] for h in missing_headers],
                    "present": {h["header"]: h["value"] for h in present_headers},
                },
            )
        else:
            self.add_finding(
                title="All recommended security headers are present",
                risk_level=RISK_INFO,
                description="The response includes all recommended security headers.",
                detail="\n".join(
                    f"  ✓ {h['header']}: {h['value']}" for h in present_headers
                ),
                recommendation="No action needed.",
                evidence={
                    "present": {h["header"]: h["value"] for h in present_headers},
                },
            )

        # ── Server header information disclosure ───────────────────────────
        server_header = response_headers.get("Server", "")
        if server_header:
            is_tomcat_disclosed = any(
                pat in server_header.lower() for pat in TOMCAT_SERVER_PATTERNS
            )
            if is_tomcat_disclosed:
                self.add_finding(
                    title="Server header discloses Tomcat version",
                    risk_level=RISK_LOW,
                    description=(
                        f"The Server header reveals Tomcat information: '{server_header}'. "
                        "This helps attackers identify the software stack."
                    ),
                    detail=f"Server: {server_header}",
                    recommendation=(
                        "Suppress or modify the Server header. In Tomcat, set "
                        "server=\"\" on the Connector element. In Apache, use "
                        "'ServerTokens Prod' and 'ServerSignature Off'."
                    ),
                    evidence={"server_header": server_header},
                )
            else:
                self.add_finding(
                    title=f"Server header: {server_header}",
                    risk_level=RISK_INFO,
                    description=f"Server header value: {server_header}",
                    detail="The server header does not directly disclose Tomcat.",
                    recommendation=(
                        "Consider reducing the Server header to a minimal value "
                        "with 'ServerTokens Prod'."
                    ),
                    evidence={"server_header": server_header},
                )

        # ── X-Powered-By disclosure ────────────────────────────────────────
        powered_by = response_headers.get("X-Powered-By", "")
        if powered_by:
            self.add_finding(
                title="X-Powered-By header discloses technology",
                risk_level=RISK_LOW,
                description=(
                    f"The X-Powered-By header reveals: '{powered_by}'. "
                    "This aids attackers in fingerprinting the stack."
                ),
                detail=f"X-Powered-By: {powered_by}",
                recommendation=(
                    "Remove the X-Powered-By header. In Tomcat, add "
                    "xpoweredBy=\"false\" to connectors, or unset it via "
                    "Apache's 'Header unset X-Powered-By'."
                ),
                evidence={"x_powered_by": powered_by},
            )

        return self.findings

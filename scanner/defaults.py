"""
Default Application Exposure Scanner
─────────────────────────────────────
Checks whether default / sample Tomcat applications are publicly accessible.
"""

from typing import List
import re
import requests

from .base import BaseScannerModule, Finding
from config import (
    DEFAULT_APPS,
    RISK_HIGH,
    RISK_MEDIUM,
    RISK_LOW,
    RISK_INFO,
    REQUEST_TIMEOUT,
    USER_AGENT,
)


class DefaultsScanner(BaseScannerModule):
    """Check for exposed default Tomcat applications."""

    name = "Default Application Exposure Scanner"
    description = "Detects publicly accessible default Tomcat applications and version leakage."

    def run(self) -> List[Finding]:
        for app in DEFAULT_APPS:
            self._check_app(app)

        # Additional: check for version leakage via error page
        self._check_version_leakage()

        return self.findings

    def _check_app(self, app: dict) -> None:
        path = app["path"]
        name = app["name"]
        url = f"{self.base_url}{path}"
        headers = {"User-Agent": USER_AGENT}

        try:
            resp = requests.get(
                url, headers=headers, timeout=REQUEST_TIMEOUT,
                allow_redirects=True, verify=False,
            )
            status = resp.status_code
            length = len(resp.content)
            body_lower = resp.text.lower()

            evidence = {
                "url": url,
                "status_code": status,
                "response_length": length,
                "server": resp.headers.get("Server", "N/A"),
            }

            # Detect actual Tomcat content (not a custom 404 or generic page)
            is_tomcat_content = any(kw in body_lower for kw in [
                "apache tomcat", "tomcat examples", "tomcat documentation",
                "managerapplication", "catalina", "coyote",
            ])

            if status == 200 and is_tomcat_content:
                risk = RISK_HIGH if "examples" in path else RISK_MEDIUM
                self.add_finding(
                    title=f"Default application exposed: {name}",
                    risk_level=risk,
                    description=(
                        f"{name} ({path}) is publicly accessible and contains "
                        "Tomcat-specific content."
                    ),
                    detail=(
                        f"URL: {url}\n"
                        f"Status: {status}\n"
                        f"Response size: {length} bytes\n"
                        f"Contains Tomcat markers: Yes"
                    ),
                    recommendation=(
                        f"Remove or restrict access to {path}. "
                        "Delete the application from $CATALINA_HOME/webapps/ "
                        "or restrict it via reverse proxy and RemoteAddrValve."
                    ),
                    evidence=evidence,
                )
            elif status == 200 and path == "/":
                # ROOT app responding, check if it's the default welcome page
                is_default = any(kw in body_lower for kw in [
                    "successfully installed tomcat",
                    "if you're seeing this",
                    "tomcat home",
                    "congratulations",
                ])
                if is_default:
                    self.add_finding(
                        title="Default Tomcat welcome page is exposed",
                        risk_level=RISK_MEDIUM,
                        description=(
                            "The Tomcat default ROOT welcome page is publicly "
                            "accessible, confirming Tomcat installation."
                        ),
                        detail=f"URL: {url}\nStatus: {status}",
                        recommendation=(
                            "Deploy a custom application to the ROOT context "
                            "or configure a redirect at the proxy level."
                        ),
                        evidence=evidence,
                    )
                else:
                    self.add_finding(
                        title="Root page responds with custom content",
                        risk_level=RISK_INFO,
                        description="The root page serves custom content (not default Tomcat).",
                        detail=f"URL: {url}\nStatus: {status}\nSize: {length} bytes",
                        recommendation="No action needed.",
                        evidence=evidence,
                    )
            elif status in (403, 404):
                self.add_finding(
                    title=f"{name} is not publicly accessible",
                    risk_level=RISK_INFO,
                    description=f"{name} ({path}) returned HTTP {status}.",
                    detail=f"URL: {url}\nStatus: {status}",
                    recommendation="No action needed.",
                    evidence=evidence,
                )

        except requests.exceptions.RequestException:
            pass  # Already covered by other scanners

    def _check_version_leakage(self) -> None:
        """Request a non-existent page to trigger Tomcat error page with version info."""
        url = f"{self.base_url}/NONEXISTENT_PATH_{id(self)}"
        headers = {"User-Agent": USER_AGENT}

        try:
            resp = requests.get(
                url, headers=headers, timeout=REQUEST_TIMEOUT,
                allow_redirects=False, verify=False,
            )
            body = resp.text

            # Look for version patterns like "Apache Tomcat/9.0.93"
            version_match = re.search(
                r"Apache Tomcat/([\d.]+)", body, re.IGNORECASE
            )
            server_header = resp.headers.get("Server", "")
            version_in_header = re.search(
                r"Apache[- ](?:Tomcat|Coyote)/([\d.]+)", server_header, re.IGNORECASE
            )

            if version_match:
                ver = version_match.group(1)
                self.add_finding(
                    title=f"Tomcat version disclosed in error page: {ver}",
                    risk_level=RISK_MEDIUM,
                    description=(
                        f"The default Tomcat error page discloses the version: "
                        f"Apache Tomcat/{ver}. This helps attackers identify "
                        "known vulnerabilities for this specific version."
                    ),
                    detail=f"Detected version: {ver}\nSource: Error page body",
                    recommendation=(
                        "Configure a custom ErrorReportValve in server.xml with "
                        "showServerInfo=\"false\" and showReport=\"false\". "
                        "Alternatively, deploy custom error pages."
                    ),
                    evidence={
                        "version": ver,
                        "source": "error_page_body",
                    },
                )
            elif version_in_header:
                ver = version_in_header.group(1)
                self.add_finding(
                    title=f"Tomcat version disclosed in Server header: {ver}",
                    risk_level=RISK_LOW,
                    description=(
                        f"The Server header discloses: {server_header}."
                    ),
                    detail=f"Server: {server_header}",
                    recommendation=(
                        "Set server=\"\" on connectors in server.xml and "
                        "use 'ServerTokens Prod' in Apache."
                    ),
                    evidence={
                        "version": ver,
                        "source": "server_header",
                    },
                )

        except requests.exceptions.RequestException:
            pass

"""
HTTP Method Scanner
───────────────────
Tests for dangerous HTTP methods (TRACE, PUT, DELETE)
on the target and its management endpoints.
"""

from typing import List
import requests

from .base import BaseScannerModule, Finding
from config import (
    TEST_METHODS,
    DANGEROUS_METHODS,
    RISK_HIGH,
    RISK_MEDIUM,
    RISK_LOW,
    RISK_INFO,
    REQUEST_TIMEOUT,
    USER_AGENT,
)


class MethodScanner(BaseScannerModule):
    """Test for dangerous HTTP methods."""

    name = "HTTP Method Scanner"
    description = "Tests for dangerous HTTP methods (TRACE, PUT, DELETE) on the target."

    # Paths to test methods against
    TEST_PATHS = ["/", "/manager/html", "/host-manager/html"]

    def run(self) -> List[Finding]:
        for path in self.TEST_PATHS:
            self._test_path(path)
        return self.findings

    def _test_path(self, path: str) -> None:
        url = f"{self.base_url}{path}"
        headers = {"User-Agent": USER_AGENT}

        # First, try OPTIONS to get allowed methods
        allowed = self._get_allowed_methods(url, headers)

        # Then, actively test dangerous methods
        for method in DANGEROUS_METHODS:
            self._test_method(url, path, method, headers, allowed)

    def _get_allowed_methods(self, url: str, headers: dict) -> str:
        """Send OPTIONS request to discover allowed methods."""
        try:
            resp = requests.options(
                url, headers=headers, timeout=REQUEST_TIMEOUT,
                allow_redirects=False, verify=False,
            )
            return resp.headers.get("Allow", "Not disclosed")
        except requests.exceptions.RequestException:
            return "Could not determine"

    def _test_method(
        self, url: str, path: str, method: str, headers: dict, allowed: str
    ) -> None:
        """Actively test a specific HTTP method."""
        try:
            resp = requests.request(
                method, url, headers=headers, timeout=REQUEST_TIMEOUT,
                allow_redirects=False, verify=False,
            )
            status = resp.status_code
            server = resp.headers.get("Server", "N/A")

            evidence = {
                "url": url,
                "method": method,
                "status_code": status,
                "server_header": server,
                "allow_header": allowed,
            }

            if method == "TRACE" and status == 200:
                self.add_finding(
                    title=f"TRACE method enabled on {path}",
                    risk_level=RISK_HIGH,
                    description=(
                        f"The TRACE method is enabled on {path}. "
                        "This can be exploited for Cross-Site Tracing (XST) attacks "
                        "to steal credentials and session cookies."
                    ),
                    detail=(
                        f"Status Code: {status}\n"
                        f"Server: {server}\n"
                        f"Response body echoed: {len(resp.content)} bytes"
                    ),
                    recommendation=(
                        "Disable TRACE method in Apache with 'TraceEnable Off' "
                        "and in Tomcat by setting allowTrace=\"false\" on connectors."
                    ),
                    evidence=evidence,
                )
            elif method == "PUT" and status in (200, 201, 204):
                self.add_finding(
                    title=f"PUT method enabled on {path}",
                    risk_level=RISK_HIGH,
                    description=(
                        f"The PUT method is enabled on {path}. "
                        "This could allow uploading of arbitrary files "
                        "including web shells."
                    ),
                    detail=f"Status Code: {status}\nServer: {server}",
                    recommendation=(
                        "Disable the PUT method by removing or restricting the "
                        "DefaultServlet's 'readonly' parameter and using "
                        "security-constraint in web.xml."
                    ),
                    evidence=evidence,
                )
            elif method == "DELETE" and status in (200, 204):
                self.add_finding(
                    title=f"DELETE method enabled on {path}",
                    risk_level=RISK_MEDIUM,
                    description=(
                        f"The DELETE method returned success on {path}. "
                        "This may allow deletion of resources."
                    ),
                    detail=f"Status Code: {status}\nServer: {server}",
                    recommendation="Restrict the DELETE method in web.xml security constraints.",
                    evidence=evidence,
                )
            elif method in DANGEROUS_METHODS and status == 405:
                self.add_finding(
                    title=f"{method} method properly rejected on {path}",
                    risk_level=RISK_INFO,
                    description=f"{method} returns 405 Method Not Allowed on {path}.",
                    detail=f"Status Code: {status}\nServer: {server}",
                    recommendation="No action needed — method is correctly rejected.",
                    evidence=evidence,
                )
            elif method in DANGEROUS_METHODS and status == 403:
                self.add_finding(
                    title=f"{method} method blocked on {path}",
                    risk_level=RISK_INFO,
                    description=f"{method} returns 403 Forbidden on {path}.",
                    detail=f"Status Code: {status}\nServer: {server}",
                    recommendation="No action needed — method is blocked.",
                    evidence=evidence,
                )
            else:
                # Other responses for dangerous methods
                if method in DANGEROUS_METHODS:
                    self.add_finding(
                        title=f"{method} method returned HTTP {status} on {path}",
                        risk_level=RISK_LOW,
                        description=f"{method} returned HTTP {status} on {path}.",
                        detail=f"Status Code: {status}\nServer: {server}",
                        recommendation="Review if this response is expected.",
                        evidence=evidence,
                    )

        except requests.exceptions.RequestException as exc:
            # Cannot reach — treat as info
            pass

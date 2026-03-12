"""
Manager Endpoint Scanner
────────────────────────
Probes Tomcat manager and host-manager endpoints to assess exposure.
Non-destructive: only sends GET and OPTIONS requests.
"""

from typing import List, Dict, Any
import requests

from .base import BaseScannerModule, Finding
from config import (
    MANAGER_ENDPOINTS,
    RISK_CRITICAL,
    RISK_HIGH,
    RISK_MEDIUM,
    RISK_INFO,
    REQUEST_TIMEOUT,
    USER_AGENT,
    TOMCAT_REALM_PATTERN,
)


class ManagerScanner(BaseScannerModule):
    """Scan Tomcat manager / host-manager endpoints."""

    name = "Manager Endpoint Scanner"
    description = "Probes Tomcat management interfaces to assess accessibility and exposure."

    def run(self) -> List[Finding]:
        for endpoint in MANAGER_ENDPOINTS:
            self._probe_endpoint(endpoint)
        return self.findings

    # ── internal helpers ───────────────────────────────────────────────────

    def _probe_endpoint(self, path: str) -> None:
        url = f"{self.base_url}{path}"
        headers = {"User-Agent": USER_AGENT}
        result: Dict[str, Any] = {
            "url": url,
            "path": path,
        }

        # ── GET request ────────────────────────────────────────────────────
        try:
            resp = requests.get(
                url, headers=headers, timeout=REQUEST_TIMEOUT,
                allow_redirects=False, verify=False,
            )
            result["status_code"] = resp.status_code
            result["server_header"] = resp.headers.get("Server", "Not disclosed")
            result["www_authenticate"] = resp.headers.get("WWW-Authenticate", "None")
            result["content_type"] = resp.headers.get("Content-Type", "N/A")
            result["response_length"] = len(resp.content)

            # Detect CSRF token presence
            csrf_present = False
            body = resp.text.lower()
            for token_name in ("csrf", "csrftoken", "org.apache.catalina.filters.csrf_nonce"):
                if token_name in body:
                    csrf_present = True
                    break
            result["csrf_token_present"] = csrf_present

            # Determine who is blocking
            blocking_source = self._identify_blocking_source(resp)
            result["blocking_source"] = blocking_source

        except requests.exceptions.SSLError:
            result["error"] = "SSL certificate verification failed"
            result["status_code"] = "SSL_ERROR"
        except requests.exceptions.ConnectionError:
            result["error"] = "Connection refused or host unreachable"
            result["status_code"] = "CONN_ERROR"
        except requests.exceptions.Timeout:
            result["error"] = "Request timed out"
            result["status_code"] = "TIMEOUT"
        except requests.exceptions.RequestException as exc:
            result["error"] = str(exc)
            result["status_code"] = "ERROR"

        # ── OPTIONS request (allowed methods) ──────────────────────────────
        try:
            opts = requests.options(
                url, headers=headers, timeout=REQUEST_TIMEOUT,
                allow_redirects=False, verify=False,
            )
            allow = opts.headers.get("Allow", "Not disclosed")
            result["allowed_methods"] = allow
        except requests.exceptions.RequestException:
            result["allowed_methods"] = "Could not determine"

        # ── Build findings ─────────────────────────────────────────────────
        self._evaluate(path, result)

    def _identify_blocking_source(self, resp: requests.Response) -> str:
        """Determine whether blocking is from reverse proxy or Tomcat."""
        status = resp.status_code
        server = (resp.headers.get("Server", "") or "").lower()
        www_auth = resp.headers.get("WWW-Authenticate", "") or ""

        # Tomcat native 401 with realm
        if status == 401 and TOMCAT_REALM_PATTERN.lower() in www_auth.lower():
            return "Tomcat (HTTP 401 with Tomcat realm)"

        # Proxy-generated blocks
        if status == 403:
            if "apache" in server and "tomcat" not in server:
                return "Apache Reverse Proxy (HTTP 403)"
            if "nginx" in server:
                return "Nginx Reverse Proxy (HTTP 403)"
            return "Unknown — HTTP 403 (could be proxy or Tomcat)"

        if status == 404:
            if "apache" in server and "tomcat" not in server:
                return "Apache Reverse Proxy (path not proxied)"
            return "Endpoint not found (HTTP 404)"

        if status == 200:
            return "NOT BLOCKED — endpoint accessible"

        if status == 302:
            location = resp.headers.get("Location", "")
            return f"Redirect to {location}"

        return f"HTTP {status}"

    def _evaluate(self, path: str, result: Dict[str, Any]) -> None:
        """Create findings from probe result."""
        status = result.get("status_code")
        evidence = dict(result)  # copy

        if status == 200:
            self.add_finding(
                title=f"Manager endpoint accessible: {path}",
                risk_level=RISK_CRITICAL,
                description=(
                    f"The management endpoint {path} responded with HTTP 200, "
                    "indicating it is publicly accessible."
                ),
                detail=(
                    f"Server: {result.get('server_header')}\n"
                    f"Allowed Methods: {result.get('allowed_methods')}\n"
                    f"CSRF Token Present: {result.get('csrf_token_present')}\n"
                    f"Blocking Source: {result.get('blocking_source')}"
                ),
                recommendation=(
                    "Restrict access to management endpoints via reverse proxy rules "
                    "(e.g., <Location /manager> Require ip 10.0.0.0/8 </Location>) "
                    "and ensure RemoteAddrValve is configured in Tomcat."
                ),
                evidence=evidence,
            )
        elif status == 401:
            risk = RISK_HIGH if TOMCAT_REALM_PATTERN.lower() in (
                result.get("www_authenticate", "").lower()
            ) else RISK_MEDIUM
            self.add_finding(
                title=f"Manager endpoint requires authentication: {path}",
                risk_level=risk,
                description=(
                    f"The endpoint {path} returned HTTP 401. "
                    "The management interface is exposed but protected by authentication."
                ),
                detail=(
                    f"WWW-Authenticate: {result.get('www_authenticate')}\n"
                    f"Server: {result.get('server_header')}\n"
                    f"Blocking Source: {result.get('blocking_source')}"
                ),
                recommendation=(
                    "Although authentication is required, the endpoint should not be "
                    "publicly reachable. Restrict access at the reverse-proxy level "
                    "and use strong credentials with account lockout policies."
                ),
                evidence=evidence,
            )
        elif status == 403:
            self.add_finding(
                title=f"Manager endpoint blocked (403): {path}",
                risk_level=RISK_INFO,
                description=(
                    f"Access to {path} is forbidden (HTTP 403). "
                    "This is typically a positive security control."
                ),
                detail=(
                    f"Blocking Source: {result.get('blocking_source')}\n"
                    f"Server: {result.get('server_header')}"
                ),
                recommendation="No immediate action needed. Verify the block is intentional.",
                evidence=evidence,
            )
        elif isinstance(status, int):
            self.add_finding(
                title=f"Manager endpoint returned HTTP {status}: {path}",
                risk_level=RISK_INFO,
                description=f"The endpoint {path} returned HTTP {status}.",
                detail=(
                    f"Server: {result.get('server_header')}\n"
                    f"Allowed Methods: {result.get('allowed_methods')}\n"
                    f"Blocking Source: {result.get('blocking_source')}"
                ),
                recommendation="Review whether this status code is expected.",
                evidence=evidence,
            )
        else:
            # Connection error / timeout
            self.add_finding(
                title=f"Cannot reach manager endpoint: {path}",
                risk_level=RISK_INFO,
                description=f"Connection to {path} failed: {result.get('error', status)}",
                detail=str(result.get("error", "")),
                recommendation="Verify network connectivity to the target.",
                evidence=evidence,
            )

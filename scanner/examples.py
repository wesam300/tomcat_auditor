"""
Examples Exploiter Scanner
──────────────────────────
Deep exploitation of exposed Tomcat /examples/ directory.
Extracts system information, session data, and internal server details
from known vulnerable example servlets.

⚠️  Authorized Pentest Only.
"""

from typing import List, Dict, Optional
import re
import requests

from .base import BaseScannerModule, Finding
from config import (
    RISK_CRITICAL,
    RISK_HIGH,
    RISK_MEDIUM,
    RISK_LOW,
    RISK_INFO,
    REQUEST_TIMEOUT,
    USER_AGENT,
)

# Suppress SSL warnings
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class ExamplesExploiter(BaseScannerModule):
    """
    Deep exploitation of exposed /examples/ servlets.
    Extracts system info, sessions, headers, and environment details.
    """

    name = "Examples Exploiter & Info Extraction"
    description = (
        "Deeply probes exposed /examples/ servlets to extract system info, "
        "session data, JVM details, and internal server configuration."
    )

    # ── Sensitive example servlets to probe ───────────────────────────────
    EXAMPLE_SERVLETS = [
        # Servlet examples
        {
            "path": "/examples/servlets/servlet/SessionExample",
            "name": "Session Example Servlet",
            "info": "Can create/read sessions — potential session fixation",
            "risk": RISK_HIGH,
        },
        {
            "path": "/examples/servlets/servlet/RequestHeaderExample",
            "name": "Request Header Example",
            "info": "Reveals internal request headers seen by Tomcat backend",
            "risk": RISK_MEDIUM,
        },
        {
            "path": "/examples/servlets/servlet/RequestInfoExample",
            "name": "Request Info Example",
            "info": "Reveals server name, port, protocol, remote addr as seen internally",
            "risk": RISK_MEDIUM,
        },
        {
            "path": "/examples/servlets/servlet/CookieExample",
            "name": "Cookie Example Servlet",
            "info": "Can create arbitrary cookies — potential for session manipulation",
            "risk": RISK_MEDIUM,
        },
        {
            "path": "/examples/servlets/servlet/RequestParamExample",
            "name": "Request Parameter Example",
            "info": "Reflects parameters — potential XSS vector",
            "risk": RISK_LOW,
        },
        {
            "path": "/examples/servlets/servlet/HelloWorldExample",
            "name": "Hello World Servlet",
            "info": "Confirms servlet engine is active",
            "risk": RISK_INFO,
        },
        # JSP examples
        {
            "path": "/examples/jsp/snp/snoop.jsp",
            "name": "Snoop JSP (Server Info Dump)",
            "info": "Dumps full server info: JVM, OS, classpath, request details",
            "risk": RISK_HIGH,
        },
        {
            "path": "/examples/jsp/security/protected/",
            "name": "Security Example JSP",
            "info": "Tests authentication mechanisms",
            "risk": RISK_MEDIUM,
        },
        {
            "path": "/examples/jsp/sessions/carts.html",
            "name": "Session Cart Example",
            "info": "Session manipulation test case",
            "risk": RISK_LOW,
        },
        {
            "path": "/examples/jsp/cal/login.html",
            "name": "Calendar Login Example",
            "info": "Login form — reveals internal auth setup",
            "risk": RISK_LOW,
        },
        {
            "path": "/examples/jsp/error/error.html",
            "name": "Error Handling Example",
            "info": "May reveal stack traces and internal paths",
            "risk": RISK_MEDIUM,
        },
        {
            "path": "/examples/jsp/include/include.jsp",
            "name": "Include JSP Example",
            "info": "May allow path traversal via include mechanism",
            "risk": RISK_MEDIUM,
        },
        {
            "path": "/examples/jsp/xml/xml.jsp",
            "name": "XML Example JSP",
            "info": "May be vulnerable to XXE injection",
            "risk": RISK_MEDIUM,
        },
        # WebSocket examples
        {
            "path": "/examples/websocket/index.xhtml",
            "name": "WebSocket Examples",
            "info": "WebSocket endpoint exposure",
            "risk": RISK_LOW,
        },
        # Source code viewer (VERY dangerous)
        {
            "path": "/examples/jsp/source.jsp",
            "name": "JSP Source Viewer",
            "info": "Can view source code of JSP files on the server",
            "risk": RISK_HIGH,
        },
    ]

    # ── Additional hidden/internal paths to probe ────────────────────────
    INTERNAL_PATHS = [
        "/manager/text/list",
        "/manager/text/serverinfo",
        "/manager/text/status",
        "/manager/jmxproxy/",
        "/manager/jmxproxy/?qry=*:*",
        "/status",
        "/server-status",
        "/server-info",
        "/jmxproxy/",
        "/jolokia/read/java.lang:type=Runtime",
        "/probe/",
        "/web-console/",
        "/admin-console/",
        "/invoker/JMXInvokerServlet",
        "/invoker/EJBInvokerServlet",
    ]

    def run(self) -> List[Finding]:
        print(f"    [~] Probing {len(self.EXAMPLE_SERVLETS)} example servlets...")
        self._probe_examples()

        print(f"    [~] Searching for hidden/internal management paths...")
        self._probe_internal_paths()

        print(f"    [~] Extracting system information from snoop/info servlets...")
        self._extract_system_info()

        print(f"    [~] Testing session manipulation via examples...")
        self._test_session_manipulation()

        return self.findings

    # ═══════════════════════════════════════════════════════════════════════
    #  Probe all example servlets
    # ═══════════════════════════════════════════════════════════════════════

    def _probe_examples(self) -> None:
        """Check which example servlets are accessible and extract info."""
        for servlet in self.EXAMPLE_SERVLETS:
            path = servlet["path"]
            name = servlet["name"]

            # Try on main URL and common ports
            for base in self._get_base_urls():
                url = f"{base}{path}"
                resp = self._safe_get(url)
                if resp is None:
                    continue

                if resp.status_code == 200:
                    body = resp.text
                    body_lower = body.lower()

                    # Verify it's actual content (not a redirect or error page)
                    if len(body) > 100 and not self._is_error_page(body_lower):
                        info_extracted = self._extract_info_from_response(
                            body, name
                        )
                        self.add_finding(
                            title=f"Exploitable servlet accessible: {name}",
                            risk_level=servlet["risk"],
                            description=(
                                f"{name} at {path} is publicly accessible. "
                                f"{servlet['info']}."
                            ),
                            detail=(
                                f"URL: {url}\n"
                                f"Status: {resp.status_code}\n"
                                f"Response size: {len(body)} bytes\n"
                                f"Server: {resp.headers.get('Server', 'N/A')}\n"
                                f"Extracted Info:\n{info_extracted}"
                            ),
                            recommendation=(
                                "Remove the /examples/ directory entirely from "
                                "$CATALINA_HOME/webapps/. This is a critical finding "
                                "as example servlets can leak internal information "
                                "and enable session attacks."
                            ),
                            evidence={
                                "url": url,
                                "status": resp.status_code,
                                "response_length": len(body),
                                "servlet_name": name,
                                "info_extracted": info_extracted,
                                "headers": dict(resp.headers),
                            },
                        )
                        break  # Found on this base, skip other bases

    # ═══════════════════════════════════════════════════════════════════════
    #  Probe hidden/internal management paths
    # ═══════════════════════════════════════════════════════════════════════

    def _probe_internal_paths(self) -> None:
        """Search for hidden management and diagnostic URLs."""
        for base in self._get_base_urls():
            for path in self.INTERNAL_PATHS:
                url = f"{base}{path}"
                resp = self._safe_get(url)
                if resp is None:
                    continue

                status = resp.status_code
                body = resp.text
                body_lower = body.lower()

                if status == 200 and len(body) > 50:
                    # Check if it's a real management page
                    is_mgmt = any(kw in body_lower for kw in [
                        "listed applications", "ok -", "server info",
                        "jvm", "runtime", "mbean", "heap",
                        "tomcat", "catalina", "deployed",
                    ])
                    if is_mgmt:
                        self.add_finding(
                            title=f"🚨 Hidden management path accessible: {path}",
                            risk_level=RISK_CRITICAL,
                            description=(
                                f"The management path {path} is publicly accessible "
                                f"and returned administrative content."
                            ),
                            detail=(
                                f"URL: {url}\n"
                                f"Status: {status}\n"
                                f"Size: {len(body)} bytes\n"
                                f"Content preview:\n{body[:500]}"
                            ),
                            recommendation=(
                                "Restrict access to all management paths immediately."
                            ),
                            evidence={
                                "url": url, "status": status,
                                "body_preview": body[:1000],
                                "headers": dict(resp.headers),
                            },
                        )

                elif status == 401:
                    www_auth = resp.headers.get("WWW-Authenticate", "")
                    self.add_finding(
                        title=f"⚠️ Auth-protected management path found: {path}",
                        risk_level=RISK_HIGH,
                        description=(
                            f"Hidden path {path} exists and requires authentication. "
                            f"This endpoint may accept default credentials."
                        ),
                        detail=(
                            f"URL: {url}\n"
                            f"Status: 401\n"
                            f"WWW-Authenticate: {www_auth}"
                        ),
                        recommendation=(
                            "Change all default credentials and restrict access via IP."
                        ),
                        evidence={
                            "url": url, "status": 401,
                            "www_authenticate": www_auth,
                        },
                    )

    # ═══════════════════════════════════════════════════════════════════════
    #  Extract system info from snoop/info servlets
    # ═══════════════════════════════════════════════════════════════════════

    def _extract_system_info(self) -> None:
        """Try to extract JVM, OS, and server internals from info servlets."""
        info_urls = [
            ("/examples/jsp/snp/snoop.jsp", "Snoop JSP"),
            ("/examples/servlets/servlet/RequestInfoExample", "RequestInfo Servlet"),
            ("/examples/servlets/servlet/RequestHeaderExample", "RequestHeader Servlet"),
        ]

        for base in self._get_base_urls():
            for path, name in info_urls:
                url = f"{base}{path}"
                resp = self._safe_get(url)
                if resp is None or resp.status_code != 200:
                    continue

                body = resp.text
                extracted = {}

                # Extract JVM info
                jvm_match = re.search(
                    r"(?:java\.version|JVM Version)[:\s]*([^\s<]+)", body, re.I
                )
                if jvm_match:
                    extracted["Java Version"] = jvm_match.group(1)

                # Extract OS info
                os_match = re.search(
                    r"(?:os\.name|Operating System)[:\s]*([^\n<]+)", body, re.I
                )
                if os_match:
                    extracted["OS"] = os_match.group(1).strip()

                # Extract server info
                srv_match = re.search(
                    r"(?:Server Info|servlet\.info)[:\s]*([^\n<]+)", body, re.I
                )
                if srv_match:
                    extracted["Server Info"] = srv_match.group(1).strip()

                # Extract internal IP
                ip_match = re.findall(
                    r"(?:Server Name|Local Addr|Host)[:\s]*([\d]+\.[\d]+\.[\d]+\.[\d]+)",
                    body, re.I
                )
                if ip_match:
                    extracted["Internal IPs"] = list(set(ip_match))

                # Extract classpath/home
                home_match = re.search(
                    r"(?:catalina\.home|catalina\.base)[:\s]*([^\n<]+)", body, re.I
                )
                if home_match:
                    extracted["Catalina Home"] = home_match.group(1).strip()

                # Extract request headers (shows internal proxy headers)
                headers_found = re.findall(
                    r"([\w-]+):\s+(.+?)(?:\n|<)", body
                )
                if headers_found:
                    extracted["Internal Headers"] = {
                        k: v.strip() for k, v in headers_found[:15]
                    }

                if extracted:
                    detail_lines = []
                    for key, val in extracted.items():
                        if isinstance(val, list):
                            detail_lines.append(f"  {key}: {', '.join(val)}")
                        elif isinstance(val, dict):
                            detail_lines.append(f"  {key}:")
                            for hk, hv in val.items():
                                detail_lines.append(f"    {hk}: {hv}")
                        else:
                            detail_lines.append(f"  {key}: {val}")

                    self.add_finding(
                        title=f"🔓 System information extracted via {name}",
                        risk_level=RISK_HIGH,
                        description=(
                            f"Extracted internal system information from {name} at {path}. "
                            f"This includes JVM version, OS details, internal IPs, "
                            f"and server configuration paths."
                        ),
                        detail=(
                            f"URL: {url}\n"
                            f"Extracted Information:\n" +
                            "\n".join(detail_lines)
                        ),
                        recommendation=(
                            "Remove /examples/ directory immediately. This information "
                            "enables targeted attacks against the specific OS and Java version."
                        ),
                        evidence={
                            "url": url,
                            "extracted_info": extracted,
                        },
                    )

    # ═══════════════════════════════════════════════════════════════════════
    #  Session manipulation testing
    # ═══════════════════════════════════════════════════════════════════════

    def _test_session_manipulation(self) -> None:
        """Try to create and manipulate sessions via example servlets."""
        for base in self._get_base_urls():
            url = f"{base}/examples/servlets/servlet/SessionExample"

            # Step 1: GET the session example page
            resp = self._safe_get(url)
            if resp is None or resp.status_code != 200:
                continue

            # Check if session was assigned
            cookies = resp.cookies
            session_id = cookies.get("JSESSIONID", "")

            if session_id:
                self.add_finding(
                    title=f"Session ID obtained via Examples: {session_id[:20]}...",
                    risk_level=RISK_HIGH,
                    description=(
                        "Successfully obtained a JSESSIONID via the Session Example servlet. "
                        "An attacker can use this to understand session ID format "
                        "and potentially perform session fixation attacks."
                    ),
                    detail=(
                        f"URL: {url}\n"
                        f"JSESSIONID: {session_id}\n"
                        f"Session ID Length: {len(session_id)}\n"
                        f"Cookie attributes: {resp.headers.get('Set-Cookie', 'N/A')}"
                    ),
                    recommendation=(
                        "Remove /examples/ directory. Configure session cookies "
                        "with HttpOnly, Secure, and SameSite attributes."
                    ),
                    evidence={
                        "url": url,
                        "jsessionid": session_id,
                        "set_cookie": resp.headers.get("Set-Cookie", ""),
                    },
                )

            # Step 2: Try to set a session attribute
            try:
                set_resp = requests.post(
                    url,
                    data={"dataname": "PENTEST_MARKER", "datavalue": "EXPLOITED"},
                    headers={"User-Agent": USER_AGENT},
                    cookies=dict(cookies),
                    timeout=REQUEST_TIMEOUT,
                    verify=False,
                )
                if set_resp.status_code == 200 and "PENTEST_MARKER" in set_resp.text:
                    self.add_finding(
                        title="🚨 Session attribute injection successful",
                        risk_level=RISK_HIGH,
                        description=(
                            "Successfully injected a custom session attribute "
                            "('PENTEST_MARKER') via the Session Example servlet. "
                            "This confirms the ability to manipulate server-side sessions."
                        ),
                        detail=(
                            f"URL: {url}\n"
                            f"Injected: PENTEST_MARKER=EXPLOITED\n"
                            f"Response confirmed injection: Yes"
                        ),
                        recommendation=(
                            "Remove /examples/ directory immediately. "
                            "Session manipulation can lead to privilege escalation."
                        ),
                        evidence={
                            "url": url,
                            "injection": "PENTEST_MARKER=EXPLOITED",
                            "confirmed": True,
                        },
                    )
            except requests.exceptions.RequestException:
                pass

            break  # Only test on first accessible base

    # ═══════════════════════════════════════════════════════════════════════
    #  Utility
    # ═══════════════════════════════════════════════════════════════════════

    def _get_base_urls(self) -> List[str]:
        """Return list of base URLs to test (main + direct ports)."""
        urls = [self.base_url]
        # Also add direct port variants
        import socket
        for port, proto in [(8080, "http"), (8443, "https"), (443, "https"), (80, "http")]:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                if s.connect_ex((self.target, port)) == 0:
                    urls.append(f"{proto}://{self.target}:{port}")
                s.close()
            except Exception:
                pass
        # Deduplicate while preserving order
        seen = set()
        unique = []
        for u in urls:
            if u not in seen:
                seen.add(u)
                unique.append(u)
        return unique

    def _safe_get(self, url: str) -> Optional[requests.Response]:
        try:
            return requests.get(
                url,
                headers={"User-Agent": USER_AGENT},
                timeout=REQUEST_TIMEOUT,
                allow_redirects=True,
                verify=False,
            )
        except requests.exceptions.RequestException:
            return None

    def _is_error_page(self, body_lower: str) -> bool:
        error_markers = [
            "404 not found", "403 forbidden", "500 internal server error",
            "the requested resource is not available",
        ]
        return any(m in body_lower for m in error_markers)

    def _extract_info_from_response(self, body: str, servlet_name: str) -> str:
        """Extract useful information from the response body."""
        info_lines = []

        # Look for key-value patterns
        kv_patterns = re.findall(
            r"(?:<td[^>]*>|<b>|<strong>)?\s*([\w\s.-]+?)\s*(?:</td>|</b>|</strong>)?"
            r"\s*[:=]\s*(?:<td[^>]*>)?\s*(.+?)(?:</td>|<br|<BR|\n)",
            body
        )
        for key, value in kv_patterns[:20]:
            key = key.strip()
            value = re.sub(r"<[^>]+>", "", value).strip()
            if key and value and len(key) < 50 and len(value) < 200:
                info_lines.append(f"  {key}: {value}")

        # Look for IP addresses
        ips = re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", body)
        if ips:
            unique_ips = list(set(ips))
            info_lines.append(f"  Detected IPs: {', '.join(unique_ips)}")

        # Look for paths
        paths = re.findall(r"(/[\w/.-]+(?:\.(?:xml|properties|conf|cfg|ini|log)))", body)
        if paths:
            info_lines.append(f"  Detected paths: {', '.join(set(paths))}")

        return "\n".join(info_lines) if info_lines else "  (No structured data extracted)"

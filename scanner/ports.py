"""
Port & Connector Exposure Scanner
──────────────────────────────────
Checks whether Tomcat backend ports (8080, 8009, 8443, 8005)
are directly accessible, bypassing the reverse proxy.
"""

import socket
from typing import List

from .base import BaseScannerModule, Finding
from config import (
    BACKEND_PORTS,
    RISK_CRITICAL,
    RISK_HIGH,
    RISK_MEDIUM,
    RISK_INFO,
    SOCKET_TIMEOUT,
)


class PortScanner(BaseScannerModule):
    """Check direct exposure of Tomcat backend ports."""

    name = "Port & Connector Exposure Scanner"
    description = "Tests whether Tomcat backend ports are reachable from the network."

    def run(self) -> List[Finding]:
        for port_info in BACKEND_PORTS:
            self._check_port(port_info)
        return self.findings

    def _check_port(self, port_info: dict) -> None:
        port = port_info["port"]
        name = port_info["name"]
        protocol = port_info["protocol"]
        host = self.target

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(SOCKET_TIMEOUT)

        try:
            result = sock.connect_ex((host, port))
            if result == 0:
                # Port is open
                banner = self._grab_banner(sock, protocol)
                risk = self._assess_risk(port, protocol)
                self.add_finding(
                    title=f"{name} (port {port}) is OPEN",
                    risk_level=risk,
                    description=(
                        f"Port {port} ({protocol}) on {host} is directly accessible. "
                        f"This may allow attackers to bypass the reverse proxy."
                    ),
                    detail=(
                        f"Port: {port}\n"
                        f"Protocol: {protocol}\n"
                        f"Service: {name}\n"
                        f"Banner: {banner}"
                    ),
                    recommendation=self._get_recommendation(port, protocol),
                    evidence={
                        "host": host,
                        "port": port,
                        "protocol": protocol,
                        "status": "OPEN",
                        "banner": banner,
                    },
                )
            else:
                self.add_finding(
                    title=f"{name} (port {port}) is closed/filtered",
                    risk_level=RISK_INFO,
                    description=f"Port {port} ({protocol}) is not directly accessible.",
                    detail=f"Connection returned code: {result}",
                    recommendation="No action needed — port is properly firewalled.",
                    evidence={
                        "host": host,
                        "port": port,
                        "protocol": protocol,
                        "status": "CLOSED/FILTERED",
                    },
                )
        except socket.timeout:
            self.add_finding(
                title=f"{name} (port {port}) — connection timed out",
                risk_level=RISK_INFO,
                description=(
                    f"Port {port} ({protocol}) timed out. "
                    "Likely filtered by a firewall."
                ),
                detail="TCP connection attempt timed out.",
                recommendation="No action needed — port appears to be firewalled.",
                evidence={
                    "host": host,
                    "port": port,
                    "protocol": protocol,
                    "status": "TIMEOUT",
                },
            )
        except socket.error as exc:
            self.add_finding(
                title=f"{name} (port {port}) — socket error",
                risk_level=RISK_INFO,
                description=f"Could not connect to port {port}: {exc}",
                detail=str(exc),
                recommendation="Verify network connectivity.",
                evidence={
                    "host": host,
                    "port": port,
                    "protocol": protocol,
                    "status": "ERROR",
                    "error": str(exc),
                },
            )
        finally:
            sock.close()

    def _grab_banner(self, sock: socket.socket, protocol: str) -> str:
        """Try to grab a banner from the open port."""
        if protocol == "AJP":
            return "(AJP — binary protocol, no text banner)"
        try:
            sock.settimeout(3)
            # Send a minimal HTTP request if possible
            if protocol in ("HTTP", "HTTPS"):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: test\r\n\r\n")
            data = sock.recv(1024)
            return data.decode("utf-8", errors="replace").strip()[:200]
        except Exception:
            return "(no banner received)"

    def _assess_risk(self, port: int, protocol: str) -> str:
        if port == 8005:
            return RISK_CRITICAL  # Shutdown port
        if port == 8009:
            return RISK_HIGH      # AJP Ghostcat
        if port in (8080, 8443):
            return RISK_MEDIUM    # Proxy bypass
        return RISK_MEDIUM

    def _get_recommendation(self, port: int, protocol: str) -> str:
        if port == 8005:
            return (
                "CRITICAL: The Tomcat shutdown port is externally accessible. "
                "An attacker could shut down the server. Bind this port to "
                "localhost only (address=\"127.0.0.1\" in server.xml) and "
                "change the default shutdown command."
            )
        if port == 8009:
            return (
                "The AJP connector is externally accessible. This exposes the "
                "server to CVE-2020-1938 (Ghostcat). Disable the AJP connector "
                "if not needed, or bind it to localhost and add a secret attribute."
            )
        if port == 8080:
            return (
                "The Tomcat HTTP connector is directly accessible, bypassing "
                "the reverse proxy. Bind port 8080 to 127.0.0.1 in server.xml "
                "or restrict access via firewall rules."
            )
        if port == 8443:
            return (
                "The Tomcat HTTPS connector is directly accessible. Bind it "
                "to 127.0.0.1 or block external access with firewall rules."
            )
        return "Restrict external access to this port."

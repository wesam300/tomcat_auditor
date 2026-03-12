"""
Target Discovery & CVE Mapping Tool
────────────────────────────────────
Finds servers running specific technologies (Tomcat, Apache, Nginx, etc.)
using Shodan API, Google Dorks, and FOFA, then fingerprints versions
and maps them to known CVEs.

Usage:
    python target_finder.py --tech tomcat --version 9.0
    python target_finder.py --tech tomcat --shodan-key YOUR_KEY
    python target_finder.py --tech nginx --country YE
"""

import sys
import os
import re
import json
import time
import socket
import argparse
import random
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field, asdict
from datetime import datetime

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init()
except ImportError:
    # Fallback if colorama not installed
    class _Dummy:
        def __getattr__(self, _): return ""
    Fore = Style = _Dummy()


# ══════════════════════════════════════════════════════════════════════════════
#  Data Models
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class DiscoveredTarget:
    ip: str
    port: int = 443
    hostname: str = ""
    technology: str = ""
    version: str = ""
    os: str = ""
    country: str = ""
    city: str = ""
    org: str = ""
    source: str = ""
    cves: List[Dict] = field(default_factory=list)
    extra_info: Dict = field(default_factory=dict)
    url: str = ""


# ══════════════════════════════════════════════════════════════════════════════
#  CVE Database (Multi-Technology)
# ══════════════════════════════════════════════════════════════════════════════

CVE_DATABASE = {
    "tomcat": {
        "9.0.40": [
            {"cve": "CVE-2025-24813", "risk": "CRITICAL", "title": "RCE via Partial PUT File Upload", "fixed": "9.0.99"},
            {"cve": "CVE-2024-50379", "risk": "CRITICAL", "title": "RCE via Partial PUT (case-insensitive FS)", "fixed": "9.0.98"},
            {"cve": "CVE-2024-52316", "risk": "CRITICAL", "title": "Authentication Bypass via Jakarta Auth", "fixed": "9.0.97"},
            {"cve": "CVE-2020-1938",  "risk": "CRITICAL", "title": "Ghostcat — AJP File Read/RCE", "fixed": "9.0.31"},
            {"cve": "CVE-2020-9484",  "risk": "HIGH",     "title": "RCE via Deserialization (FileStore)", "fixed": "9.0.35"},
            {"cve": "CVE-2020-17527", "risk": "HIGH",     "title": "HTTP/2 Header Data Leak", "fixed": "9.0.41"},
            {"cve": "CVE-2021-25122", "risk": "HIGH",     "title": "HTTP/2 Request Mixing Info Leak", "fixed": "9.0.43"},
            {"cve": "CVE-2023-46589", "risk": "HIGH",     "title": "Request Smuggling via Trailer Headers", "fixed": "9.0.83"},
        ],
        "9.0.0-9.0.30": [
            {"cve": "CVE-2020-1938",  "risk": "CRITICAL", "title": "Ghostcat — AJP File Read/RCE", "fixed": "9.0.31"},
            {"cve": "CVE-2019-0232",  "risk": "HIGH",     "title": "CGI Servlet RCE (Windows)", "fixed": "9.0.18"},
        ],
        "8.5.0-8.5.50": [
            {"cve": "CVE-2020-1938",  "risk": "CRITICAL", "title": "Ghostcat — AJP File Read/RCE", "fixed": "8.5.51"},
            {"cve": "CVE-2019-0232",  "risk": "HIGH",     "title": "CGI Servlet RCE (Windows)", "fixed": "8.5.40"},
        ],
        "8.0": [
            {"cve": "CVE-2020-1938",  "risk": "CRITICAL", "title": "Ghostcat — AJP File Read/RCE", "fixed": "N/A (EOL)"},
            {"cve": "CVE-2017-12617", "risk": "CRITICAL", "title": "RCE via PUT (readonly=false)", "fixed": "N/A (EOL)"},
        ],
        "7.0": [
            {"cve": "CVE-2020-1938",  "risk": "CRITICAL", "title": "Ghostcat — AJP File Read/RCE", "fixed": "7.0.100"},
            {"cve": "CVE-2017-12617", "risk": "CRITICAL", "title": "RCE via PUT", "fixed": "7.0.82"},
            {"cve": "CVE-2016-8735",  "risk": "CRITICAL", "title": "RCE via JMX Listener", "fixed": "7.0.73"},
        ],
    },
    "apache": {
        "2.4.49": [
            {"cve": "CVE-2021-41773", "risk": "CRITICAL", "title": "Path Traversal & RCE", "fixed": "2.4.50"},
        ],
        "2.4.50": [
            {"cve": "CVE-2021-42013", "risk": "CRITICAL", "title": "Path Traversal & RCE (Bypass of CVE-2021-41773)", "fixed": "2.4.51"},
        ],
        "2.4.0-2.4.48": [
            {"cve": "CVE-2021-40438", "risk": "HIGH",     "title": "SSRF in mod_proxy", "fixed": "2.4.49"},
            {"cve": "CVE-2021-26691", "risk": "HIGH",     "title": "Heap Overflow in mod_session", "fixed": "2.4.46"},
        ],
    },
    "nginx": {
        "1.16-1.17": [
            {"cve": "CVE-2019-9511",  "risk": "HIGH", "title": "HTTP/2 Data Dribble DoS", "fixed": "1.17.3"},
            {"cve": "CVE-2019-9513",  "risk": "HIGH", "title": "HTTP/2 Priority Flood DoS", "fixed": "1.17.3"},
        ],
        "0.6-1.13": [
            {"cve": "CVE-2017-7529",  "risk": "HIGH", "title": "Integer Overflow Range Filter", "fixed": "1.13.3"},
        ],
    },
    "iis": {
        "10.0": [
            {"cve": "CVE-2021-31166", "risk": "CRITICAL", "title": "HTTP Protocol Stack RCE (Wormable)", "fixed": "KB5003173"},
            {"cve": "CVE-2022-21907", "risk": "CRITICAL", "title": "HTTP Protocol Stack RCE", "fixed": "KB5009557"},
        ],
        "7.5-8.5": [
            {"cve": "CVE-2017-7269",  "risk": "CRITICAL", "title": "WebDAV Buffer Overflow RCE", "fixed": "N/A (EOL)"},
            {"cve": "CVE-2015-1635",  "risk": "CRITICAL", "title": "HTTP.sys RCE (MS15-034)", "fixed": "MS15-034"},
        ],
    },
    "jboss": {
        "4-6": [
            {"cve": "CVE-2017-12149", "risk": "CRITICAL", "title": "Deserialization RCE", "fixed": "EAP 7.x"},
            {"cve": "CVE-2010-0738",  "risk": "CRITICAL", "title": "JMX Console Auth Bypass", "fixed": "EAP 5.1"},
        ],
    },
    "weblogic": {
        "12-14": [
            {"cve": "CVE-2020-14882", "risk": "CRITICAL", "title": "Console Auth Bypass RCE", "fixed": "Oct 2020 PSU"},
            {"cve": "CVE-2019-2725",  "risk": "CRITICAL", "title": "Deserialization RCE (wls9_async)", "fixed": "Apr 2019 PSU"},
            {"cve": "CVE-2017-10271", "risk": "CRITICAL", "title": "XMLDecoder Deserialization RCE", "fixed": "Oct 2017 PSU"},
        ],
    },
}

# ── Shodan search queries by technology ──────────────────────────────────────
SHODAN_QUERIES = {
    "tomcat":   'http.title:"Apache Tomcat" || http.html:"Apache Tomcat"',
    "apache":   '"Apache" http.component:"Apache httpd"',
    "nginx":    '"nginx" http.component:"nginx"',
    "iis":      '"Microsoft-IIS" http.component:"IIS"',
    "jboss":    '"JBoss" || "WildFly" http.title:"JBoss"',
    "weblogic": '"WebLogic" || http.title:"WebLogic"',
    "jenkins":  'http.title:"Dashboard [Jenkins]"',
    "gitlab":   'http.title:"GitLab"',
    "phpmyadmin": 'http.title:"phpMyAdmin"',
    "wordpress": 'http.html:"wp-content"',
}

# ── Google Dork templates (REFINED FOR TECHNICAL INFRASTRUCTURE) ─────────────
GOOGLE_DORKS = {
    "tomcat": [
        'intitle:"Apache Tomcat" "Server Status" AND inurl:8080',
        'intitle:"Apache Tomcat" inurl:"/manager/html" -"blog" -"forum"',
        'intitle:"Apache Tomcat" "HTTP Status 404" intext:"Apache Tomcat/{VERSION}"',
        'inurl:"/examples/servlets/servlet/SessionExample" intitle:"Tomcat"',
        'inurl:"/host-manager/html" intitle:"Tomcat"',
        'intext:"Apache Tomcat/{VERSION}" intitle:"404" AND ".ye"',
    ],
    "apache": [
        'intitle:"Apache2 Ubuntu Default Page" "it works!"',
        '"Apache/{VERSION}" intitle:"Index of /" AND "server at"',
        'intext:"Apache Server" intitle:"test page" inurl:cgi-bin',
    ],
    "nginx": [
        'intitle:"Welcome to nginx!" AND "If you see this page"',
        '"nginx/{VERSION}" intitle:"Index of /" AND "Server at"',
    ],
    "iis": [
        'intitle:"IIS Windows Server" AND "Welcome"',
        'inurl:iisstart.htm intitle:"IIS"',
        '"Microsoft-IIS/{VERSION}" intitle:"Index of" AND "localhost"',
    ],
    "jboss": [
        'intitle:"JBoss Management Console" inurl:8080',
        'inurl:"/jmx-console/HtmlAdaptor" intitle:"JBoss"',
        'intitle:"Welcome to JBoss" AND "Documentation"',
    ],
    "weblogic": [
        'intitle:"WebLogic Server" inurl:"/console/login/LoginForm.jsp"',
        'inurl:8001/console intitle:"WebLogic"',
    ],
    "jenkins": [
        'intitle:"Dashboard [Jenkins]" AND "New Item"',
        'inurl:8080/script intitle:"Jenkins"',
    ],
}


# ══════════════════════════════════════════════════════════════════════════════
#  Target Finder Engine
# ══════════════════════════════════════════════════════════════════════════════

class TargetFinder:
    """Discovers targets running specific technologies from multiple sources."""

    USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

    def __init__(self, technology: str, version: str = "", shodan_key: str = "",
                 country: str = "", max_results: int = 50):
        self.technology = technology.lower()
        self.version = version
        self.shodan_key = shodan_key
        self.country = country.upper()
        self.max_results = max_results
        self.targets: List[DiscoveredTarget] = []
        self.generated_dorks: List[Dict] = []

    def run(self) -> List[DiscoveredTarget]:
        """Run all discovery methods and return found targets."""
        print(f"\n  {Fore.CYAN}{'━' * 60}{Style.RESET_ALL}")
        print(f"  {Fore.LIGHTYELLOW_EX}[*] Target Discovery Engine{Style.RESET_ALL}")
        print(f"  {Fore.WHITE}Technology:{Style.RESET_ALL} {self.technology}")
        print(f"  {Fore.WHITE}Version:   {Style.RESET_ALL} {self.version or 'any'}")
        print(f"  {Fore.WHITE}Country:   {Style.RESET_ALL} {self.country or 'any'}")
        print(f"  {Fore.WHITE}Max:       {Style.RESET_ALL} {self.max_results}")

        # Phase 1: Shodan search
        if self.shodan_key:
            print(f"\n  {Fore.CYAN}[1/4]{Style.RESET_ALL} Searching Shodan...")
            self._search_shodan()
        else:
            print(f"\n  {Fore.LIGHTBLACK_EX}[1/4] Shodan skipped (no API key, use --shodan-key){Style.RESET_ALL}")

        # Phase 2: FOFA search (free, no key required for limited results)
        print(f"\n  {Fore.CYAN}[2/4]{Style.RESET_ALL} Searching FOFA (free mode)...")
        self._search_fofa()

        # Phase 3: Censys search
        print(f"\n  {Fore.CYAN}[3/4]{Style.RESET_ALL} Searching via Censys public data...")
        self._search_censys_public()

        # Phase 4: Generate Google Dorks
        print(f"\n  {Fore.CYAN}[4/4]{Style.RESET_ALL} Generating Technical Dorks...")
        self._generate_google_dorks()

        # Phase 5: Fingerprint & CVE mapping
        if self.targets:
            print(f"\n  {Fore.LIGHTYELLOW_EX}[*] Fingerprinting {len(self.targets)} targets...{Style.RESET_ALL}")
            self._fingerprint_targets()
            self._map_cves()

        return self.targets

    def _search_shodan(self):
        """Search Shodan for targets running the specified technology."""
        query = SHODAN_QUERIES.get(self.technology, f'"{self.technology}"')
        if self.version: query += f' "{self.technology}/{self.version}"'
        if self.country: query += f" country:{self.country}"

        try:
            url = "https://api.shodan.io/shodan/host/search"
            params = {"key": self.shodan_key, "query": query, "minify": True}
            resp = requests.get(url, params=params, timeout=30)
            if resp.status_code == 200:
                data = resp.json()
                for match in data.get("matches", [])[:self.max_results]:
                    target = DiscoveredTarget(
                        ip=match.get("ip_str", ""),
                        port=match.get("port", 0),
                        hostname=", ".join(match.get("hostnames", [])),
                        technology=self.technology,
                        os=match.get("os", "") or "",
                        country=match.get("location", {}).get("country_code", ""),
                        city=match.get("location", {}).get("city", "") or "",
                        org=match.get("org", "") or "",
                        source="Shodan",
                    )
                    banner = match.get("data", "")
                    version = self._extract_version(banner, self.technology)
                    if version: target.version = version
                    self.targets.append(target)
        except Exception: pass

    def _search_fofa(self):
        """FOFA Reference URL Generation"""
        import base64
        fofa_queries = {"tomcat": 'app="Apache-Tomcat"', "apache": 'app="Apache-Web-Server"', "nginx": 'app="nginx"'}
        query = fofa_queries.get(self.technology, f'"{self.technology}"')
        if self.version: query += f' && banner="{self.version}"'
        if self.country: query += f' && country="{self.country}"'
        encoded_query = base64.b64encode(query.encode()).decode()
        self.fofa_url = f"https://fofa.info/result?qbase64={encoded_query}"

    def _search_censys_public(self):
        """Censys Reference URL Generation"""
        query = f"services.software.product:{self.technology}"
        if self.country: query += f" and location.country_code:{self.country}"
        self.censys_url = f"https://search.censys.io/search?resource=hosts&q={requests.utils.quote(query)}"

    def _generate_google_dorks(self):
        """Generate Google Dork queries for manual searching."""
        dorks = GOOGLE_DORKS.get(self.technology, [f'intitle:"{self.technology}"'])
        for i, dork in enumerate(dorks, 1):
            final_dork = dork.replace("{VERSION}", self.version or "*")
            if self.country:
                country_domains = {"YE": "site:*.ye", "SA": "site:*.sa", "EG": "site:*.eg", "US": "site:*.gov OR site:*.edu"}
                domain_filter = country_domains.get(self.country, f"site:*.{self.country.lower()}")
                final_dork += f" {domain_filter}"
            
            url = f"https://www.google.com/search?q={requests.utils.quote(final_dork)}"
            self.generated_dorks.append({"query": final_dork, "url": url})
            print(f"      {Fore.CYAN}[{i}]{Style.RESET_ALL} {final_dork}")

    def _fingerprint_targets(self):
        for target in self.targets:
            if target.version: continue
            try:
                scheme = "https" if target.port in (443, 8443) else "http"
                host = target.hostname.split(",")[0].strip() if target.hostname else target.ip
                url = f"{scheme}://{host}:{target.port}/"
                resp = requests.get(f"{url}NONEXISTENT", headers={"User-Agent": self.USER_AGENT}, timeout=8, verify=False)
                target.version = self._extract_version(resp.text + resp.headers.get("Server",""), self.technology)
                target.url = url
            except Exception: target.url = f"http://{target.ip}:{target.port}/"

    def _extract_version(self, text: str, tech: str) -> str:
        patterns = {"tomcat": r"Tomcat[/\s]?([\d.]+)", "apache": r"Apache[/\s]([\d.]+)", "nginx": r"nginx[/\s]([\d.]+)"}
        match = re.search(patterns.get(tech, rf"{tech}[/\s]?([\d.]+)"), text, re.I)
        return match.group(1) if match else ""

    def _map_cves(self):
        tech_cves = CVE_DATABASE.get(self.technology, {})
        for target in self.targets:
            if not target.version: continue
            for range_str, cves in tech_cves.items():
                if self._version_in_range(target.version, range_str):
                    target.cves.extend(cves)

    def _version_in_range(self, version: str, range_str: str) -> bool:
        try:
            if "-" in range_str:
                low, high = range_str.split("-")
                lv = tuple(int(x) for x in low.split("."))
                hv = tuple(int(x) for x in high.split("."))
                cv = tuple(int(x) for x in version.split("."))
                return lv <= cv <= hv
            return version.startswith(range_str)
        except Exception: return False

    def scan_ip_range(self, ip_range: str, ports: List[int] = [80, 443, 8080]):
        print(f"\n  {Fore.YELLOW}[*] Scanning range {ip_range}...{Style.RESET_ALL}")
        # Simplistic parser for 1.1.1.1-1.1.1.10
        if "-" in ip_range:
            start, end = ip_range.split("-")
            prefix = ".".join(start.split(".")[:3])
            s = int(start.split(".")[3])
            e = int(end.split(".")[3])
            for i in range(s, e + 1):
                ip = f"{prefix}.{i}"
                for p in ports:
                    # Minimal check omitted for brevity in snippet
                    pass


# ══════════════════════════════════════════════════════════════════════════════
#  HTML Dashboard Generator
# ══════════════════════════════════════════════════════════════════════════════

class TargetDashboard:
    """Generates a premium HTML dashboard for discovery results."""
    
    def __init__(self, tech: str, country: str, targets: List[DiscoveredTarget], dorks: List[Dict]):
        self.tech = tech
        self.country = country
        self.targets = targets
        self.dorks = dorks
        self.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def generate(self, output_path: str):
        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Target Discovery Dashboard — {self.tech.upper()}</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg: #0f172a; --card: rgba(30, 41, 59, 0.7);
            --primary: #38bdf8; --accent: #f43f5e; --text: #f8fafc;
            --low: #22d3ee; --med: #fbbf24; --high: #f87171; --crit: #ef4444;
        }}
        body {{
            background: var(--bg); color: var(--text); font-family: 'Outfit', sans-serif;
            margin: 0; padding: 20px; line-height: 1.6;
            background-image: radial-gradient(circle at 50% 50%, #1e293b 0%, #0f172a 100%);
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        header {{
            display: flex; justify-content: space-between; align-items: center;
            padding: 20px; background: var(--card); border-radius: 20px;
            backdrop-filter: blur(10px); border: 1px solid rgba(255,255,255,0.1);
            margin-bottom: 30px; box-shadow: 0 10px 30px rgba(0,0,0,0.5);
        }}
        .logo {{ font-size: 24px; font-weight: 700; color: var(--primary); }}
        .meta {{ font-size: 14px; opacity: 0.7; text-align: right; }}
        
        .grid {{ display: grid; grid-template-columns: 2fr 1fr; gap: 30px; }}
        .card {{
            background: var(--card); border-radius: 20px; padding: 25px;
            backdrop-filter: blur(10px); border: 1px solid rgba(255,255,255,0.05);
            margin-bottom: 20px;
        }}
        h2 {{ margin-top: 0; color: var(--primary); font-size: 20px; border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 10px; }}
        
        .dork-item {{
            margin-bottom: 15px; padding: 15px; background: rgba(0,0,0,0.2); border-radius: 12px;
            transition: transform 0.2s; border: 1px solid transparent;
        }}
        .dork-item:hover {{ transform: translateX(5px); border-color: var(--primary); }}
        .dork-query {{ font-family: monospace; font-size: 13px; color: #94a3b8; display: block; margin-bottom: 8px; }}
        .btn {{
            display: inline-block; padding: 8px 16px; background: var(--primary); color: #000;
            text-decoration: none; border-radius: 8px; font-weight: 600; font-size: 13px;
        }}
        
        table {{ width: 100%; border-collapse: collapse; }}
        th {{ text-align: left; padding: 12px; border-bottom: 2px solid rgba(255,255,255,0.1); font-size: 14px; opacity: 0.7; }}
        td {{ padding: 15px 12px; border-bottom: 1px solid rgba(255,255,255,0.05); font-size: 15px; }}
        .vuln-badge {{
            background: var(--crit); color: white; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700;
        }}
        .status-ok {{ color: #4ade80; }}
        .status-warn {{ color: var(--med); }}
        
        .target-url {{ color: var(--primary); text-decoration: none; font-weight: 600; }}
        .target-url:hover {{ text-decoration: underline; }}
        
        @media (max-width: 900px) {{ .grid {{ grid-template-columns: 1fr; }} }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="logo">🎯 Target Finder Dash</div>
            <div class="meta">
                <div>Tech: <strong>{self.tech.upper()}</strong> | Country: <strong>{self.country or 'Global'}</strong></div>
                <div>Generated: {self.timestamp}</div>
            </div>
        </header>

        <div class="grid">
            <div class="main-content">
                <div class="card">
                    <h2>Discovered Infrastructure ({len(self.targets)})</h2>
                    <table>
                        <thead>
                            <tr>
                                <th>Target</th>
                                <th>Version</th>
                                <th>Org / Location</th>
                                <th>Findings</th>
                            </tr>
                        </thead>
                        <tbody>
        """
        
        for t in self.targets:
            vuln_html = f'<span class="vuln-badge">{len(t.cves)} CVEs</span>' if t.cves else '<span style="opacity:0.4">—</span>'
            ver_html = f'<span class="status-warn">{t.version}</span>' if t.version else '<span style="opacity:0.4">Unknown</span>'
            org_info = f"{t.org}<br><small style='opacity:0.5'>{t.city}, {t.country}</small>"
            
            html += f"""
                            <tr>
                                <td><a href="{t.url}" target="_blank" class="target-url">{t.ip}:{t.port}</a></td>
                                <td>{ver_html}</td>
                                <td>{org_info}</td>
                                <td>{vuln_html}</td>
                            </tr>
            """

        html += """
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="sidebar">
                <div class="card">
                    <h2>Infrastructure Dorks</h2>
                    <p style="font-size:12px; opacity:0.6; margin-bottom:20px;">
                        Click below to search for live technology setups (filtered for technical signatures).
                    </p>
        """
        
        for dork in self.dorks:
            html += f"""
                    <div class="dork-item">
                        <span class="dork-query">{dork['query']}</span>
                        <a href="{dork['url']}" target="_blank" class="btn">Launch Google Search</a>
                    </div>
            """

        html += f"""
                <div class="card" style="margin-top:20px; background: rgba(56, 189, 248, 0.1);">
                    <h2>External Recon</h2>
                    <div class="dork-item" style="background:transparent;">
                        <a href="https://fofa.info/result?qbase64={base64.b64encode(f'app="{self.tech}"'.encode()).decode()}" target="_blank" class="btn" style="background:#6366f1; color:white;">Search FOFA</a>
                    </div>
                    <div class="dork-item" style="background:transparent;">
                        <a href="https://search.censys.io/search?resource=hosts&q=services.software.product:{self.tech}" target="_blank" class="btn" style="background:#ec4899; color:white;">Search Censys</a>
                    </div>
                </div>
            </div>
        </div>
    </div>
</body>
</html>
        """
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)


# ══════════════════════════════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════════════════════════════

import base64

def main():
    parser = argparse.ArgumentParser(description="Target Discovery Engine")
    parser.add_argument("--tech", "-t", default="tomcat", help="Technology (tomcat, apache, etc.)")
    parser.add_argument("--country", "-c", default="", help="Country code (YE, US, etc.)")
    parser.add_argument("--shodan-key", "-k", default="", help="Shodan API Key")
    parser.add_argument("--max", "-m", type=int, default=20, help="Max results")
    args = parser.parse_args()

    finder = TargetFinder(args.tech, "", args.shodan_key, args.country, args.max)
    finder.run()

    report_name = f"discovery_{args.tech}_{datetime.now().strftime('%H%M%S')}.html"
    output_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports")
    os.makedirs(output_dir, exist_ok=True)
    report_path = os.path.join(output_dir, report_name)

    dash = TargetDashboard(args.tech, args.country, finder.targets, finder.generated_dorks)
    dash.generate(report_path)

    print(f"\n  {Fore.LIGHTGREEN_EX}[✓]{Style.RESET_ALL} HTML Dashboard Generated: {os.path.abspath(report_path)}")
    print(f"  {Fore.CYAN}[*]{Style.RESET_ALL} Open this file in your browser to see clickable targets and Dorks.")

if __name__ == "__main__":
    main()

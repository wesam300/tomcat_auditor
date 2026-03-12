"""
Tomcat Security Auditor — CLI Entry Point
──────────────────────────────────────────
Usage:
    python main.py --target <hostname> [--scheme https] [--output-dir ./reports]

Example:
    python main.py --target example.com
    python main.py --target 192.168.1.50 --scheme http --output-dir D:\\reports
"""

import sys
import os
import time
import argparse
import warnings

# Suppress SSL warnings for self-signed certs (common in test environments)
warnings.filterwarnings("ignore", message="Unverified HTTPS request")

# Ensure the project root is on the path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from colorama import init as colorama_init, Fore, Style

from config import (
    TOOL_NAME,
    TOOL_VERSION,
    RISK_CRITICAL,
    RISK_HIGH,
    RISK_MEDIUM,
    RISK_LOW,
    RISK_INFO,
)
from scanner.manager import ManagerScanner
from scanner.ports import PortScanner
from scanner.methods import MethodScanner
from scanner.headers import HeadersScanner
from scanner.defaults import DefaultsScanner
from scanner.bypass import BypassScanner
from scanner.examples import ExamplesExploiter
from scanner.cve_scanner import CVEScanner
from scanner.ghostcat import GhostcatExplorer
from report.generator import ReportGenerator


# ── Color mapping ─────────────────────────────────────────────────────────────
RISK_FORE = {
    RISK_CRITICAL: Fore.LIGHTRED_EX,
    RISK_HIGH: Fore.RED,
    RISK_MEDIUM: Fore.YELLOW,
    RISK_LOW: Fore.CYAN,
    RISK_INFO: Fore.LIGHTBLUE_EX,
}


def banner():
    colorama_init()
    print(f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   ████████╗ ██████╗ ███╗   ███╗ ██████╗ █████╗ ████████╗    ║
║   ╚══██╔══╝██╔═══██╗████╗ ████║██╔════╝██╔══██╗╚══██╔══╝    ║
║      ██║   ██║   ██║██╔████╔██║██║     ███████║   ██║        ║
║      ██║   ██║   ██║██║╚██╔╝██║██║     ██╔══██║   ██║        ║
║      ██║   ╚██████╔╝██║ ╚═╝ ██║╚██████╗██║  ██║   ██║        ║
║      ╚═╝    ╚═════╝ ╚═╝     ╚═╝ ╚═════╝╚═╝  ╚═╝   ╚═╝        ║
║                                                              ║
║         {Fore.WHITE}Security Auditor v{TOOL_VERSION}{Fore.CYAN}                            ║
║         {Fore.LIGHTBLACK_EX}Apache Tomcat 9.0.x Assessment Tool{Fore.CYAN}              ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
""")


def print_status(label: str, msg: str, color=Fore.CYAN):
    print(f"  {color}[*]{Style.RESET_ALL} {label}: {msg}")


def print_finding_summary(finding):
    risk = finding.risk_level
    color = RISK_FORE.get(risk, Fore.WHITE)
    print(f"    {color}[{risk:8s}]{Style.RESET_ALL} {finding.title}")


def main():
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} — Apache Tomcat 9.0.x Security Assessment",
        epilog="This tool performs non-destructive security exposure assessment only.",
    )
    parser.add_argument(
        "--target", "-t",
        required=True,
        help="Target hostname or IP address (e.g. example.com)",
    )
    parser.add_argument(
        "--scheme", "-s",
        default="https",
        choices=["http", "https"],
        help="URL scheme (default: https)",
    )
    parser.add_argument(
        "--output-dir", "-o",
        default=None,
        help="Output directory for reports (default: ./reports)",
    )
    parser.add_argument(
        "--exploit", "-e",
        action="store_true",
        default=False,
        help="Enable bypass & exploitation scanner (authorized pentest only)",
    )

    args = parser.parse_args()

    target = args.target
    scheme = args.scheme
    exploit_mode = args.exploit
    output_dir = args.output_dir or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "reports"
    )

    banner()

    print(f"  {Fore.WHITE}Target  :{Style.RESET_ALL} {scheme}://{target}")
    print(f"  {Fore.WHITE}Output  :{Style.RESET_ALL} {output_dir}")
    exploit_label = f"{Fore.LIGHTRED_EX}ENABLED{Style.RESET_ALL}" if exploit_mode else f"{Fore.LIGHTBLACK_EX}disabled (use --exploit to enable){Style.RESET_ALL}"
    print(f"  {Fore.WHITE}Exploit :{Style.RESET_ALL} {exploit_label}")
    print(f"  {Fore.WHITE}Started :{Style.RESET_ALL} {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print()

    # ── Scanners ──────────────────────────────────────────────────────────
    scanners = [
        ("Manager Endpoint Scanner",         ManagerScanner(target, scheme)),
        ("Port & Connector Exposure Scanner", PortScanner(target, scheme)),
        ("HTTP Method Scanner",               MethodScanner(target, scheme)),
        ("Security Headers Scanner",          HeadersScanner(target, scheme)),
        ("Default Application Scanner",       DefaultsScanner(target, scheme)),
    ]

    if exploit_mode:
        print(f"\n  {Fore.LIGHTRED_EX}⚠  EXPLOIT MODE ENABLED — Authorized Pentest Only!{Style.RESET_ALL}")
        scanners.append(
            ("🔓 Bypass & Exploitation Scanner", BypassScanner(target, scheme))
        )
        scanners.append(
            ("🔍 Examples Exploiter & Info Extraction", ExamplesExploiter(target, scheme))
        )
        scanners.append(
            ("🛡️ CVE Vulnerability Scanner", CVEScanner(target, scheme))
        )
        scanners.append(
            ("👻 Ghostcat File Explorer", GhostcatExplorer(target, scheme))
        )

    all_findings = []
    start_time = time.time()
    detected_version = ""

    for scanner_name, scanner in scanners:
        print(f"\n  {Fore.CYAN}{'━' * 60}{Style.RESET_ALL}")
        print_status("SCANNING", scanner_name, Fore.LIGHTYELLOW_EX)
        print(f"  {Fore.LIGHTBLACK_EX}{scanner.description}{Style.RESET_ALL}")

        # Feed detected version to CVE scanner
        if isinstance(scanner, CVEScanner) and detected_version:
            scanner.detected_version = detected_version

        t0 = time.time()
        try:
            findings = scanner.run()
        except Exception as exc:
            print(f"    {Fore.RED}[ERROR]{Style.RESET_ALL} {exc}")
            import traceback
            traceback.print_exc()
            findings = []
        elapsed = time.time() - t0

        all_findings.extend(findings)

        # Extract version from defaults scanner findings
        if isinstance(scanner, DefaultsScanner):
            for f in findings:
                if "version disclosed" in f.title.lower():
                    import re
                    ver_match = re.search(r"(\d+\.\d+\.\d+)", f.title)
                    if ver_match:
                        detected_version = ver_match.group(1)
                        print(f"    {Fore.LIGHTYELLOW_EX}[!] Detected Tomcat version: {detected_version}{Style.RESET_ALL}")

        for f in findings:
            print_finding_summary(f)

        print_status("Completed", f"{len(findings)} finding(s) in {elapsed:.1f}s")

    total_duration = time.time() - start_time

    # ── Summary ───────────────────────────────────────────────────────────
    print(f"\n  {Fore.CYAN}{'━' * 60}{Style.RESET_ALL}")
    print(f"\n  {Fore.WHITE}╔══ SCAN COMPLETE ════════════════════════════════════════╗{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}║{Style.RESET_ALL}  Total Findings  : {len(all_findings):<36}{Fore.WHITE}║{Style.RESET_ALL}")

    from collections import Counter
    counts = Counter(f.risk_level for f in all_findings)
    for risk in [RISK_CRITICAL, RISK_HIGH, RISK_MEDIUM, RISK_LOW, RISK_INFO]:
        c = counts.get(risk, 0)
        color = RISK_FORE.get(risk, Fore.WHITE)
        label = f"  {risk:8s} : {c}"
        print(f"  {Fore.WHITE}║{Style.RESET_ALL}  {color}{label:<36}{Style.RESET_ALL}{Fore.WHITE}║{Style.RESET_ALL}")

    print(f"  {Fore.WHITE}║{Style.RESET_ALL}  Duration        : {total_duration:.1f}s{' ' * (36 - len(f'{total_duration:.1f}s'))}{Fore.WHITE}║{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}╚════════════════════════════════════════════════════════╝{Style.RESET_ALL}")

    # ── Generate Reports ──────────────────────────────────────────────────
    print(f"\n  {Fore.LIGHTYELLOW_EX}[*]{Style.RESET_ALL} Generating reports...")

    report_gen = ReportGenerator(target, all_findings, total_duration)

    txt_path = report_gen.generate_txt(output_dir)
    html_path = report_gen.generate_html(output_dir)

    print(f"  {Fore.LIGHTGREEN_EX}[✓]{Style.RESET_ALL} TXT  report: {txt_path}")
    print(f"  {Fore.LIGHTGREEN_EX}[✓]{Style.RESET_ALL} HTML report: {html_path}")
    print()
    print(f"  {Fore.LIGHTBLACK_EX}Open the HTML report in a browser for the best viewing experience.{Style.RESET_ALL}")
    print()

    return 0


if __name__ == "__main__":
    sys.exit(main())

"""
Report Generator
────────────────
Generates professional HTML and TXT assessment reports.
"""

import os
from datetime import datetime
from typing import List, Dict, Any
from collections import Counter

from scanner.base import Finding
from config import (
    TOOL_NAME,
    TOOL_VERSION,
    RISK_ORDER,
    RISK_CRITICAL,
    RISK_HIGH,
    RISK_MEDIUM,
    RISK_LOW,
    RISK_INFO,
    RISK_HTML_COLORS,
)


class ReportGenerator:
    """Generate HTML and TXT pentest reports from scanner findings."""

    def __init__(self, target: str, findings: List[Finding], scan_duration: float):
        self.target = target
        self.findings = sorted(findings, key=lambda f: RISK_ORDER.get(f.risk_level, 99))
        self.scan_duration = scan_duration
        self.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.date_stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    @property
    def risk_counts(self) -> Dict[str, int]:
        counts = Counter(f.risk_level for f in self.findings)
        return {
            RISK_CRITICAL: counts.get(RISK_CRITICAL, 0),
            RISK_HIGH: counts.get(RISK_HIGH, 0),
            RISK_MEDIUM: counts.get(RISK_MEDIUM, 0),
            RISK_LOW: counts.get(RISK_LOW, 0),
            RISK_INFO: counts.get(RISK_INFO, 0),
        }

    @property
    def overall_risk(self) -> str:
        c = self.risk_counts
        if c[RISK_CRITICAL] > 0:
            return RISK_CRITICAL
        if c[RISK_HIGH] > 0:
            return RISK_HIGH
        if c[RISK_MEDIUM] > 0:
            return RISK_MEDIUM
        if c[RISK_LOW] > 0:
            return RISK_LOW
        return RISK_INFO

    # ══════════════════════════════════════════════════════════════════════
    #  TXT Report
    # ══════════════════════════════════════════════════════════════════════

    def generate_txt(self, output_dir: str) -> str:
        """Generate a plain-text report and return the file path."""
        os.makedirs(output_dir, exist_ok=True)
        path = os.path.join(output_dir, f"tomcat_audit_{self.date_stamp}.txt")

        lines = []
        w = lines.append
        sep = "=" * 78

        w(sep)
        w(f"  {TOOL_NAME} v{TOOL_VERSION}")
        w(f"  Security Assessment Report")
        w(sep)
        w("")
        w(f"  Target      : {self.target}")
        w(f"  Date        : {self.timestamp}")
        w(f"  Duration    : {self.scan_duration:.1f} seconds")
        w(f"  Overall Risk: {self.overall_risk}")
        w("")

        # ── Executive Summary ──────────────────────────────────────────────
        w(sep)
        w("  EXECUTIVE SUMMARY")
        w(sep)
        w("")
        c = self.risk_counts
        w(f"  Total findings: {len(self.findings)}")
        w(f"    CRITICAL : {c[RISK_CRITICAL]}")
        w(f"    HIGH     : {c[RISK_HIGH]}")
        w(f"    MEDIUM   : {c[RISK_MEDIUM]}")
        w(f"    LOW      : {c[RISK_LOW]}")
        w(f"    INFO     : {c[RISK_INFO]}")
        w("")

        overall = self.overall_risk
        if overall == RISK_CRITICAL:
            w("  *** CRITICAL ISSUES DETECTED ***")
            w("  Immediate remediation is required. Critical vulnerabilities")
            w("  were found that could lead to complete server compromise.")
        elif overall == RISK_HIGH:
            w("  ** HIGH-RISK ISSUES DETECTED **")
            w("  Significant security weaknesses were identified that should")
            w("  be addressed promptly to reduce exposure.")
        elif overall == RISK_MEDIUM:
            w("  * MEDIUM-RISK ISSUES DETECTED *")
            w("  Several hardening improvements are recommended to align")
            w("  with security best practices.")
        else:
            w("  The target appears to be reasonably well-configured.")
            w("  Minor improvements are noted below.")
        w("")

        # ── Technical Findings ─────────────────────────────────────────────
        w(sep)
        w("  TECHNICAL FINDINGS")
        w(sep)
        w("")

        for i, f in enumerate(self.findings, 1):
            w(f"  [{f.risk_level}] Finding #{i}: {f.title}")
            w(f"  {'─' * 60}")
            w(f"  Risk Level   : {f.risk_level}")
            w(f"  Description  : {f.description}")
            if f.detail:
                w(f"  Details      :")
                for line in f.detail.split("\n"):
                    w(f"    {line}")
            if f.recommendation:
                w(f"  Recommendation: {f.recommendation}")
            w("")

        # ── Recommendations ────────────────────────────────────────────────
        w(sep)
        w("  RECOMMENDATIONS SUMMARY")
        w(sep)
        w("")

        actionable = [f for f in self.findings if f.risk_level in (RISK_CRITICAL, RISK_HIGH, RISK_MEDIUM)]
        if actionable:
            for i, f in enumerate(actionable, 1):
                w(f"  {i}. [{f.risk_level}] {f.title}")
                w(f"     → {f.recommendation}")
                w("")
        else:
            w("  No critical, high, or medium findings to address.")
        w("")

        w(sep)
        w(f"  Report generated by {TOOL_NAME} v{TOOL_VERSION}")
        w(f"  Disclaimer: This report is for authorized security assessment only.")
        w(sep)

        with open(path, "w", encoding="utf-8") as fout:
            fout.write("\n".join(lines))

        return path

    # ══════════════════════════════════════════════════════════════════════
    #  HTML Report
    # ══════════════════════════════════════════════════════════════════════

    def generate_html(self, output_dir: str) -> str:
        """Generate a styled HTML report and return the file path."""
        os.makedirs(output_dir, exist_ok=True)
        path = os.path.join(output_dir, f"tomcat_audit_{self.date_stamp}.html")

        c = self.risk_counts
        overall_color = RISK_HTML_COLORS.get(self.overall_risk, "#666")

        findings_html = self._render_findings_html()
        recommendations_html = self._render_recommendations_html()

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{TOOL_NAME} — Assessment Report</title>
<style>
  :root {{
    --bg: #0f172a;
    --surface: #1e293b;
    --surface2: #334155;
    --text: #e2e8f0;
    --text-muted: #94a3b8;
    --accent: #38bdf8;
    --critical: {RISK_HTML_COLORS[RISK_CRITICAL]};
    --high: {RISK_HTML_COLORS[RISK_HIGH]};
    --medium: {RISK_HTML_COLORS[RISK_MEDIUM]};
    --low: {RISK_HTML_COLORS[RISK_LOW]};
    --info: {RISK_HTML_COLORS[RISK_INFO]};
    --border: #475569;
  }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
    padding: 0;
  }}
  .container {{
    max-width: 1100px;
    margin: 0 auto;
    padding: 20px 30px;
  }}
  /* Header */
  .report-header {{
    background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
    border-bottom: 3px solid var(--accent);
    padding: 40px 30px;
    text-align: center;
  }}
  .report-header h1 {{
    font-size: 2rem;
    color: var(--accent);
    margin-bottom: 8px;
    letter-spacing: 2px;
  }}
  .report-header .subtitle {{
    color: var(--text-muted);
    font-size: 1.1rem;
  }}
  .meta-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 16px;
    margin-top: 30px;
  }}
  .meta-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px 20px;
    text-align: center;
  }}
  .meta-card .label {{
    font-size: 0.8rem;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 1px;
  }}
  .meta-card .value {{
    font-size: 1.3rem;
    font-weight: 700;
    margin-top: 4px;
  }}
  /* Risk summary */
  .risk-summary {{
    display: flex;
    gap: 12px;
    justify-content: center;
    flex-wrap: wrap;
    margin: 30px 0;
  }}
  .risk-badge {{
    padding: 10px 22px;
    border-radius: 8px;
    font-weight: 700;
    font-size: 0.95rem;
    border: 2px solid;
    min-width: 120px;
    text-align: center;
  }}
  .risk-badge .count {{
    font-size: 1.6rem;
    display: block;
  }}
  .risk-badge.critical {{ border-color: var(--critical); color: var(--critical); background: rgba(220,53,69,.1); }}
  .risk-badge.high     {{ border-color: var(--high);     color: var(--high);     background: rgba(231,76,60,.1); }}
  .risk-badge.medium   {{ border-color: var(--medium);   color: var(--medium);   background: rgba(243,156,18,.1); }}
  .risk-badge.low      {{ border-color: var(--low);      color: var(--low);      background: rgba(52,152,219,.1); }}
  .risk-badge.info     {{ border-color: var(--info);     color: var(--info);     background: rgba(23,162,184,.1); }}
  /* Sections */
  .section {{
    margin: 35px 0;
  }}
  .section h2 {{
    font-size: 1.4rem;
    color: var(--accent);
    border-bottom: 2px solid var(--surface2);
    padding-bottom: 10px;
    margin-bottom: 20px;
  }}
  /* Executive Summary */
  .exec-summary {{
    background: var(--surface);
    border-left: 4px solid {overall_color};
    border-radius: 0 8px 8px 0;
    padding: 20px 24px;
  }}
  .exec-summary p {{
    margin-bottom: 10px;
  }}
  /* Finding cards */
  .finding {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: 16px;
    overflow: hidden;
  }}
  .finding-header {{
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 14px 20px;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
  }}
  .finding-header:hover {{
    background: var(--surface2);
  }}
  .risk-pill {{
    padding: 4px 14px;
    border-radius: 20px;
    font-size: 0.75rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 1px;
    white-space: nowrap;
  }}
  .risk-pill.critical {{ background: var(--critical); color: #fff; }}
  .risk-pill.high     {{ background: var(--high);     color: #fff; }}
  .risk-pill.medium   {{ background: var(--medium);   color: #fff; }}
  .risk-pill.low      {{ background: var(--low);      color: #fff; }}
  .risk-pill.info     {{ background: var(--info);     color: #fff; }}
  .finding-title {{
    flex: 1;
    font-weight: 600;
  }}
  .finding-body {{
    padding: 18px 20px;
  }}
  .finding-body .field {{
    margin-bottom: 12px;
  }}
  .finding-body .field-label {{
    font-size: 0.8rem;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.5px;
    margin-bottom: 3px;
  }}
  .finding-body pre {{
    background: var(--bg);
    padding: 12px 16px;
    border-radius: 6px;
    font-size: 0.85rem;
    overflow-x: auto;
    white-space: pre-wrap;
    color: var(--text);
  }}
  /* Recommendations */
  .rec-item {{
    display: flex;
    gap: 12px;
    align-items: flex-start;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 20px;
    margin-bottom: 10px;
  }}
  .rec-number {{
    background: var(--accent);
    color: var(--bg);
    width: 28px;
    height: 28px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 700;
    font-size: 0.85rem;
    flex-shrink: 0;
  }}
  .rec-text {{
    flex: 1;
  }}
  .rec-text .rec-title {{
    font-weight: 600;
    margin-bottom: 4px;
  }}
  .rec-text .rec-action {{
    color: var(--text-muted);
    font-size: 0.9rem;
  }}
  /* Footer */
  .footer {{
    text-align: center;
    padding: 30px;
    color: var(--text-muted);
    font-size: 0.85rem;
    border-top: 1px solid var(--border);
    margin-top: 40px;
  }}
  @media print {{
    body {{ background: #fff; color: #222; }}
    .finding {{ break-inside: avoid; }}
  }}
</style>
</head>
<body>

<div class="report-header">
  <h1>🔒 {TOOL_NAME}</h1>
  <div class="subtitle">Security Assessment Report — Apache Tomcat 9.0.x</div>
  <div class="meta-grid">
    <div class="meta-card">
      <div class="label">Target</div>
      <div class="value">{self.target}</div>
    </div>
    <div class="meta-card">
      <div class="label">Date</div>
      <div class="value">{self.timestamp}</div>
    </div>
    <div class="meta-card">
      <div class="label">Duration</div>
      <div class="value">{self.scan_duration:.1f}s</div>
    </div>
    <div class="meta-card">
      <div class="label">Overall Risk</div>
      <div class="value" style="color:{overall_color}">{self.overall_risk}</div>
    </div>
  </div>
</div>

<div class="container">

  <!-- Risk Summary Badges -->
  <div class="risk-summary">
    <div class="risk-badge critical"><span class="count">{c[RISK_CRITICAL]}</span>Critical</div>
    <div class="risk-badge high"><span class="count">{c[RISK_HIGH]}</span>High</div>
    <div class="risk-badge medium"><span class="count">{c[RISK_MEDIUM]}</span>Medium</div>
    <div class="risk-badge low"><span class="count">{c[RISK_LOW]}</span>Low</div>
    <div class="risk-badge info"><span class="count">{c[RISK_INFO]}</span>Info</div>
  </div>

  <!-- Executive Summary -->
  <div class="section">
    <h2>📋 Executive Summary</h2>
    <div class="exec-summary">
      {self._executive_summary_html()}
    </div>
  </div>

  <!-- Technical Findings -->
  <div class="section">
    <h2>🔍 Technical Findings ({len(self.findings)} total)</h2>
    {findings_html}
  </div>

  <!-- Recommendations -->
  <div class="section">
    <h2>💡 Recommendations</h2>
    {recommendations_html}
  </div>

</div>

<div class="footer">
  Report generated by {TOOL_NAME} v{TOOL_VERSION}<br>
  This report is intended for authorized security assessment purposes only.<br>
  No exploitation, brute force, or protection bypass techniques were used.
</div>

</body>
</html>"""

        with open(path, "w", encoding="utf-8") as fout:
            fout.write(html)

        return path

    # ── internal helpers ───────────────────────────────────────────────────

    def _executive_summary_html(self) -> str:
        overall = self.overall_risk
        c = self.risk_counts
        total = len(self.findings)

        if overall == RISK_CRITICAL:
            summary = (
                f"<p><strong style='color:var(--critical)'>CRITICAL ISSUES DETECTED.</strong> "
                f"The assessment identified <strong>{total}</strong> findings, including "
                f"<strong>{c[RISK_CRITICAL]}</strong> critical issue(s). "
                f"Immediate remediation is required to prevent potential server compromise.</p>"
            )
        elif overall == RISK_HIGH:
            summary = (
                f"<p><strong style='color:var(--high)'>HIGH-RISK ISSUES DETECTED.</strong> "
                f"The assessment identified <strong>{total}</strong> findings, including "
                f"<strong>{c[RISK_HIGH]}</strong> high-risk issue(s). "
                f"Prompt action is recommended to reduce the attack surface.</p>"
            )
        elif overall == RISK_MEDIUM:
            summary = (
                f"<p><strong style='color:var(--medium)'>MEDIUM-RISK ISSUES DETECTED.</strong> "
                f"The assessment identified <strong>{total}</strong> findings. "
                f"Several hardening improvements should be applied to meet security best practices.</p>"
            )
        else:
            summary = (
                f"<p>The assessment identified <strong>{total}</strong> findings. "
                f"The target appears to be reasonably well-configured with minor improvements noted.</p>"
            )

        summary += (
            f"<p>The scan covered management endpoint exposure, port/connector accessibility, "
            f"dangerous HTTP methods, security headers, and default application exposure.</p>"
        )
        return summary

    def _render_findings_html(self) -> str:
        parts = []
        for i, f in enumerate(self.findings, 1):
            risk_cls = f.risk_level.lower()
            detail_html = ""
            if f.detail:
                escaped_detail = (
                    f.detail
                    .replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;")
                )
                detail_html = f"""
              <div class="field">
                <div class="field-label">Details</div>
                <pre>{escaped_detail}</pre>
              </div>"""

            rec_html = ""
            if f.recommendation:
                escaped_rec = (
                    f.recommendation
                    .replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;")
                )
                rec_html = f"""
              <div class="field">
                <div class="field-label">Recommendation</div>
                <p>{escaped_rec}</p>
              </div>"""

            escaped_desc = (
                f.description
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )

            parts.append(f"""
    <div class="finding">
      <div class="finding-header" onclick="this.nextElementSibling.style.display = this.nextElementSibling.style.display === 'none' ? 'block' : 'none'">
        <span class="risk-pill {risk_cls}">{f.risk_level}</span>
        <span class="finding-title">#{i} — {f.title}</span>
        <span style="color:var(--text-muted)">▼</span>
      </div>
      <div class="finding-body">
        <div class="field">
          <div class="field-label">Description</div>
          <p>{escaped_desc}</p>
        </div>{detail_html}{rec_html}
      </div>
    </div>""")

        return "\n".join(parts)

    def _render_recommendations_html(self) -> str:
        actionable = [
            f for f in self.findings
            if f.risk_level in (RISK_CRITICAL, RISK_HIGH, RISK_MEDIUM)
        ]
        if not actionable:
            return "<p style='color:var(--text-muted)'>No critical, high, or medium findings to address.</p>"

        parts = []
        for i, f in enumerate(actionable, 1):
            risk_cls = f.risk_level.lower()
            escaped_title = f.title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            escaped_rec = f.recommendation.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            parts.append(f"""
    <div class="rec-item">
      <div class="rec-number">{i}</div>
      <div class="rec-text">
        <div class="rec-title"><span class="risk-pill {risk_cls}" style="font-size:.7rem;margin-right:6px">{f.risk_level}</span> {escaped_title}</div>
        <div class="rec-action">{escaped_rec}</div>
      </div>
    </div>""")

        return "\n".join(parts)

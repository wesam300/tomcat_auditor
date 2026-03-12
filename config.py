"""
Configuration constants for Tomcat Security Auditor.
"""

# ── Tool identity ──────────────────────────────────────────────────────────────
TOOL_NAME = "Tomcat Security Auditor"
TOOL_VERSION = "1.0.0"
TOOL_AUTHOR = "Security Research"

# ── Risk levels ────────────────────────────────────────────────────────────────
RISK_CRITICAL = "CRITICAL"
RISK_HIGH = "HIGH"
RISK_MEDIUM = "MEDIUM"
RISK_LOW = "LOW"
RISK_INFO = "INFO"

RISK_ORDER = {
    RISK_CRITICAL: 0,
    RISK_HIGH: 1,
    RISK_MEDIUM: 2,
    RISK_LOW: 3,
    RISK_INFO: 4,
}

RISK_COLORS = {
    RISK_CRITICAL: "\033[91m",  # Red
    RISK_HIGH: "\033[31m",      # Dark Red
    RISK_MEDIUM: "\033[93m",    # Yellow
    RISK_LOW: "\033[94m",       # Blue
    RISK_INFO: "\033[36m",      # Cyan
}

RISK_HTML_COLORS = {
    RISK_CRITICAL: "#dc3545",
    RISK_HIGH: "#e74c3c",
    RISK_MEDIUM: "#f39c12",
    RISK_LOW: "#3498db",
    RISK_INFO: "#17a2b8",
}

# ── Manager endpoints to probe ────────────────────────────────────────────────
MANAGER_ENDPOINTS = [
    "/manager/",
    "/manager/html",
    "/manager/status",
    "/host-manager/",
    "/host-manager/html",
]

# ── Default Tomcat applications to check ──────────────────────────────────────
DEFAULT_APPS = [
    {"path": "/",            "name": "ROOT (Default Welcome Page)"},
    {"path": "/examples/",   "name": "Tomcat Examples Application"},
    {"path": "/docs/",       "name": "Tomcat Documentation"},
    {"path": "/sample/",     "name": "Sample Application"},
    {"path": "/probe/",      "name": "PSI Probe / Lambda Probe"},
    {"path": "/jolokia/",    "name": "Jolokia JMX-HTTP Bridge"},
    {"path": "/status/",     "name": "Tomcat Status Page"},
]

# ── Ports to scan ─────────────────────────────────────────────────────────────
BACKEND_PORTS = [
    {"port": 8080, "name": "Tomcat HTTP Connector",  "protocol": "HTTP"},
    {"port": 8443, "name": "Tomcat HTTPS Connector", "protocol": "HTTPS"},
    {"port": 8009, "name": "AJP Connector",          "protocol": "AJP"},
    {"port": 8005, "name": "Tomcat Shutdown Port",   "protocol": "TCP"},
]

# ── HTTP methods to test ──────────────────────────────────────────────────────
DANGEROUS_METHODS = ["TRACE", "PUT", "DELETE"]
TEST_METHODS = ["OPTIONS", "TRACE", "PUT", "DELETE", "HEAD"]

# ── Security headers ─────────────────────────────────────────────────────────
EXPECTED_SECURITY_HEADERS = [
    {
        "header": "Strict-Transport-Security",
        "description": "HTTP Strict Transport Security (HSTS)",
        "risk_if_missing": RISK_MEDIUM,
    },
    {
        "header": "X-Content-Type-Options",
        "description": "MIME-type sniffing prevention",
        "risk_if_missing": RISK_LOW,
    },
    {
        "header": "X-Frame-Options",
        "description": "Clickjacking protection",
        "risk_if_missing": RISK_MEDIUM,
    },
    {
        "header": "Content-Security-Policy",
        "description": "Content Security Policy",
        "risk_if_missing": RISK_MEDIUM,
    },
    {
        "header": "X-XSS-Protection",
        "description": "XSS filtering (legacy browsers)",
        "risk_if_missing": RISK_LOW,
    },
    {
        "header": "Referrer-Policy",
        "description": "Referrer information control",
        "risk_if_missing": RISK_LOW,
    },
    {
        "header": "Permissions-Policy",
        "description": "Browser feature permissions",
        "risk_if_missing": RISK_LOW,
    },
]

# ── Tomcat signature patterns ────────────────────────────────────────────────
TOMCAT_SERVER_PATTERNS = [
    "apache-coyote",
    "tomcat",
    "apache tomcat",
]

TOMCAT_REALM_PATTERN = "Tomcat Manager"

# ── Network ──────────────────────────────────────────────────────────────────
REQUEST_TIMEOUT = 10  # seconds
SOCKET_TIMEOUT = 5    # seconds
USER_AGENT = f"{TOOL_NAME}/{TOOL_VERSION} (Security Assessment)"

"""
Base scanner module — abstract interface for all scanner plugins.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any


@dataclass
class Finding:
    """Represents a single security finding."""
    title: str
    risk_level: str          # CRITICAL / HIGH / MEDIUM / LOW / INFO
    description: str
    detail: str = ""
    recommendation: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    def __repr__(self) -> str:
        return f"<Finding [{self.risk_level}] {self.title}>"


class BaseScannerModule(ABC):
    """Abstract base class for all scanner modules."""

    name: str = "Base Scanner"
    description: str = ""

    def __init__(self, target: str, scheme: str = "https"):
        """
        Args:
            target: hostname or IP of the target (e.g. example.com)
            scheme: http or https
        """
        self.target = target
        self.scheme = scheme
        self.base_url = f"{scheme}://{target}"
        self.findings: List[Finding] = []

    @abstractmethod
    def run(self) -> List[Finding]:
        """Execute the scan and return a list of findings."""
        ...

    def add_finding(
        self,
        title: str,
        risk_level: str,
        description: str,
        detail: str = "",
        recommendation: str = "",
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Finding:
        """Helper to create and register a finding."""
        f = Finding(
            title=title,
            risk_level=risk_level,
            description=description,
            detail=detail,
            recommendation=recommendation,
            evidence=evidence or {},
        )
        self.findings.append(f)
        return f

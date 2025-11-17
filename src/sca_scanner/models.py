from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional


@dataclass
class Package:
    """
    Représente une dépendance issue de requirements.txt.
    """
    name: str                # nom du package, ex "django"
    version: str             # version exacte, ex "4.2.1"
    line: str                # ligne brute du fichier requirements.txt


@dataclass
class Vulnerability:
    """
    Représente une vulnérabilité issue de NVD ou autre source.
    """
    cve_id: str
    description: str
    cvss_score: Optional[float]
    severity: Optional[str]          # LOW, MEDIUM, HIGH, CRITICAL
    references: List[str]


@dataclass
class PackageReport:
    """
    Vue sécurité pour un package donné.
    """
    package: Package
    vulnerabilities: List[Vulnerability]
    max_cvss: Optional[float]
    risk_level: Optional[str]        # dérivé de max_cvss

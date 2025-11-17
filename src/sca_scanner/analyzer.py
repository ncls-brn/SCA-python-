from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .models import Package, Vulnerability, PackageReport
from .cvss import normalize_severity_from_cvss
from .nvd_client import fetch_vulnerabilities_for_package


@dataclass
class ProjectReport:
    """
    Vue globale du projet et de son exposition au risque.
    """
    package_reports: List[PackageReport]
    max_cvss: Optional[float]
    max_risk_level: Optional[str]
    total_vulnerabilities: int


def build_package_report(package: Package) -> PackageReport:
    """
    Récupère les vulnérabilités pour un package et calcule son risque.
    """
    vulns: List[Vulnerability] = fetch_vulnerabilities_for_package(
        package.name,
        package.version,
    )

    max_cvss: Optional[float] = None

    for v in vulns:
        if v.cvss_score is None:
            continue
        if max_cvss is None or v.cvss_score > max_cvss:
            max_cvss = v.cvss_score

    risk_level = normalize_severity_from_cvss(max_cvss)

    return PackageReport(
        package=package,
        vulnerabilities=vulns,
        max_cvss=max_cvss,
        risk_level=risk_level,
    )


def build_project_report(packages: List[Package]) -> ProjectReport:
    """
    Construit un rapport global pour l'ensemble des packages.
    """
    package_reports: List[PackageReport] = []

    max_cvss: Optional[float] = None
    total_vulns = 0

    for pkg in packages:
        pkg_report = build_package_report(pkg)
        package_reports.append(pkg_report)

        total_vulns += len(pkg_report.vulnerabilities)

        if pkg_report.max_cvss is not None:
            if max_cvss is None or pkg_report.max_cvss > max_cvss:
                max_cvss = pkg_report.max_cvss

    max_risk_level = normalize_severity_from_cvss(max_cvss)

    return ProjectReport(
        package_reports=package_reports,
        max_cvss=max_cvss,
        max_risk_level=max_risk_level,
        total_vulnerabilities=total_vulns,
    )

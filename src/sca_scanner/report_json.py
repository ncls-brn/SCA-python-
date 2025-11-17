from __future__ import annotations

import json
from pathlib import Path
from typing import List

from .analyzer import ProjectReport
from .models import PackageReport, Vulnerability


def _serialize_vulnerability(v: Vulnerability) -> dict:
    return {
        "cve_id": v.cve_id,
        "description": v.description,
        "cvss_score": v.cvss_score,
        "severity": v.severity,
        "references": v.references,
    }


def _serialize_package_report(r: PackageReport) -> dict:
    return {
        "package": {
            "name": r.package.name,
            "version": r.package.version,
            "line": r.package.line,
        },
        "max_cvss": r.max_cvss,
        "risk_level": r.risk_level,
        "vulnerabilities": [
            _serialize_vulnerability(v) for v in r.vulnerabilities
        ],
    }


def generate_json_report(report: ProjectReport, path: str | Path) -> None:
    """
    Écrit un rapport JSON complet sur le disque.
    """
    p = Path(path)

    data = {
        "max_cvss": report.max_cvss,
        "max_risk_level": report.max_risk_level,
        "total_vulnerabilities": report.total_vulnerabilities,
        "packages": [
            _serialize_package_report(r) for r in report.package_reports
        ],
    }

    p.write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

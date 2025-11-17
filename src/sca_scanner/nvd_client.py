from __future__ import annotations

import os
from typing import List

import requests

from .models import Vulnerability


class NvdClientError(Exception):
    """
    Erreur générique côté client NVD.
    """


NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch_vulnerabilities_for_package(name: str, version: str) -> List[Vulnerability]:
    """
    Renvoie la liste des vulnérabilités pour un package donné.

    Le backend utilisé est contrôlé par la variable d'environnement
    SCA_SCANNER_BACKEND
      - "mock" (par défaut)  base interne simulée
      - "nvd"               appels HTTP vers l'API NVD
    """
    backend = os.getenv("SCA_SCANNER_BACKEND", "mock").lower()

    if backend == "nvd":
        return _fetch_from_nvd_api(name, version)
    else:
        mock_db = _mock_vulnerabilities_db()
        return mock_db.get(name.lower(), [])


def _fetch_from_nvd_api(name: str, version: str) -> List[Vulnerability]:
    """
    Récupère les CVE depuis l'API NVD.

    Approche simplifiée
      - recherche par mot-clé   nom + version
      - pas de gestion fine des plages de versions
    """
    api_key = os.getenv("NVD_API_KEY")
    params = {
        "keywordSearch": f"{name} {version}",
        "resultsPerPage": 50,
    }
    headers = {}
    if api_key:
        headers["apiKey"] = api_key

    try:
        resp = requests.get(
            NVD_API_BASE,
            params=params,
            headers=headers,
            timeout=15,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        raise NvdClientError(f"Erreur lors de l'appel à l'API NVD  {exc}") from exc

    data = resp.json()
    vulns  = []

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})

        cve_id = cve.get("id", "UNKNOWN")

        descriptions = cve.get("descriptions", [])
        description = descriptions[0]["value"] if descriptions else ""

        metrics = cve.get("metrics", {})
        cvss_score = None
        severity = None

        # on essaie V3.1 puis V3.0 puis V2
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                cvss_data = metrics[key][0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore")
                severity = cvss_data.get("baseSeverity", "").upper()
                break

        references = [
            ref.get("url", "")
            for ref in cve.get("references", [])
            if ref.get("url")
        ]

        vulns.append(
            Vulnerability(
                cve_id=cve_id,
                description=description,
                cvss_score=cvss_score,
                severity=severity,
                references=references,
            )
        )

    return vulns


def _mock_vulnerabilities_db() -> dict[str, List[Vulnerability]]:
    """
    Base de données simulée de vulnérabilités.
    Conserve cette partie pour les tests et le mode offline.
    """
    return {
        "django": [
            Vulnerability(
                cve_id="CVE-2024-0001",
                description="Exemple de vulnérabilité critique dans Django.",
                cvss_score=9.8,
                severity="CRITICAL",
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                ],
            ),
            Vulnerability(
                cve_id="CVE-2023-0002",
                description="Exemple de vulnérabilité moyenne dans Django.",
                cvss_score=5.4,
                severity="MEDIUM",
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-0002",
                ],
            ),
        ],
        "requests": [
            Vulnerability(
                cve_id="CVE-2022-0003",
                description="Exemple de vulnérabilité haute dans requests.",
                cvss_score=7.5,
                severity="HIGH",
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2022-0003",
                ],
            ),
        ],
    }

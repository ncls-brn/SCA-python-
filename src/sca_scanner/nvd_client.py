from __future__ import annotations

from typing import List

from .models import Vulnerability


class NvdClientError(Exception):
    """
    Erreur générique côté client NVD.
    """


def fetch_vulnerabilities_for_package(name: str, version: str) -> List[Vulnerability]:
    """
    Renvoie la liste des vulnérabilités pour un package donné.

    Version actuelle  mock / stub
    Cette fonction renvoie des vulnérabilités simulées pour certains paquets,
    ce qui permet de tester le reste du pipeline sans appeler l'API NVD.
    """
    name_lower = name.lower()

    mock_db = _mock_vulnerabilities_db()

    return mock_db.get(name_lower, [])
    

def _mock_vulnerabilities_db() -> dict[str, List[Vulnerability]]:
    """
    Base de données simulée de vulnérabilités.
    Tu pourras la supprimer quand tu brancheras la vraie API.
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

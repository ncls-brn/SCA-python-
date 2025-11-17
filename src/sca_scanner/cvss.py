from __future__ import annotations

from typing import Optional


def normalize_severity_from_cvss(cvss: Optional[float]) -> str:
    """
    Convertit un score CVSS numérique en un niveau de risque lisible.
    Convention utilisée :
      0.0 à 3.9   LOW
      4.0 à 6.9   MEDIUM
      7.0 à 8.9   HIGH
      9.0 à 10.0  CRITICAL
    """
    if cvss is None:
        return "UNKNOWN"

    if cvss < 4.0:
        return "LOW"
    elif cvss < 7.0:
        return "MEDIUM"
    elif cvss < 9.0:
        return "HIGH"
    else:
        return "CRITICAL"

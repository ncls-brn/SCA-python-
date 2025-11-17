from __future__ import annotations

from pathlib import Path
from typing import List

from .models import Package


class RequirementsParseError(Exception):
    """
    Erreur spécifique lors du parsing du fichier requirements.
    """


def parse_requirements(path: str | Path) -> List[Package]:
    """
    Parse un fichier requirements.txt et retourne une liste de Package.

    Règles gérées dans cette première version
      - lignes vides ignorées
      - lignes commençant par '#' ignorées
      - format "nom==version" pris en charge
      - les autres formats sont ignorés mais logués en debug plus tard
    """
    p = Path(path)

    if not p.exists():
        raise RequirementsParseError(f"Fichier requirements introuvable  {p}")

    packages  = []

    with p.open("r", encoding="utf-8") as f:
        for lineno, raw_line in enumerate(f, start=1):
            line = raw_line.strip()

            if not line or line.startswith("#"):
                continue

            if "==" not in line:
                # Tu pourras gérer d'autres cas plus tard
                # ex nom>=version, extras, etc.
                # Pour le moment on ignore proprement.
                # Une option future pourra lever une exception si besoin.
                continue

            name, version = line.split("==", 1)
            name = name.strip()
            version = version.strip()

            if not name or not version:
                raise RequirementsParseError(
                    f"Ligne invalide à {lineno}  {raw_line!r}"
                )

            packages.append(
                Package(
                    name=name,
                    version=version,
                    line=raw_line.rstrip("\n"),
                )
            )

    return packages

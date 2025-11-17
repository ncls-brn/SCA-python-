# src/sca_scanner/parser.py
from typing import List
from .models import Package

def parse_requirements(path: str) -> List[Package]:
    packages: List[Package] = []
    with open(path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "==" not in line:
                # on pourra gérer d'autres formats plus tard
                continue
            name, version = line.split("==", 1)
            packages.append(Package(name=name.strip(), version=version.strip(), line=line))
    return packages

# src/sca_scanner/models.py
from dataclasses import dataclass
from typing import Optional

@dataclass
class Package:
    name: str
    version: str
    line: str

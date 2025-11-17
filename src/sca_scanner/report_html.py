from __future__ import annotations

from pathlib import Path
from typing import List

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .analyzer import ProjectReport
from .models import PackageReport


def _get_env() -> Environment:
    """
    Prépare l'environnement Jinja2 pour charger les templates HTML.
    """
    templates_dir = Path(__file__).resolve().parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    return env


def generate_html_report(report: ProjectReport, path: str | Path) -> None:
    """
    Génère un rapport HTML lisible à partir du ProjectReport.
    """
    env = _get_env()
    template = env.get_template("report.html.j2")

    html = template.render(
        report=report,
        package_reports=report.package_reports,
    )

    p = Path(path)
    p.write_text(html, encoding="utf-8")

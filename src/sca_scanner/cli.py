from __future__ import annotations
from dotenv import load_dotenv
load_dotenv()


import argparse
import sys
from pathlib import Path

from .parser import parse_requirements, RequirementsParseError
from .analyzer import build_project_report
from .report_json import generate_json_report
from .report_html import generate_html_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scanner SCA Python simple basé sur NVD (mock)."
    )
    parser.add_argument(
        "-r",
        "--requirements",
        default="requirements.txt",
        help="Chemin du fichier requirements.txt à analyser",
    )
    parser.add_argument(
        "--json-output",
        default="sca_report.json",
        help="Chemin du rapport JSON généré",
    )
    parser.add_argument(
        "--html-output",
        default="sca_report.html",
        help="Chemin du rapport HTML généré",
    )
    parser.add_argument(
        "--fail-on-cvss",
        type=float,
        default=7.0,
        help="Seuil CVSS à partir duquel le programme retourne un code non nul",
    )

    args = parser.parse_args(argv)

    try:
        packages = parse_requirements(args.requirements)
    except RequirementsParseError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 2

    if not packages:
        print("[INFO] Aucun package détecté dans requirements.txt")
        return 0

    project_report = build_project_report(packages)

    generate_json_report(project_report, args.json_output)
    generate_html_report(project_report, args.html_output)

    print(f"[INFO] Packages analysés  {len(project_report.package_reports)}")
    print(f"[INFO] Vulnérabilités totales  {project_report.total_vulnerabilities}")
    print(f"[INFO] Score CVSS maximal  {project_report.max_cvss}")
    print(f"[INFO] Niveau de risque max  {project_report.max_risk_level}")
    print(f"[INFO] Rapport JSON généré  {Path(args.json_output).resolve()}")
    print(f"[INFO] Rapport HTML généré  {Path(args.html_output).resolve()}")

    max_cvss = project_report.max_cvss or 0.0
    if max_cvss >= args.fail_on_cvss:
        print(
            f"[WARN] Score CVSS {max_cvss} ≥ seuil {args.fail_on_cvss}  "
            "retour code 1 pour la CI."
        )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

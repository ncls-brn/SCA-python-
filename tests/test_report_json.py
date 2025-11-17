import json
from pathlib import Path

from sca_scanner.analyzer import build_project_report
from sca_scanner.models import Package
from sca_scanner.report_json import generate_json_report


def test_generate_json_report(tmp_path: Path) -> None:
    # on construit un rapport de projet simple
    django_pkg = Package(name="django", version="4.2.1", line="django==4.2.1")
    req_pkg = Package(name="requests", version="2.32.3", line="requests==2.32.3")

    project_report = build_project_report([django_pkg, req_pkg])

    out_file = tmp_path / "sca_report.json"

    generate_json_report(project_report, out_file)

    assert out_file.exists()

    data = json.loads(out_file.read_text(encoding="utf-8"))

    # quelques vérifications basiques
    assert "max_cvss" in data
    assert "packages" in data
    assert isinstance(data["packages"], list)
    assert len(data["packages"]) == 2

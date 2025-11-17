from pathlib import Path

from sca_scanner.analyzer import build_project_report
from sca_scanner.models import Package
from sca_scanner.report_html import generate_html_report


def test_generate_html_report(tmp_path: Path) -> None:
    django_pkg = Package(name="django", version="4.2.1", line="django==4.2.1")
    req_pkg = Package(name="requests", version="2.32.3", line="requests==2.32.3")

    project_report = build_project_report([django_pkg, req_pkg])

    out_file = tmp_path / "sca_report.html"

    generate_html_report(project_report, out_file)

    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "Rapport d'analyse SCA" in content
    assert "django" in content


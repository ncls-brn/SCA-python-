from sca_scanner.analyzer import build_package_report, build_project_report
from sca_scanner.models import Package


def test_build_package_report_with_known_package() -> None:
    pkg = Package(name="django", version="4.2.1", line="django==4.2.1")

    report = build_package_report(pkg)

    assert report.package.name == "django"
    assert len(report.vulnerabilities) >= 1
    assert report.max_cvss is not None
    assert report.risk_level in ("MEDIUM", "HIGH", "CRITICAL")


def test_build_project_report_mixed_packages() -> None:
    django_pkg = Package(name="django", version="4.2.1", line="django==4.2.1")
    req_pkg = Package(name="requests", version="2.32.3", line="requests==2.32.3")
    unknown_pkg = Package(name="inconnu", version="1.0.0", line="inconnu==1.0.0")

    project_report = build_project_report([django_pkg, req_pkg, unknown_pkg])

    # on a un report par package
    assert len(project_report.package_reports) == 3

    # au moins une vulnérabilité (grâce à la DB mock)
    assert project_report.total_vulnerabilities >= 1

    # un max_cvss global calculé
    assert project_report.max_cvss is not None
    assert project_report.max_risk_level in ("MEDIUM", "HIGH", "CRITICAL", "LOW")

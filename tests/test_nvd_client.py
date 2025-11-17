from sca_scanner.nvd_client import fetch_vulnerabilities_for_package


def test_nvd_client_returns_vulns_for_known_package() -> None:
    vulns = fetch_vulnerabilities_for_package("django", "4.2.1")

    assert len(vulns) >= 1
    assert any(v.cve_id.startswith("CVE-") for v in vulns)


def test_nvd_client_returns_empty_for_unknown_package() -> None:
    vulns = fetch_vulnerabilities_for_package("some-unknown-package", "1.0.0")

    assert vulns == []

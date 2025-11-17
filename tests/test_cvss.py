from sca_scanner.cvss import normalize_severity_from_cvss


def test_cvss_normalization() -> None:
    assert normalize_severity_from_cvss(2.5) == "LOW"
    assert normalize_severity_from_cvss(4.5) == "MEDIUM"
    assert normalize_severity_from_cvss(7.5) == "HIGH"
    assert normalize_severity_from_cvss(9.5) == "CRITICAL"
    assert normalize_severity_from_cvss(None) == "UNKNOWN"

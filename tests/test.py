from pathlib import Path

from sca_scanner.parser import parse_requirements, RequirementsParseError


def test_parse_requirements_basic(tmp_path: Path) -> None:
    content = """
    # Commentaire
    django==4.2.1

    requests==2.32.3
    # une autre ligne
    """
    req_file = tmp_path / "requirements.txt"
    req_file.write_text(content, encoding="utf-8")

    packages = parse_requirements(req_file)

    assert len(packages) == 2

    assert packages[0].name == "django"
    assert packages[0].version == "4.2.1"

    assert packages[1].name == "requests"
    assert packages[1].version == "2.32.3"


def test_parse_requirements_missing_file(tmp_path: Path) -> None:
    req_file = tmp_path / "requirements.txt"

    try:
        parse_requirements(req_file)
    except RequirementsParseError:
        pass
    else:
        assert False, "RequirementsParseError attendu quand le fichier n'existe pas"

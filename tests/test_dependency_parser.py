
from src.dependency_parser import parse_requirements_file


def test_exact_versions_are_parsed(tmp_path):
    file = tmp_path / "requirements.txt"
    file.write_text(
        "requests==2.31.0\nflask==2.2.0",
        encoding="utf-8"
    )

    result = parse_requirements_file(file)

    assert len(result["dependencies"]) == 2
    assert result["dependencies"][0]["name"] == "requests"
    assert result["dependencies"][0]["pinned_version"] == "2.31.0"
    assert result["dependencies"][1]["name"] == "flask"


def test_unpinned_dependency(tmp_path):
    file = tmp_path / "requirements.txt"
    file.write_text("packaging\n", encoding="utf-8")

    result = parse_requirements_file(file)

    assert result["dependencies"][0]["name"] == "packaging"
    assert result["dependencies"][0]["pinned_version"] is None


def test_comments_and_blank_lines_are_ignored(tmp_path):
    file = tmp_path / "requirements.txt"
    file.write_text(
        "# Project dependencies\n\nrequests==2.31.0\n",
        encoding="utf-8"
    )

    result = parse_requirements_file(file)

    assert len(result["dependencies"]) == 1
    assert result["errors"] == []


def test_invalid_requirement_is_reported(tmp_path):
    file = tmp_path / "requirements.txt"
    file.write_text("not a valid requirement !!!\n", encoding="utf-8")

    result = parse_requirements_file(file)

    assert len(result["errors"]) == 1
    assert result["errors"][0]["line"] == 1

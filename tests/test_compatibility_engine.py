import src.compatibility_engine as compatibility_engine
from src.compatibility_engine import check_requirement_compatibility


def test_candidate_satisfies_requirement():
    assert check_requirement_compatibility(
        ">=2.0,<3.0", "2.32.4"
    ) == "compatible"


def test_candidate_violates_upper_limit():
    assert check_requirement_compatibility(
        "<2.30", "2.32.4"
    ) == "incompatible"


def test_candidate_violates_exact_pin():
    assert check_requirement_compatibility(
        "==2.19.0", "2.32.4"
    ) == "incompatible"


def test_empty_requirement():
    assert check_requirement_compatibility(
        "", "2.32.4"
    ) == "compatible"


def test_invalid_candidate_version():
    assert check_requirement_compatibility(
        ">=2.0", "invalid-version"
    ) == "unknown"


def test_invalid_specifier():
    assert check_requirement_compatibility(
        ">>2.0", "2.32.4"
    ) == "unknown"
def test_finds_lowest_safe_version(monkeypatch):
    advisories = [{
        "records": [{
            "status": "affected",
            "fixed_versions": ["2.20.0", "2.31.0"]
        }]
    }]

    monkeypatch.setattr(
        compatibility_engine,
        "check_candidate_against_advisories",
        lambda package, version, data:
            "unaffected" if version == "2.31.0" else "affected"
    )

    result = compatibility_engine.find_lowest_safe_version(
        "requests",
        advisories,
        specifier=">=2.0,<3.0",
        installed_version="2.19.0"
    )

    assert result == {
        "version": "2.31.0",
        "security_status": "unaffected",
        "compatibility_status": "compatible"
    }


def test_rejects_unknown_security_candidate(monkeypatch):
    advisories = [{
        "records": [{
            "status": "affected",
            "fixed_versions": ["2.20.0", "2.31.0"]
        }]
    }]

    monkeypatch.setattr(
        compatibility_engine,
        "check_candidate_against_advisories",
        lambda package, version, data:
            "unaffected" if version == "2.31.0" else "unknown"
    )

    result = compatibility_engine.find_lowest_safe_version(
        "requests",
        advisories,
        installed_version="2.19.0"
    )

    assert result["version"] == "2.31.0"


def test_rejects_candidate_outside_requirement(monkeypatch):
    advisories = [{
        "records": [{
            "status": "affected",
            "fixed_versions": ["2.20.0", "2.31.0"]
        }]
    }]

    monkeypatch.setattr(
        compatibility_engine,
        "check_candidate_against_advisories",
        lambda package, version, data: "unaffected"
    )

    result = compatibility_engine.find_lowest_safe_version(
        "requests",
        advisories,
        specifier=">=2.30,<3.0",
        installed_version="2.19.0"
    )

    assert result["version"] == "2.31.0"


def test_returns_none_when_no_candidate_is_safe(monkeypatch):
    advisories = [{
        "records": [{
            "status": "affected",
            "fixed_versions": ["2.20.0", "2.31.0"]
        }]
    }]

    monkeypatch.setattr(
        compatibility_engine,
        "check_candidate_against_advisories",
        lambda package, version, data: "unknown"
    )

    result = compatibility_engine.find_lowest_safe_version(
        "requests",
        advisories,
        installed_version="2.19.0"
    )

    assert result is None


def test_returns_none_when_no_fixed_versions_exist():
    advisories = [{
        "records": [{
            "status": "affected",
            "fixed_versions": []
        }]
    }]

    result = compatibility_engine.find_lowest_safe_version(
        "requests",
        advisories,
        installed_version="2.19.0"
    )

    assert result is None

def test_recommend_safe_upgrade_when_all_checks_pass(monkeypatch):
    from src.compatibility_engine import recommend_safe_upgrade

    advisories = [{
        "records": [{
            "status": "affected",
            "fixed_versions": ["2.32.4"]
        }]
    }]

    monkeypatch.setattr(
        "src.compatibility_engine.check_candidate_against_advisories",
        lambda package, version, records: "unaffected"
    )

    monkeypatch.setattr(
        "src.compatibility_engine.check_python_compatibility",
        lambda package, version, python: {
            "status": "compatible",
            "requires_python": ">=3.10",
            "message": "Compatible"
        }
    )

    result = recommend_safe_upgrade(
        "requests", advisories, "2.19.0", "3.13", ">=2.0,<3.0"
    )

    assert result["recommended_version"] == "2.32.4"
    assert result["security_status"] == "unaffected"
    assert result["requirement_status"] == "compatible"
    assert result["python_status"] == "compatible"
    assert result["overall_status"] == "recommended"


def test_rejects_python_incompatible_candidate(monkeypatch):
    from src.compatibility_engine import recommend_safe_upgrade

    advisories = [{
        "records": [{
            "status": "affected",
            "fixed_versions": ["2.32.4"]
        }]
    }]

    monkeypatch.setattr(
        "src.compatibility_engine.check_candidate_against_advisories",
        lambda package, version, records: "unaffected"
    )

    monkeypatch.setattr(
        "src.compatibility_engine.check_python_compatibility",
        lambda package, version, python: {
            "status": "incompatible",
            "requires_python": ">=3.14",
            "message": "Incompatible"
        }
    )

    result = recommend_safe_upgrade(
        "requests", advisories, "2.19.0", "3.13", ">=2.0,<3.0"
    )

    assert result is None


def test_rejects_unknown_python_compatibility(monkeypatch):
    from src.compatibility_engine import recommend_safe_upgrade

    advisories = [{
        "records": [{
            "status": "affected",
            "fixed_versions": ["2.32.4"]
        }]
    }]

    monkeypatch.setattr(
        "src.compatibility_engine.check_candidate_against_advisories",
        lambda package, version, records: "unaffected"
    )

    monkeypatch.setattr(
        "src.compatibility_engine.check_python_compatibility",
        lambda package, version, python: {
            "status": "unknown",
            "requires_python": None,
            "message": "Metadata unavailable"
        }
    )

    result = recommend_safe_upgrade(
        "requests", advisories, "2.19.0", "3.13", ">=2.0,<3.0"
    )

    assert result is None


def test_rejects_candidate_outside_project_constraint(monkeypatch):
    from src.compatibility_engine import recommend_safe_upgrade

    advisories = [{
        "records": [{
            "status": "affected",
            "fixed_versions": ["2.32.4"]
        }]
    }]

    result = recommend_safe_upgrade(
        "requests", advisories, "2.19.0", "3.13", "<2.30"
    )

    assert result is None

def test_does_not_recommend_upgrade_from_unknown_advisory_evidence(
    monkeypatch
):
    import src.compatibility_engine as compatibility_engine

    advisories = [{
        "status": "unknown",
        "records": [{
            "status": "unknown",
            "fixed_versions": ["2.32.4"],
            "raw_advisory": {
                "id": "GHSA-unknown-test",
                "affected": []
            }
        }]
    }]

    python_check_called = False

    def mock_python_check(package, version, python):
        nonlocal python_check_called
        python_check_called = True

        return {
            "status": "compatible",
            "requires_python": ">=3.8",
            "message": "Compatible"
        }

    monkeypatch.setattr(
        compatibility_engine,
        "check_python_compatibility",
        mock_python_check
    )

    result = compatibility_engine.recommend_safe_upgrade(
        package_name="requests",
        advisories=advisories,
        installed_version="2.19.0",
        python_version="3.13",
        specifier=""
    )

    assert result is None
    assert python_check_called is False

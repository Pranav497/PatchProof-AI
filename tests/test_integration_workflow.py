
from src.dependency_parser import parse_requirements_file
from src.vulnerability_engine import scan_package
from src.compatibility_engine import recommend_safe_upgrade
from src.patch_generator import generate_patch
from src.patch_applier import apply_patch
from src.verification_engine import verify_repair


def test_complete_vulnerability_remediation_workflow(
    tmp_path, monkeypatch
):
    # 1. Prepare a temporary requirements file.
    requirements = tmp_path / "requirements.txt"
    original_content = "requests==2.19.0\n"

    with requirements.open(
        "w", encoding="utf-8", newline=""
    ) as file:
        file.write(original_content)

    # 2. Parse the dependency.
    parsed = parse_requirements_file(requirements)
    dependency = parsed["dependencies"][0]

    assert dependency["name"] == "requests"
    assert dependency["pinned_version"] == "2.19.0"

    # 3. Mock OSV vulnerability evidence.
    advisory = {
        "id": "GHSA-test-1234",
        "aliases": ["CVE-2026-1234"],
        "summary": "Test requests vulnerability",
        "affected": [
            {
                "package": {
                    "name": "requests",
                    "ecosystem": "PyPI"
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "2.32.4"}
                        ]
                    }
                ]
            }
        ]
    }

    monkeypatch.setattr(
        "src.osv_client.query_package",
        lambda package, version: {
            "package": package,
            "version": version,
            "vulnerabilities": [advisory],
            "error": None
        }
    )

    scan = scan_package("requests", "2.19.0")

    assert scan["status"] == "affected"

    # 4. Mock Python compatibility metadata.
    monkeypatch.setattr(
        "src.compatibility_engine.check_python_compatibility",
        lambda package, version, python: {
            "status": "compatible",
            "requires_python": ">=3.8",
            "message": "Compatible"
        }
    )

    # The old exact pin is intentionally being replaced.
    recommendation = recommend_safe_upgrade(
        package_name="requests",
        advisories=scan["advisories"],
        installed_version="2.19.0",
        python_version="3.13",
        specifier=""
    )

    assert recommendation is not None
    assert recommendation["recommended_version"] == "2.32.4"

    # 5. Generate a patch preview.
    patch = generate_patch(
        original_content=original_content,
        package_name="requests",
        expected_version="2.19.0",
        recommended_version=recommendation[
            "recommended_version"
        ]
    )

    assert patch["status"] == "success"
    assert "requests==2.32.4" in patch["updated_content"]

    # 6. Apply the patch with explicit approval.
    application = apply_patch(
        requirements,
        patch,
        approved=True
    )

    assert application["status"] == "success"
    assert application["verified"] is True

    # Confirm that the original file has a backup.
    backup = tmp_path / "requirements.txt.patchproof.bak"
    assert backup.exists()

    # 7. Independently verify the repaired version.
    verification = verify_repair(
        package_name="requests",
        expected_version="2.32.4",
        actual_version="2.32.4"
    )

    assert verification["status"] == "verified"
    assert verification["error"] is None

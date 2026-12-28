
from packaging.version import Version, InvalidVersion

from src.vulnerability_engine import scan_package


def verify_repair(
    package_name,
    expected_version,
    actual_version
):
    """
    Independently verify a repaired dependency using OSV.
    """

    if not all([
        isinstance(package_name, str) and package_name.strip(),
        isinstance(expected_version, str) and expected_version.strip(),
        isinstance(actual_version, str) and actual_version.strip()
    ]):
        return {
            "status": "unverified",
            "error": "Invalid verification input."
        }

    try:
        expected = Version(expected_version)
        actual = Version(actual_version)
    except InvalidVersion:
        return {
            "status": "unverified",
            "error": "Invalid dependency version."
        }

    if actual != expected:
        return {
            "status": "failed",
            "package": package_name,
            "expected_version": expected_version,
            "actual_version": actual_version,
            "error": "Installed version does not match expected version."
        }

    try:
        scan_result = scan_package(package_name, actual_version)

    except Exception as error:
        return {
            "status": "unverified",
            "package": package_name,
            "version": actual_version,
            "error": f"Vulnerability scan failed: {error}"
        }

    if not isinstance(scan_result, dict):
        return {
            "status": "unverified",
            "error": "Invalid vulnerability scan result."
        }

    if scan_result.get("error"):
        return {
            "status": "unverified",
            "package": package_name,
            "version": actual_version,
            "error": scan_result["error"]
        }

    if scan_result.get("status") == "affected":
        return {
            "status": "failed",
            "package": package_name,
            "version": actual_version,
            "error": "The updated version is still affected by retrieved OSV evidence."
        }

    if scan_result.get("status") != "unaffected":
        return {
            "status": "unverified",
            "package": package_name,
            "version": actual_version,
            "error": "Vulnerability status is unknown."
        }

    return {
        "status": "verified",
        "package": package_name,
        "version": actual_version,
        "error": None,
        "message": (
            "Expected version confirmed. No affected supported "
            "OSV ranges were found in the retrieved scan."
        )
    }

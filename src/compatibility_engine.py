from src.python_compatibility import check_python_compatibility
from packaging.specifiers import SpecifierSet, InvalidSpecifier
from packaging.version import Version, InvalidVersion

from src.vulnerability_engine import evaluate_advisory


def check_requirement_compatibility(specifier, candidate_version):
    """Check whether a candidate satisfies the project's version constraint."""

    try:
        candidate = Version(candidate_version)

        if not specifier or not specifier.strip():
            return "compatible"

        requirement = SpecifierSet(specifier)

        if candidate in requirement:
            return "compatible"

        return "incompatible"

    except (InvalidVersion, InvalidSpecifier, TypeError, AttributeError):
        return "unknown"


def find_highest_fixed_version(advisories):
    """Find the highest fixed-version candidate. This is not a safety approval."""

    candidates = []

    if not isinstance(advisories, list):
        return None

    for group in advisories:
        if not isinstance(group, dict):
            continue

        for record in group.get("records", []):
            if not isinstance(record, dict):
                continue

            if record.get("status") != "affected":
                continue

            for version in record.get("fixed_versions", []):
                try:
                    candidates.append(Version(version))
                except (InvalidVersion, TypeError):
                    continue

    if not candidates:
        return None

    return str(max(candidates))


def check_candidate_against_advisories(
    package_name,
    candidate_version,
    advisories
):
    """Check a candidate against every preserved original OSV advisory."""

    if not candidate_version or not isinstance(advisories, list):
        return "unknown"

    try:
        Version(candidate_version)
    except (InvalidVersion, TypeError):
        return "unknown"

    checked_any = False
    found_unknown = False

    for group in advisories:
        if not isinstance(group, dict):
            return "unknown"

        records = group.get("records", [])

        if not isinstance(records, list):
            return "unknown"

        for record in records:
            if not isinstance(record, dict):
                return "unknown"

            raw_advisory = record.get("raw_advisory")

            if not isinstance(raw_advisory, dict):
                found_unknown = True
                continue

            result = evaluate_advisory(
                package_name,
                candidate_version,
                raw_advisory
            )

            if result == "affected":
                return "affected"

            if result == "unaffected":
                checked_any = True
            elif result == "unknown":
                found_unknown = True
            elif result != "not_applicable":
                found_unknown = True

    if found_unknown or not checked_any:
        return "unknown"

    return "unaffected"


def find_lowest_safe_version(
    package_name,
    advisories,
    specifier="",
    installed_version=None
):
    """
    Find the lowest fixed-version candidate that:
    1. Is newer than the installed version, if supplied.
    2. Satisfies the project's version constraint.
    3. Is unaffected by all evaluable retrieved advisories.

    Returns a result dictionary, or None if no candidate passes.
    """

    if not isinstance(advisories, list):
        return None

    candidates = set()

    for group in advisories:
        if not isinstance(group, dict):
            continue

        for record in group.get("records", []):
            if not isinstance(record, dict):
                continue

            if record.get("status") != "affected":
                continue

            fixed_versions = record.get("fixed_versions", [])

            if not isinstance(fixed_versions, list):
                continue

            for version in fixed_versions:
                try:
                    candidates.add(Version(version))
                except (InvalidVersion, TypeError):
                    continue

    if not candidates:
        return None

    try:
        installed = (
            Version(installed_version)
            if installed_version is not None
            else None
        )
    except (InvalidVersion, TypeError):
        return None

    for candidate in sorted(candidates):

        # Only consider actual upgrades when installed version is supplied.
        if installed is not None and candidate <= installed:
            continue

        candidate_text = str(candidate)

        # Check the project's declared version constraint.
        compatibility = check_requirement_compatibility(
            specifier,
            candidate_text
        )

        if compatibility != "compatible":
            continue

        # Independently evaluate the candidate against retrieved advisories.
        security = check_candidate_against_advisories(
            package_name,
            candidate_text,
            advisories
        )

        if security == "unaffected":
            return {
                "version": candidate_text,
                "security_status": security,
                "compatibility_status": compatibility
            }

    return None

def recommend_safe_upgrade(
    package_name,
    advisories,
    installed_version,
    python_version,
    specifier=""
):
    """
    Recommend the lowest candidate that passes:
    1. OSV security evaluation
    2. Project version constraints
    3. Python runtime compatibility
    """

    if not isinstance(advisories, list):
        return None

    try:
        installed = Version(installed_version)
    except (InvalidVersion, TypeError):
        return None

    candidates = set()

    for group in advisories:
        if not isinstance(group, dict):
            continue

        records = group.get("records", [])

        if not isinstance(records, list):
            continue

        for record in records:
            if not isinstance(record, dict):
                continue

            if record.get("status") != "affected":
                continue

            fixed_versions = record.get("fixed_versions", [])

            if not isinstance(fixed_versions, list):
                continue

            for version in fixed_versions:
                try:
                    candidate = Version(version)

                    if candidate > installed:
                        candidates.add(candidate)

                except (InvalidVersion, TypeError):
                    continue

    for candidate in sorted(candidates):
        candidate_version = str(candidate)

        # Check project dependency constraints.
        requirement_status = check_requirement_compatibility(
            specifier,
            candidate_version
        )

        if requirement_status != "compatible":
            continue

        # Check candidate against every retrieved OSV advisory.
        security_status = check_candidate_against_advisories(
            package_name,
            candidate_version,
            advisories
        )

        if security_status != "unaffected":
            continue

        # Check the package release against the project's Python version.
        python_result = check_python_compatibility(
            package_name,
            candidate_version,
            python_version
        )

        if python_result["status"] != "compatible":
            continue

        return {
            "package": package_name,
            "installed_version": installed_version,
            "recommended_version": candidate_version,
            "security_status": security_status,
            "requirement_status": requirement_status,
            "python_status": python_result["status"],
            "requires_python": python_result["requires_python"],
            "overall_status": "recommended"
        }

    return None


import difflib
import re

from packaging.version import Version, InvalidVersion
from packaging.requirements import Requirement, InvalidRequirement


def generate_patch(
    original_content,
    package_name,
    expected_version,
    recommended_version
):
    """Generate a dependency update preview without modifying the file."""

    if not all([
        isinstance(original_content, str),
        isinstance(package_name, str) and package_name.strip(),
        isinstance(expected_version, str) and expected_version.strip(),
        isinstance(recommended_version, str) and recommended_version.strip()
    ]):
        return {"status": "error", "error": "Invalid input provided."}

    try:
        current = Version(expected_version)
        recommended = Version(recommended_version)
    except InvalidVersion:
        return {
            "status": "error",
            "error": "Invalid dependency version provided."
        }

    if recommended <= current:
        return {
            "status": "error",
            "error": "Recommended version must be newer than installed version."
        }

    updated_lines = []
    matched = False
    normalized_package = package_name.lower().replace("_", "-")

    for line_number, line in enumerate(
        original_content.splitlines(keepends=True), start=1
    ):
        if line.endswith("\r\n"):
            line_body, newline = line[:-2], "\r\n"
        elif line.endswith("\n"):
            line_body, newline = line[:-1], "\n"
        else:
            line_body, newline = line, ""

        # Separate inline comment
        comment_match = re.search(r"\s+#", line_body)

        if comment_match:
            requirement_text = line_body[:comment_match.start()]
            comment_text = line_body[comment_match.start():]
        else:
            requirement_text = line_body
            comment_text = ""

        stripped_line = requirement_text.strip()

        if not stripped_line:
            updated_lines.append(line)
            continue

        try:
            requirement = Requirement(stripped_line)
        except InvalidRequirement:
            updated_lines.append(line)
            continue

        current_package = requirement.name.lower().replace("_", "-")

        if current_package != normalized_package:
            updated_lines.append(line)
            continue

        if matched:
            return {
                "status": "error",
                "error": "Multiple matching dependency entries found."
            }

        specifiers = list(requirement.specifier)

        if (
            len(specifiers) != 1
            or specifiers[0].operator not in ("==", "===")
            or specifiers[0].version != expected_version
        ):
            return {
                "status": "error",
                "error": (
                    f"Expected exactly {package_name}=="
                    f"{expected_version} at line {line_number}."
                )
            }

        updated_requirement, replacements = re.subn(
            r"(==\s*)" + re.escape(expected_version) + r"(?=\s*(?:;|$))",
            lambda match: match.group(1) + recommended_version,
            requirement_text,
            count=1
        )

        if replacements != 1:
            return {
                "status": "error",
                "error": "Could not safely replace dependency version."
            }

        updated_lines.append(
            updated_requirement + comment_text + newline
        )
        matched = True

    if not matched:
        return {
            "status": "error",
            "error": f"Package '{package_name}' was not found."
        }

    updated_content = "".join(updated_lines)

    diff = "".join(
        difflib.unified_diff(
            original_content.splitlines(keepends=True),
            updated_content.splitlines(keepends=True),
            fromfile="requirements.txt (original)",
            tofile="requirements.txt (proposed)"
        )
    )

    return {
        "status": "success",
        "package": package_name,
        "old_version": expected_version,
        "new_version": recommended_version,
        "original_content": original_content,
        "updated_content": updated_content,
        "diff": diff
    }

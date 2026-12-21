
from packaging.requirements import Requirement, InvalidRequirement


def parse_requirements_file(file_path):
    dependencies = []
    errors = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()

            # Ignore blank lines and comments
            if not line or line.startswith("#"):
                continue

            # Skip pip-specific directives in this first version
            if line.startswith("-"):
                continue

            try:
                requirement = Requirement(line)

                # Identify an exact pinned version
                pinned_version = None
                specifiers = list(requirement.specifier)

                if (
                    len(specifiers) == 1
                    and specifiers[0].operator in ("==", "===")
                    and "*" not in specifiers[0].version
                ):
                    pinned_version = specifiers[0].version

                dependencies.append({
                    "name": requirement.name,
                    "specifier": str(requirement.specifier),
                    "pinned_version": pinned_version,
                    "extras": sorted(requirement.extras),
                    "marker": (
                        str(requirement.marker)
                        if requirement.marker else None
                    ),
                    "url": requirement.url
                })

            except InvalidRequirement as error:
                errors.append({
                    "line": line_number,
                    "content": line,
                    "error": str(error)
                })

    return {
        "dependencies": dependencies,
        "errors": errors
    }

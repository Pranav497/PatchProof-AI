import requests
from packaging.specifiers import SpecifierSet, InvalidSpecifier
from packaging.version import Version, InvalidVersion


PYPI_URL = "https://pypi.org/pypi/{package}/{version}/json"


def check_python_compatibility(
    package_name,
    package_version,
    python_version
):
    """Check whether a package release supports the project's Python version."""

    try:
        Version(package_version)
        current_python = Version(python_version)

        response = requests.get(
            PYPI_URL.format(
                package=package_name,
                version=package_version
            ),
            timeout=10
        )

        response.raise_for_status()
        data = response.json()

        requires_python = data.get("info", {}).get("requires_python")

        if not requires_python:
            return {
                "status": "unknown",
                "requires_python": None,
                "message": "Python compatibility metadata is unavailable."
            }

        try:
            python_specifier = SpecifierSet(requires_python)
        except InvalidSpecifier:
            return {
                "status": "unknown",
                "requires_python": requires_python,
                "message": "Invalid Python compatibility metadata."
            }

        if current_python in python_specifier:
            return {
                "status": "compatible",
                "requires_python": requires_python,
                "message": "Package supports the project's Python version."
            }

        return {
            "status": "incompatible",
            "requires_python": requires_python,
            "message": "Package does not support the project's Python version."
        }

    except requests.exceptions.RequestException:
        return {
            "status": "unknown",
            "requires_python": None,
            "message": "Unable to retrieve package metadata."
        }

    except (InvalidVersion, TypeError):
        return {
            "status": "unknown",
            "requires_python": None,
            "message": "Invalid package or Python version."
        }
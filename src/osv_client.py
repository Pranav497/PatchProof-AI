import requests


# OSV.dev API endpoint for checking package vulnerabilities
OSV_API_URL = "https://api.osv.dev/v1/query"


def query_package(package_name, version):
    """
    Check whether a specific PyPI package version has known vulnerabilities.

    Args:
        package_name: Name of the Python package.
        version: Installed version of the package.

    Returns:
        A dictionary containing vulnerability records or an error.
    """

    # Prepare the information OSV needs to identify the package.
    payload = {
        "package": {
            "name": package_name,
            "ecosystem": "PyPI"
        },
        "version": version
    }

    try:
        # Send the package information to the OSV vulnerability database.
        response = requests.post(
            OSV_API_URL,
            json=payload,
            timeout=10
        )

        # Raise an exception if the server returns an HTTP error.
        response.raise_for_status()

        # Convert the API response into a Python dictionary.
        data = response.json()

        # OSV may return no "vulns" field when no issues are found.
        vulnerabilities = data.get("vulns", [])

        return {
            "package": package_name,
            "version": version,
            "vulnerabilities": vulnerabilities,
            "error": None
        }

    except requests.exceptions.Timeout:
        # The OSV server did not respond within the allowed time.
        return {
            "package": package_name,
            "version": version,
            "vulnerabilities": [],
            "error": "OSV API request timed out."
        }

    except requests.exceptions.RequestException as error:
        # Handle connection problems and HTTP errors.
        return {
            "package": package_name,
            "version": version,
            "vulnerabilities": [],
            "error": str(error)
        }

    except ValueError:
        # Handle responses that cannot be converted into JSON.
        return {
            "package": package_name,
            "version": version,
            "vulnerabilities": [],
            "error": "OSV returned an invalid JSON response."
        }
import requests
from src.osv_client import query_package


# Simulates a successful OSV API response.
class FakeResponse:

    def raise_for_status(self):
        pass

    def json(self):
        return {
            "vulns": [
                {
                    "id": "GHSA-1234-test-1111",
                    "summary": "Example vulnerability"
                },
                {
                    "id": "GHSA-5678-test-2222",
                    "summary": "Another example vulnerability"
                }
            ]
        }


# Simulates a successful API request without using the internet.
def fake_post(url, json, timeout):
    return FakeResponse()


def test_query_package_returns_vulnerabilities(monkeypatch):

    # Replace the real API request with our fake request.
    monkeypatch.setattr(
        "src.osv_client.requests.post",
        fake_post
    )

    result = query_package("requests", "2.19.0")

    assert result["package"] == "requests"
    assert result["version"] == "2.19.0"
    assert len(result["vulnerabilities"]) == 2
    assert result["error"] is None
def test_query_package_handles_timeout(monkeypatch):

    # Simulate an API request that takes too long.
    def fake_timeout(url, json, timeout):
        raise requests.exceptions.Timeout("Request timed out")

    monkeypatch.setattr(
        "src.osv_client.requests.post",
        fake_timeout
    )

    result = query_package("requests", "2.19.0")

    # Confirm that the timeout is handled safely.
    assert result["package"] == "requests"
    assert result["version"] == "2.19.0"
    assert result["vulnerabilities"] == []
    assert result["error"] == "OSV API request timed out."
def test_query_package_handles_http_error(monkeypatch):

    # Simulate an unsuccessful HTTP response.
    def fake_http_error(url, json, timeout):
        response = requests.Response()
        response.status_code = 500
        return response

    monkeypatch.setattr(
        "src.osv_client.requests.post",
        fake_http_error
    )

    result = query_package("requests", "2.19.0")

    # Confirm that the HTTP error is handled.
    assert result["package"] == "requests"
    assert result["version"] == "2.19.0"
    assert result["vulnerabilities"] == []
    assert result["error"] is not None
def test_query_package_handles_invalid_json(monkeypatch):

    # Simulate an API response containing invalid JSON.
    class InvalidJSONResponse:

        def raise_for_status(self):
            pass

        def json(self):
            raise ValueError("Invalid JSON")

    def fake_invalid_json(url, json, timeout):
        return InvalidJSONResponse()

    monkeypatch.setattr(
        "src.osv_client.requests.post",
        fake_invalid_json
    )

    result = query_package("requests", "2.19.0")

    assert result["package"] == "requests"
    assert result["version"] == "2.19.0"
    assert result["vulnerabilities"] == []
    assert result["error"] == "OSV returned an invalid JSON response."
def test_query_package_handles_requests_json_error(monkeypatch):

    class InvalidJSONResponse:

        def raise_for_status(self):
            pass

        def json(self):
            raise requests.exceptions.JSONDecodeError(
                "Invalid JSON",
                "invalid response",
                0
            )

    def fake_invalid_json(url, json, timeout):
        return InvalidJSONResponse()

    monkeypatch.setattr(
        "src.osv_client.requests.post",
        fake_invalid_json
    )

    result = query_package("requests", "2.19.0")

    assert result["package"] == "requests"
    assert result["version"] == "2.19.0"
    assert result["vulnerabilities"] == []
    assert result["error"] is not None
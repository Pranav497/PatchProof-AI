from src.python_compatibility import check_python_compatibility


class FakeResponse:
    def __init__(self, data, status_code=200):
        self.data = data
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.exceptions.HTTPError("HTTP error")

    def json(self):
        return self.data


def test_python_version_is_compatible(monkeypatch):
    def fake_get(*args, **kwargs):
        return FakeResponse({
            "info": {"requires_python": ">=3.10"}
        })

    monkeypatch.setattr(
        "src.python_compatibility.requests.get",
        fake_get
    )

    result = check_python_compatibility(
        "requests", "2.33.0", "3.13"
    )

    assert result["status"] == "compatible"


def test_python_version_is_incompatible(monkeypatch):
    def fake_get(*args, **kwargs):
        return FakeResponse({
            "info": {"requires_python": ">=3.12"}
        })

    monkeypatch.setattr(
        "src.python_compatibility.requests.get",
        fake_get
    )

    result = check_python_compatibility(
        "requests", "2.33.0", "3.10"
    )

    assert result["status"] == "incompatible"


def test_missing_python_requirement_returns_unknown(monkeypatch):
    def fake_get(*args, **kwargs):
        return FakeResponse({"info": {}})

    monkeypatch.setattr(
        "src.python_compatibility.requests.get",
        fake_get
    )

    result = check_python_compatibility(
        "requests", "2.33.0", "3.13"
    )

    assert result["status"] == "unknown"


def test_api_error_returns_unknown(monkeypatch):
    import requests

    def fake_get(*args, **kwargs):
        raise requests.exceptions.ConnectionError("Connection failed")

    monkeypatch.setattr(
        "src.python_compatibility.requests.get",
        fake_get
    )

    result = check_python_compatibility(
        "requests", "2.33.0", "3.13"
    )

    assert result["status"] == "unknown"


def test_invalid_python_version_returns_unknown():
    result = check_python_compatibility(
        "requests", "2.33.0", "invalid-version"
    )

    assert result["status"] == "unknown"


def test_invalid_requires_python_returns_unknown(monkeypatch):
    def fake_get(*args, **kwargs):
        return FakeResponse({
            "info": {"requires_python": "not-a-valid-specifier"}
        })

    monkeypatch.setattr(
        "src.python_compatibility.requests.get",
        fake_get
    )

    result = check_python_compatibility(
        "requests", "2.33.0", "3.13"
    )

    assert result["status"] == "unknown"
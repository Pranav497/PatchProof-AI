
from unittest.mock import patch

from src.verification_engine import verify_repair


def test_rejects_version_mismatch():
    result = verify_repair("requests", "2.33.0", "2.19.0")

    assert result["status"] == "failed"
    assert "does not match" in result["error"]


@patch("src.verification_engine.scan_package")
def test_rejects_version_still_affected(mock_scan):
    mock_scan.return_value = {
        "status": "affected",
        "error": None,
        "advisories": [{"status": "affected"}]
    }

    result = verify_repair("requests", "2.33.0", "2.33.0")

    assert result["status"] == "failed"
    mock_scan.assert_called_once_with("requests", "2.33.0")


@patch("src.verification_engine.scan_package")
def test_returns_unverified_for_unknown_status(mock_scan):
    mock_scan.return_value = {
        "status": "unknown",
        "error": None,
        "advisories": [{"status": "unknown"}]
    }

    result = verify_repair("requests", "2.33.0", "2.33.0")

    assert result["status"] == "unverified"


@patch("src.verification_engine.scan_package")
def test_returns_unverified_on_scan_error(mock_scan):
    mock_scan.return_value = {
        "status": "unknown",
        "error": "OSV API request timed out.",
        "advisories": []
    }

    result = verify_repair("requests", "2.33.0", "2.33.0")

    assert result["status"] == "unverified"
    assert "timed out" in result["error"]


def test_rejects_invalid_input():
    result = verify_repair("", "2.33.0", "2.33.0")

    assert result["status"] == "unverified"

@patch("src.verification_engine.scan_package")
def test_returns_unverified_when_scan_raises_exception(mock_scan):
    mock_scan.side_effect = Exception("Unexpected connection failure")

    result = verify_repair("requests", "2.33.0", "2.33.0")

    assert result["status"] == "unverified"
    assert "Unexpected connection failure" in result["error"]
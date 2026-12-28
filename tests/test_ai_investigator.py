
import pytest
import json
from unittest.mock import Mock, patch

import requests

from src.ai_investigator import (
    build_evidence_payload,
    investigate_advisories,
)


@pytest.fixture
def evidence():
    return {
        "package": "requests",
        "installed_version": "2.19.0",
        "scan_status": "affected",
        "advisory_groups": [
            {
                "ids": ["CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"],
                "status": "affected",
                "records": [
                    {
                        "id": "CVE-2024-0001",
                        "aliases": ["GHSA-aaaa-bbbb-cccc"],
                        "fixed_versions": ["2.32.4"],
                    }
                ],
            },
            {
                "ids": ["CVE-2024-0002", "GHSA-dddd-eeee-ffff"],
                "status": "affected",
                "records": [
                    {
                        "id": "CVE-2024-0002",
                        "aliases": ["GHSA-dddd-eeee-ffff"],
                        "fixed_versions": ["2.32.0"],
                    }
                ],
            },
        ],
    }


def valid_ai_response():
    return {
        "executive_summary": "Two advisory groups were found.",
        "findings": [
            {
                "advisory_ids": [
                    "CVE-2024-0001",
                    "GHSA-aaaa-bbbb-cccc",
                ],
                "title": "First vulnerability",
                "explanation": "Evidence-based explanation.",
                "fixed_versions": ["2.32.4"],
                "limitations": [],
            },
            {
                "advisory_ids": [
                    "CVE-2024-0002",
                    "GHSA-dddd-eeee-ffff",
                ],
                "title": "Second vulnerability",
                "explanation": "Evidence-based explanation.",
                "fixed_versions": ["2.32.0"],
                "limitations": [],
            },
        ],
        "overall_limitations": [],
    }


def mock_ollama_response(ai_data):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "message": {
            "content": json.dumps(ai_data)
        }
    }
    return response


def test_build_evidence_payload_preserves_groups():
    scan_result = {
        "package": "requests",
        "installed_version": "2.19.0",
        "status": "affected",
        "advisories": [
            {
                "ids": ["CVE-2024-0001"],
                "status": "affected",
                "records": [
                    {
                        "id": "CVE-2024-0001",
                        "aliases": [],
                        "summary": "Test advisory",
                        "status": "affected",
                        "fixed_versions": ["2.32.4"],
                        "raw_advisory": {
                            "affected": [
                                {
                                    "package": {
                                        "name": "requests",
                                        "ecosystem": "PyPI",
                                    },
                                    "ranges": [
                                        {
                                            "type": "ECOSYSTEM",
                                            "events": [
                                                {"introduced": "0"},
                                                {"fixed": "2.32.4"},
                                            ],
                                        },
                                        {
                                            "type": "GIT",
                                            "events": [
                                                {"introduced": "abc123"},
                                            ],
                                        },
                                    ],
                                }
                            ]
                        },
                    }
                ],
            }
        ],
    }

    result = build_evidence_payload(scan_result)

    assert len(result["advisory_groups"]) == 1
    record = result["advisory_groups"][0]["records"][0]

    assert record["id"] == "CVE-2024-0001"
    assert len(record["affected_evidence"]) == 1
    assert all(
        item["type"] == "ECOSYSTEM"
        for item in record["affected_evidence"][0]["ranges"]
    )


@patch("src.ai_investigator.requests.post")
def test_investigation_success(mock_post, evidence):
    mock_post.return_value = mock_ollama_response(valid_ai_response())

    result = investigate_advisories(evidence)

    assert result["status"] == "success"
    assert result["error"] is None
    assert len(result["analysis"]["findings"]) == 2
    assert "2 deduplicated advisory groups" in (
        result["analysis"]["executive_summary"]
    )


@patch("src.ai_investigator.requests.post")
def test_rejects_invented_advisory_id(mock_post, evidence):
    ai_data = valid_ai_response()
    ai_data["findings"][0]["advisory_ids"] = [
        "CVE-9999-9999",
        "GHSA-aaaa-bbbb-cccc",
    ]

    mock_post.return_value = mock_ollama_response(ai_data)

    result = investigate_advisories(evidence)

    assert result["status"] == "error"
    assert "unknown advisory group" in result["error"]


@patch("src.ai_investigator.requests.post")
def test_replaces_wrong_group_fixed_version_with_osv_evidence(
    mock_post, evidence
):
    ai_data = valid_ai_response()

    # Deliberately give the first finding the second group's fix.
    ai_data["findings"][0]["fixed_versions"] = ["2.32.0"]

    mock_post.return_value = mock_ollama_response(ai_data)

    result = investigate_advisories(evidence)

    assert result["status"] == "success"

    findings = result["analysis"]["findings"]

    # The backend must replace the incorrect AI value
    # with the first group's trusted OSV fixed version.
    assert findings[0]["fixed_versions"] == ["2.32.4"]

    # The second finding must retain its own OSV fixed version.
    assert findings[1]["fixed_versions"] == ["2.32.0"]


@patch("src.ai_investigator.requests.post")
def test_rejects_missing_advisory_group(mock_post, evidence):
    ai_data = valid_ai_response()
    ai_data["findings"].pop()

    mock_post.return_value = mock_ollama_response(ai_data)

    result = investigate_advisories(evidence)

    assert result["status"] == "error"
    assert "did not return every advisory group" in result["error"]


@patch("src.ai_investigator.requests.post")
def test_handles_invalid_json(mock_post, evidence):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "message": {"content": "This is not valid JSON"}
    }
    mock_post.return_value = response

    result = investigate_advisories(evidence)

    assert result["status"] == "error"
    assert "validation failed" in result["error"]


@patch("src.ai_investigator.requests.post")
def test_handles_ollama_timeout(mock_post, evidence):
    mock_post.side_effect = requests.exceptions.Timeout

    result = investigate_advisories(evidence)

    assert result["status"] == "error"
    assert result["analysis"] is None
    assert result["error"] == "Ollama request timed out."


@patch("src.ai_investigator.requests.post")
def test_handles_ollama_connection_error(mock_post, evidence):
    mock_post.side_effect = requests.exceptions.ConnectionError(
        "Connection refused"
    )

    result = investigate_advisories(evidence)

    assert result["status"] == "error"
    assert result["analysis"] is None
    assert "Ollama connection failed" in result["error"]

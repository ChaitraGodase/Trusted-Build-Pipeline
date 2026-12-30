
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock

import pytest

from pipeline.security_scanner import check_grype_database


def create_database_response(built_time, valid=True):
    """Create a simulated Grype database status response."""

    return {
        "valid": valid,
        "built": built_time,
        "schemaVersion": "v6.1.11"
    }


def mock_grype_response(database_data):
    """Simulate successful Grype database status command."""

    result = MagicMock()
    result.returncode = 0
    result.stdout = json.dumps(database_data)
    result.stderr = ""

    return result


def test_database_is_ready_when_fresh():
    """A fresh and valid database should return READY."""

    recent_time = (
        datetime.now(timezone.utc) - timedelta(hours=2)
    ).isoformat()

    database_data = create_database_response(recent_time)

    with patch(
        "pipeline.security_scanner.find_security_tools",
        return_value=("syft", "grype")
    ), patch(
        "pipeline.security_scanner.subprocess.run",
        return_value=mock_grype_response(database_data)
    ):

        result = check_grype_database()

    assert result["status"] == "READY"
    assert result["age_hours"] <= 7 * 24


def test_database_is_stale_when_too_old():
    """An old database should return STALE."""

    old_time = (
        datetime.now(timezone.utc) - timedelta(days=10)
    ).isoformat()

    database_data = create_database_response(old_time)

    with patch(
        "pipeline.security_scanner.find_security_tools",
        return_value=("syft", "grype")
    ), patch(
        "pipeline.security_scanner.subprocess.run",
        return_value=mock_grype_response(database_data)
    ):

        result = check_grype_database()

    assert result["status"] == "STALE"
    assert "older" in result["reason"]


def test_database_is_unavailable_when_invalid():
    """An invalid database should return UNAVAILABLE."""

    recent_time = datetime.now(timezone.utc).isoformat()

    database_data = create_database_response(
        recent_time,
        valid=False
    )

    with patch(
        "pipeline.security_scanner.find_security_tools",
        return_value=("syft", "grype")
    ), patch(
        "pipeline.security_scanner.subprocess.run",
        return_value=mock_grype_response(database_data)
    ):

        result = check_grype_database()

    assert result["status"] == "UNAVAILABLE"
    assert "invalid" in result["reason"]


def test_database_is_unavailable_when_grype_is_missing():
    """Missing Grype executable should return UNAVAILABLE."""

    with patch(
        "pipeline.security_scanner.find_security_tools",
        side_effect=RuntimeError("Grype executable was not found in PATH.")
    ):

        result = check_grype_database()

    assert result["status"] == "UNAVAILABLE"
    assert "Grype executable" in result["reason"]


def test_database_is_unavailable_when_json_is_invalid():
    """Invalid JSON from Grype should return UNAVAILABLE."""

    result_mock = MagicMock()
    result_mock.returncode = 0
    result_mock.stdout = "Invalid JSON"
    result_mock.stderr = ""

    with patch(
        "pipeline.security_scanner.find_security_tools",
        return_value=("syft", "grype")
    ), patch(
        "pipeline.security_scanner.subprocess.run",
        return_value=result_mock
    ):

        result = check_grype_database()

    assert result["status"] == "UNAVAILABLE"
    assert "JSON" in result["reason"]


def test_database_is_unavailable_when_timestamp_is_missing():
    """Missing database timestamp should return UNAVAILABLE."""

    database_data = {
        "valid": True,
        "schemaVersion": "v6.1.11"
    }

    with patch(
        "pipeline.security_scanner.find_security_tools",
        return_value=("syft", "grype")
    ), patch(
        "pipeline.security_scanner.subprocess.run",
        return_value=mock_grype_response(database_data)
    ):

        result = check_grype_database()

    assert result["status"] == "UNAVAILABLE"
    assert "timestamp" in result["reason"]


def test_database_is_unavailable_when_timestamp_is_in_future():
    """A significantly future database timestamp should be rejected."""

    future_time = (
        datetime.now(timezone.utc) + timedelta(hours=1)
    ).isoformat()

    database_data = create_database_response(future_time)

    with patch(
        "pipeline.security_scanner.find_security_tools",
        return_value=("syft", "grype")
    ), patch(
        "pipeline.security_scanner.subprocess.run",
        return_value=mock_grype_response(database_data)
    ):

        result = check_grype_database()

    assert result["status"] == "UNAVAILABLE"
    assert "future" in result["reason"]

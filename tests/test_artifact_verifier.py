
import pytest

from pipeline.artifact_verifier import (
    calculate_sha256,
    verify_artifact_integrity
)


def test_calculate_sha256(tmp_path):
    artifact = tmp_path / "release.zip"
    artifact.write_text("Trusted artifact", encoding="utf-8")

    result = calculate_sha256(artifact)

    assert len(result) == 64
    assert result == result.lower()


def test_valid_artifact_passes_verification(tmp_path):
    artifact = tmp_path / "release.zip"
    artifact.write_text("Trusted artifact", encoding="utf-8")

    expected_hash = calculate_sha256(artifact)

    result = verify_artifact_integrity(
        artifact,
        expected_hash
    )

    assert result["artifact_intact"] is True
    assert result["verification_status"] == "VERIFIED"


def test_modified_artifact_fails_verification(tmp_path):
    artifact = tmp_path / "release.zip"
    artifact.write_text("Original content", encoding="utf-8")

    original_hash = calculate_sha256(artifact)

    artifact.write_text("Modified content", encoding="utf-8")

    result = verify_artifact_integrity(
        artifact,
        original_hash
    )

    assert result["artifact_intact"] is False
    assert result["verification_status"] == "FAILED"


def test_missing_artifact_raises_error(tmp_path):
    artifact = tmp_path / "missing.zip"

    with pytest.raises(FileNotFoundError):
        calculate_sha256(artifact)


def test_directory_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        calculate_sha256(tmp_path)


@pytest.mark.parametrize(
    "invalid_hash",
    [
        None,
        "",
        "12345",
        "z" * 64
    ]
)
def test_invalid_expected_hash_is_rejected(
    tmp_path,
    invalid_hash
):
    artifact = tmp_path / "release.zip"
    artifact.write_text("Trusted artifact", encoding="utf-8")

    with pytest.raises(ValueError):
        verify_artifact_integrity(
            artifact,
            invalid_hash
        )

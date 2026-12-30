
import hashlib
from pathlib import Path


def calculate_sha256(artifact_path):
    """
    Calculate the SHA-256 hash of an artifact file.

    Returns the hexadecimal SHA-256 digest.
    """

    path = Path(artifact_path)

    if not path.exists():
        raise FileNotFoundError(
            "Artifact file does not exist."
        )

    if not path.is_file():
        raise ValueError(
            "Artifact path must point to a file."
        )

    sha256_hash = hashlib.sha256()

    with path.open("rb") as artifact_file:
        for chunk in iter(
            lambda: artifact_file.read(1024 * 1024),
            b""
        ):
            sha256_hash.update(chunk)

    return sha256_hash.hexdigest()


def verify_artifact_integrity(artifact_path, expected_sha256):
    """
    Compare the actual artifact hash with a trusted expected hash.

    Returns verification status and hash information.
    """

    if not isinstance(expected_sha256, str):
        raise ValueError(
            "A trusted expected SHA-256 hash is required."
        )

    expected_sha256 = expected_sha256.strip().lower()

    if len(expected_sha256) != 64:
        raise ValueError(
            "Expected SHA-256 hash must contain 64 hexadecimal characters."
        )

    try:
        int(expected_sha256, 16)
    except ValueError:
        raise ValueError(
            "Expected SHA-256 hash contains invalid characters."
        )

    actual_sha256 = calculate_sha256(artifact_path)

    is_intact = (
        actual_sha256 == expected_sha256
    )

    return {
        "artifact_intact": is_intact,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha256,
        "verification_status": (
            "VERIFIED" if is_intact else "FAILED"
        )
    }

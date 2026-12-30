
import subprocess
from pathlib import Path

from config import (
    COSIGN_PATH,
    COSIGN_PUBLIC_KEY_PATH
)


def verify_artifact_signature(artifact_path, bundle_path):
    """
    Verify an artifact's digital signature using Cosign.

    Args:
        artifact_path: Path to the artifact being verified.
        bundle_path: Path to its Sigstore signature bundle.

    Returns:
        Dictionary containing verification status and details.
    """

    artifact_path = Path(artifact_path)
    bundle_path = Path(bundle_path)

    # 1. Check whether Cosign executable exists
    if not COSIGN_PATH.is_file():
        return {
            "signature_valid": False,
            "verification_status": "FAILED",
            "message": "Cosign executable not found."
        }

    # 2. Check whether the trusted public key exists
    if not COSIGN_PUBLIC_KEY_PATH.is_file():
        return {
            "signature_valid": False,
            "verification_status": "FAILED",
            "message": "Cosign public key not found."
        }

    # 3. Check whether the artifact exists
    if not artifact_path.is_file():
        return {
            "signature_valid": False,
            "verification_status": "FAILED",
            "message": "Artifact file not found."
        }

    # 4. Check whether the signature bundle exists
    if not bundle_path.is_file():
        return {
            "signature_valid": False,
            "verification_status": "FAILED",
            "message": "Signature bundle not found."
        }

    # 5. Build Cosign verification command
    command = [
        str(COSIGN_PATH),
        "verify-blob",
        "--key",
        str(COSIGN_PUBLIC_KEY_PATH),
        "--bundle",
        str(bundle_path),
        str(artifact_path)
    ]

    try:
        # 6. Execute Cosign verification
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=60,
            check=False
        )

        # 7. Interpret Cosign's exit code
        if result.returncode == 0:
            return {
                "signature_valid": True,
                "verification_status": "VERIFIED",
                "message": "Digital signature verified successfully."
            }

        return {
            "signature_valid": False,
            "verification_status": "FAILED",
            "message": result.stderr.strip() or
                       "Digital signature verification failed."
        }

    except subprocess.TimeoutExpired:
        return {
            "signature_valid": False,
            "verification_status": "FAILED",
            "message": "Cosign verification timed out."
        }

    except OSError:
        return {
            "signature_valid": False,
            "verification_status": "FAILED",
            "message": "Unable to execute Cosign."
        }

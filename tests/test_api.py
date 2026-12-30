import pytest
import app as app_module

from app import create_app
import sqlite3
import pytest
import app as app_module

from app import create_app

@pytest.fixture
def client(tmp_path):

    database_path = tmp_path / "test_database.db"

    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(database_path)
    })

    with app.test_client() as client:
        yield client
@pytest.fixture
def artifact_workspace(tmp_path, monkeypatch):

    monkeypatch.setattr(
        app_module,
        "BASE_DIR",
        tmp_path
    )

    return tmp_path

def test_homepage(client):

    response = client.get("/")

    assert response.status_code == 200
    assert b"Trusted Build Pipeline" in response.data


def test_health_check(client):

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json["status"] == "healthy"


def test_add_application(client):

    response = client.post(
        "/api/applications",
        json={
            "name": "Banking Application",
            "description": "Sample banking software"
        }
    )

    assert response.status_code == 201


def test_get_applications(client):

    client.post(
        "/api/applications",
        json={"name": "Shopping Application"}
    )

    response = client.get("/api/applications")

    assert response.status_code == 200
    assert len(response.json) == 1


def test_create_build(client):

    application = client.post(
        "/api/applications",
        json={"name": "Payment Application"}
    )

    application_id = application.json["application_id"]

    response = client.post(
        "/api/builds",
        json={
            "application_id": application_id,
            "artifact_name": "payment-app.zip"
        }
    )

    assert response.status_code == 201
    assert response.json["status"] == "PENDING"

def mark_build_scan_completed(client, build_id):

    database_path = client.application.config["DATABASE_PATH"]

    with sqlite3.connect(database_path) as db:
        db.execute(
            """
            UPDATE builds
            SET scan_status = 'COMPLETED'
            WHERE id = ?
            """,
            (build_id,)
        )
def test_add_component(client):

    application = client.post(
        "/api/applications",
        json={"name": "Test Application"}
    )

    build = client.post(
        "/api/builds",
        json={
            "application_id": application.json["application_id"],
            "artifact_name": "test-app.zip"
        }
    )

    response = client.post(
        "/api/components",
        json={
            "build_id": build.json["build_id"],
            "name": "Flask",
            "version": "3.0.0",
            "license": "BSD-3-Clause"
        }
    )

    assert response.status_code == 201


def test_invalid_application(client):

    response = client.post(
        "/api/builds",
        json={
            "application_id": 999,
            "artifact_name": "unknown.zip"
        }
    )

    assert response.status_code == 404


def test_affected_services(client):

    application = client.post(
        "/api/applications",
        json={"name": "Service A"}
    )

    build = client.post(
        "/api/builds",
        json={
            "application_id": application.json["application_id"],
            "artifact_name": "service-a.zip"
        }
    )

    client.post(
        "/api/components",
        json={
            "build_id": build.json["build_id"],
            "name": "Requests",
            "version": "2.31.0",
            "license": "Apache-2.0"
        }
    )

    response = client.get(
        "/api/affected-services/Requests"
    )

    assert response.status_code == 200
    assert response.json["count"] == 1
def create_test_build(client):

    application = client.post(
        "/api/applications",
        json={"name": "Artifact Test Application"}
    )

    return client.post(
        "/api/builds",
        json={
            "application_id": application.json["application_id"],
            "artifact_name": "test-artifact.zip"
        }
    ).json["build_id"]
def test_register_artifact(client, artifact_workspace):

    build_id = create_test_build(client)

    artifact = artifact_workspace / "test-artifact.zip"
    artifact.write_bytes(b"Trusted artifact content")

    response = client.post(
        f"/api/builds/{build_id}/artifact",
        json={"artifact_path": str(artifact)}
    )

    assert response.status_code == 201
    assert response.json["verification_status"] == "NOT_VERIFIED"
    assert len(response.json["artifact_sha256"]) == 64


def test_register_artifact_missing_path(client):

    build_id = create_test_build(client)

    response = client.post(
        f"/api/builds/{build_id}/artifact",
        json={}
    )

    assert response.status_code == 400


def test_register_artifact_nonexistent_file(
    client,
    artifact_workspace
):

    build_id = create_test_build(client)

    artifact = artifact_workspace / "missing.zip"

    response = client.post(
        f"/api/builds/{build_id}/artifact",
        json={"artifact_path": str(artifact)}
    )

    assert response.status_code == 400


def test_register_artifact_invalid_build(client, artifact_workspace):

    artifact = artifact_workspace / "test-artifact.zip"
    artifact.write_bytes(b"Test content")

    response = client.post(
        "/api/builds/999/artifact",
        json={"artifact_path": str(artifact)}
    )

    assert response.status_code == 404
def test_verify_unchanged_artifact(client, artifact_workspace):

    build_id = create_test_build(client)

    artifact = artifact_workspace / "trusted.zip"
    artifact.write_bytes(b"Original trusted content")

    registration = client.post(
        f"/api/builds/{build_id}/artifact",
        json={"artifact_path": str(artifact)}
    )

    assert registration.status_code == 201

    response = client.post(
        f"/api/builds/{build_id}/verify-artifact"
    )

    assert response.status_code == 200
    assert response.json["artifact_intact"] is True
    assert response.json["verification_status"] == "VERIFIED"


def test_verify_modified_artifact(client, artifact_workspace):

    build_id = create_test_build(client)

    artifact = artifact_workspace / "modified.zip"
    artifact.write_bytes(b"Original content")

    registration = client.post(
        f"/api/builds/{build_id}/artifact",
        json={"artifact_path": str(artifact)}
    )

    assert registration.status_code == 201

    # Simulate tampering after registration
    artifact.write_bytes(b"Modified content")

    response = client.post(
        f"/api/builds/{build_id}/verify-artifact"
    )

    assert response.status_code == 200
    assert response.json["artifact_intact"] is False
    assert response.json["verification_status"] == "FAILED"


def test_verify_unregistered_artifact(client):

    build_id = create_test_build(client)

    response = client.post(
        f"/api/builds/{build_id}/verify-artifact"
    )

    assert response.status_code == 409
    assert "No registered artifact" in response.json["error"]

def test_evaluate_secure_build_uses_server_verification(
    client,
    artifact_workspace,
    monkeypatch
):

    build_id = create_test_build(client)

    artifact = artifact_workspace / "secure-artifact.zip"
    artifact.write_bytes(b"Trusted artifact content")

    bundle = artifact_workspace / "secure-artifact.sigstore.json"
    bundle.write_text("Mock signature bundle")

    registration = client.post(
        f"/api/builds/{build_id}/artifact",
        json={
            "artifact_path": str(artifact),
            "signature_bundle_path": str(bundle)
        }
    )

    assert registration.status_code == 201

    mark_build_scan_completed(client, build_id)

    # Simulate successful Cosign verification.
    monkeypatch.setattr(
        app_module,
        "verify_artifact_signature",
        lambda artifact_path, bundle_path: {
            "signature_valid": True,
            "verification_status": "VERIFIED",
            "message": "Digital signature verified successfully."
        }
    )

    response = client.post(
        f"/api/builds/{build_id}/evaluate",
        json={
            "signature_valid": False,
            "artifact_intact": False
        }
    )

    assert response.status_code == 200
    assert response.json["decision"] == "ALLOW"
    assert response.json["artifact_integrity"]["artifact_intact"] is True
    assert response.json["signature_verification"]["signature_valid"] is True


def test_evaluate_modified_artifact_is_blocked(
    client,
    artifact_workspace,
    monkeypatch
):

    build_id = create_test_build(client)

    artifact = artifact_workspace / "tampered-artifact.zip"
    artifact.write_bytes(b"Original artifact content")

    bundle = artifact_workspace / "tampered-artifact.sigstore.json"
    bundle.write_text("Mock signature bundle")

    registration = client.post(
        f"/api/builds/{build_id}/artifact",
        json={
            "artifact_path": str(artifact),
            "signature_bundle_path": str(bundle)
        }
    )

    assert registration.status_code == 201

    mark_build_scan_completed(client, build_id)

    # Modify the artifact after registration.
    artifact.write_bytes(b"Modified artifact content")

    # Mock a valid signature to isolate the SHA-256 integrity check.
    monkeypatch.setattr(
        app_module,
        "verify_artifact_signature",
        lambda artifact_path, bundle_path: {
            "signature_valid": True,
            "verification_status": "VERIFIED",
            "message": "Digital signature verified successfully."
        }
    )

    response = client.post(
        f"/api/builds/{build_id}/evaluate",
        json={
            "signature_valid": True,
            "artifact_intact": True
        }
    )

    assert response.status_code == 200
    assert response.json["decision"] == "BLOCK"
    assert response.json["artifact_integrity"]["artifact_intact"] is False


def test_evaluate_invalid_signature_is_blocked(
    client,
    artifact_workspace,
    monkeypatch
):

    build_id = create_test_build(client)

    artifact = artifact_workspace / "unsigned-artifact.zip"
    artifact.write_bytes(b"Artifact content")

    bundle = artifact_workspace / "unsigned-artifact.sigstore.json"
    bundle.write_text("Invalid mock signature bundle")

    registration = client.post(
        f"/api/builds/{build_id}/artifact",
        json={
            "artifact_path": str(artifact),
            "signature_bundle_path": str(bundle)
        }
    )

    assert registration.status_code == 201

    mark_build_scan_completed(client, build_id)

    # Simulate failed Cosign verification.
    monkeypatch.setattr(
        app_module,
        "verify_artifact_signature",
        lambda artifact_path, bundle_path: {
            "signature_valid": False,
            "verification_status": "FAILED",
            "message": "Digital signature verification failed."
        }
    )

    response = client.post(
        f"/api/builds/{build_id}/evaluate",
        json={
            "signature_valid": True,
            "artifact_intact": True
        }
    )

    assert response.status_code == 200
    assert response.json["decision"] == "BLOCK"
    assert response.json["artifact_integrity"]["artifact_intact"] is True
    assert response.json["signature_verification"]["signature_valid"] is False

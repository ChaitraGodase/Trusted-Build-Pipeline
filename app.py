
import sqlite3

from flask import Flask, jsonify, render_template, request

from config import DATABASE_PATH, SECRET_KEY, DEBUG
from database.database import get_db, close_db, init_db
from pipeline.policy_engine import evaluate_build


def create_app(test_config=None):

    app = Flask(__name__)

    # 1. Application configuration
    app.config.from_mapping(
        DATABASE_PATH=str(DATABASE_PATH),
        SECRET_KEY=SECRET_KEY,
        DEBUG=DEBUG
    )

    if test_config is not None:
        app.config.update(test_config)

    # 2. Database initialization
    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()

    # 3. Home page
    @app.route("/")
    def home():
        return render_template("index.html")

    # 4. Health check
    @app.route("/health")
    def health_check():
        return jsonify({
            "application": "Trusted Build Pipeline",
            "status": "healthy"
        })

    # 5. Application APIs
    @app.route("/api/applications", methods=["POST"])
    def add_application():

        data = request.get_json(silent=True) or {}

        name = data.get("name")
        description = data.get("description", "")

        if not name:
            return jsonify({
                "error": "Application name is required."
            }), 400

        db = get_db()

        try:
            cursor = db.execute(
                """
                INSERT INTO applications (name, description)
                VALUES (?, ?)
                """,
                (name, description)
            )

            db.commit()

            return jsonify({
                "application_id": cursor.lastrowid,
                "message": "Application added successfully"
            }), 201

        except sqlite3.IntegrityError:
            return jsonify({
                "error": "Application already exists."
            }), 409

    @app.route("/api/applications", methods=["GET"])
    def get_applications():

        db = get_db()

        applications = db.execute(
            "SELECT * FROM applications ORDER BY id"
        ).fetchall()

        return jsonify([
            dict(application) for application in applications
        ])

    # 6. Build APIs
    @app.route("/api/builds", methods=["POST"])
    def create_build():

        data = request.get_json(silent=True) or {}

        application_id = data.get("application_id")
        artifact_name = data.get("artifact_name")

        if not application_id or not artifact_name:
            return jsonify({
                "error": "application_id and artifact_name are required."
            }), 400

        db = get_db()

        application = db.execute(
            "SELECT id FROM applications WHERE id = ?",
            (application_id,)
        ).fetchone()

        if application is None:
            return jsonify({
                "error": "Application not found."
            }), 404

        cursor = db.execute(
            """
            INSERT INTO builds (application_id, artifact_name)
            VALUES (?, ?)
            """,
            (application_id, artifact_name)
        )

        db.commit()

        # FIX 1: Return the PENDING status expected by the API test.
        return jsonify({
            "build_id": cursor.lastrowid,
            "status": "PENDING",
            "message": "Build created successfully"
        }), 201

    @app.route("/api/builds", methods=["GET"])
    def get_builds():

        db = get_db()

        builds = db.execute(
            "SELECT * FROM builds ORDER BY id DESC"
        ).fetchall()

        return jsonify([
            dict(build) for build in builds
        ])


    # 7. Component APIs
    @app.route("/api/components", methods=["POST"])
    def add_component():

        data = request.get_json(silent=True) or {}

        build_id = data.get("build_id")
        name = data.get("name")
        version = data.get("version")
        license_name = data.get("license")

        if not build_id or not name or not version:
            return jsonify({
                "error": "build_id, name and version are required."
            }), 400

        db = get_db()

        build = db.execute(
            "SELECT id FROM builds WHERE id = ?",
            (build_id,)
        ).fetchone()

        if build is None:
            return jsonify({
                "error": "Build not found."
            }), 404

        cursor = db.execute(
            """
            INSERT INTO components
            (build_id, name, version, license)
            VALUES (?, ?, ?, ?)
            """,
            (build_id, name, version, license_name)
        )

        db.commit()

        return jsonify({
            "component_id": cursor.lastrowid,
            "message": "Component added successfully"
        }), 201

    @app.route("/api/components", methods=["GET"])
    def get_components():

        db = get_db()

        components = db.execute(
            "SELECT * FROM components ORDER BY id"
        ).fetchall()

        return jsonify([
            dict(component) for component in components
        ])

    # 8. Vulnerability APIs
    @app.route("/api/vulnerabilities", methods=["POST"])
    def add_vulnerability():

        data = request.get_json(silent=True) or {}

        component_id = data.get("component_id")
        cve = data.get("cve")
        severity = data.get("severity")
        description = data.get("description", "")

        if not component_id or not severity:
            return jsonify({
                "error": "component_id and severity are required."
            }), 400

        db = get_db()

        component = db.execute(
            "SELECT id FROM components WHERE id = ?",
            (component_id,)
        ).fetchone()

        if component is None:
            return jsonify({
                "error": "Component not found."
            }), 404

        cursor = db.execute(
            """
            INSERT INTO vulnerabilities
            (component_id, cve, severity, description)
            VALUES (?, ?, ?, ?)
            """,
            (component_id, cve, severity, description)
        )

        db.commit()

        return jsonify({
            "vulnerability_id": cursor.lastrowid,
            "message": "Vulnerability added successfully"
        }), 201

    @app.route("/api/vulnerabilities", methods=["GET"])
    def get_vulnerabilities():

        db = get_db()

        vulnerabilities = db.execute(
            "SELECT * FROM vulnerabilities ORDER BY id"
        ).fetchall()

        return jsonify([
            dict(vulnerability)
            for vulnerability in vulnerabilities
        ])

    # 9. Security exception API
    @app.route("/api/exceptions", methods=["POST"])
    def add_exception():

        data = request.get_json(silent=True) or {}

        cve = data.get("cve")
        component_name = data.get("component_name")
        reason = data.get("reason")
        approved_by = data.get("approved_by")
        expires_at = data.get("expires_at")

        if not all([
            cve,
            component_name,
            reason,
            approved_by,
            expires_at
        ]):
            return jsonify({
                "error": "All exception fields are required."
            }), 400

        db = get_db()

        cursor = db.execute(
            """
            INSERT INTO exceptions
            (cve, component_name, reason, approved_by, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                cve,
                component_name,
                reason,
                approved_by,
                expires_at
            )
        )

        db.commit()

        return jsonify({
            "exception_id": cursor.lastrowid,
            "message": "Security exception added successfully"
        }), 201

    # 10. Affected services API
    @app.route(
        "/api/affected-services/<package_name>",
        methods=["GET"]
    )
    def affected_services(package_name):

        db = get_db()

        services = db.execute(
            """
            SELECT DISTINCT
                a.id AS application_id,
                a.name AS application_name,
                b.id AS build_id,
                c.name AS component_name,
                c.version AS component_version
            FROM components c
            JOIN builds b ON c.build_id = b.id
            JOIN applications a ON b.application_id = a.id
            WHERE LOWER(c.name) = LOWER(?)
            """,
            (package_name,)
        ).fetchall()

        # FIX 2: Return an object with count and services.
        return jsonify({
            "count": len(services),
            "services": [
                dict(service) for service in services
            ]
        }), 200

    # 11. Build security evaluation API
    @app.route(
        "/api/builds/<int:build_id>/evaluate",
        methods=["POST"]
    )
    def evaluate_build_api(build_id):

        db = get_db()

        data = request.get_json(silent=True) or {}

        signature_valid = data.get("signature_valid")
        artifact_intact = data.get("artifact_intact")

        if not isinstance(signature_valid, bool):
            return jsonify({
                "error": "signature_valid must be true or false."
            }), 400

        if not isinstance(artifact_intact, bool):
            return jsonify({
                "error": "artifact_intact must be true or false."
            }), 400

        build = db.execute(
            "SELECT * FROM builds WHERE id = ?",
            (build_id,)
        ).fetchone()

        if build is None:
            return jsonify({
                "error": "Build not found."
            }), 404

        vulnerability_rows = db.execute(
            """
            SELECT
                v.cve,
                v.severity,
                c.name AS component_name
            FROM vulnerabilities v
            JOIN components c
                ON v.component_id = c.id
            WHERE c.build_id = ?
            """,
            (build_id,)
        ).fetchall()

        vulnerabilities = [
            dict(row) for row in vulnerability_rows
        ]

        exception_rows = db.execute(
            """
            SELECT cve, component_name, status, expires_at
            FROM exceptions
            """
        ).fetchall()

        exceptions = [
            dict(row) for row in exception_rows
        ]

        result = evaluate_build(
            signature_valid=signature_valid,
            artifact_intact=artifact_intact,
            vulnerabilities=vulnerabilities,
            exceptions=exceptions
        )

        db.execute(
            """
            UPDATE builds
            SET status = ?,
                scan_status = ?,
                signature_status = ?,
                decision_reason = ?
            WHERE id = ?
            """,
            (
                result["decision"],
                "COMPLETED",
                "VALID" if signature_valid else "INVALID",
                "; ".join(result["reasons"]),
                build_id
            )
        )

        db.commit()

        return jsonify({
            "build_id": build_id,
            "artifact_name": build["artifact_name"],
            "decision": result["decision"],
            "reasons": result["reasons"]
        }), 200

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)

import json
import sqlite3

from pathlib import Path

from flask import Flask, jsonify, render_template, request

from config import DATABASE_PATH, SECRET_KEY, DEBUG, BASE_DIR
from database.database import get_db, close_db, init_db
from pipeline.policy_engine import evaluate_build
from pipeline.security_scanner import run_security_scan
from pipeline.artifact_verifier import calculate_sha256, verify_artifact_integrity
from pipeline.artifact_verifier import (
    calculate_sha256,
    verify_artifact_integrity
)
from pipeline.signature_verifier import verify_artifact_signature
def resolve_source_path(raw_path):
    """
    Resolve and validate a source directory.

    Scanning is restricted to directories inside the
    parent directory of the project.
    """

    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("A valid source_path is required.")

    allowed_root = BASE_DIR.parent.resolve()

    source_path = Path(raw_path)

    if not source_path.is_absolute():
        source_path = BASE_DIR / source_path

    source_path = source_path.resolve()

    if not source_path.exists():
        raise ValueError("Source directory does not exist.")

    if not source_path.is_dir():
        raise ValueError("Source path must be a directory.")

    if not source_path.is_relative_to(allowed_root):
        raise ValueError(
            "Source directory must be inside the configured workspace."
        )

    return source_path


def resolve_artifact_path(raw_path):
    """
    Resolve and validate a release artifact file.

    Artifacts must exist as files inside the
    parent directory of the project.
    """

    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("A valid artifact_path is required.")

    allowed_root = BASE_DIR.parent.resolve()

    artifact_path = Path(raw_path)

    if not artifact_path.is_absolute():
        artifact_path = BASE_DIR / artifact_path

    artifact_path = artifact_path.resolve()

    if not artifact_path.exists():
        raise ValueError("Artifact file does not exist.")

    if not artifact_path.is_file():
        raise ValueError("Artifact path must point to a file.")

    if not artifact_path.is_relative_to(allowed_root):
        raise ValueError(
            "Artifact file must be inside the configured workspace."
        )

    return artifact_path
def resolve_signature_bundle_path(raw_path):
    """
    Resolve and validate a Cosign signature bundle.

    Signature bundles must exist as files inside
    the parent directory of the project.
    """

    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError(
            "A valid signature_bundle_path is required."
        )

    allowed_root = BASE_DIR.parent.resolve()

    bundle_path = Path(raw_path)

    if not bundle_path.is_absolute():
        bundle_path = BASE_DIR / bundle_path

    bundle_path = bundle_path.resolve()

    if not bundle_path.exists():
        raise ValueError("Signature bundle file does not exist.")

    if not bundle_path.is_file():
        raise ValueError(
            "Signature bundle path must point to a file."
        )

    if not bundle_path.is_relative_to(allowed_root):
        raise ValueError(
            "Signature bundle must be inside the configured workspace."
        )

    return bundle_path
def extract_license(component):
    """Extract a readable license from a Syft component."""

    licenses = component.get("licenses", [])

    for item in licenses:

        license_data = item.get("license", {})

        license_name = (
            license_data.get("name")
            or license_data.get("id")
            or item.get("expression")
        )

        if license_name:
            return license_name

    return None


def create_app(test_config=None):

    app = Flask(__name__)

    # 1. Application configuration
    app.config.from_mapping(
        DATABASE_PATH=str(DATABASE_PATH),
        SECRET_KEY=SECRET_KEY,
        DEBUG=DEBUG
    )

    if test_config is not None:
        app.config.update(test_config)

    # 2. Database initialization
    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()

    # 3. Home page
    @app.route("/")
    def home():
        return render_template("index.html")

    # 4. Health check
    @app.route("/health")
    def health_check():

        return jsonify({
            "application": "Trusted Build Pipeline",
            "status": "healthy"
        })

    # 5. Application APIs
    @app.route("/api/applications", methods=["POST"])
    def add_application():

        data = request.get_json(silent=True) or {}

        name = data.get("name")
        description = data.get("description", "")

        if not name:
            return jsonify({
                "error": "Application name is required."
            }), 400

        db = get_db()

        try:

            cursor = db.execute(
                """
                INSERT INTO applications (name, description)
                VALUES (?, ?)
                """,
                (name, description)
            )

            db.commit()

            return jsonify({
                "application_id": cursor.lastrowid,
                "message": "Application added successfully"
            }), 201

        except sqlite3.IntegrityError:

            return jsonify({
                "error": "Application already exists."
            }), 409

    @app.route("/api/applications", methods=["GET"])
    def get_applications():

        db = get_db()

        applications = db.execute(
            "SELECT * FROM applications ORDER BY id"
        ).fetchall()

        return jsonify([
            dict(application) for application in applications
        ])

    # 6. Build APIs
    @app.route("/api/builds", methods=["POST"])
    def create_build():

        data = request.get_json(silent=True) or {}

        application_id = data.get("application_id")
        artifact_name = data.get("artifact_name")
        source_path = data.get("source_path")

        if not application_id or not artifact_name:
            return jsonify({
                "error": "application_id and artifact_name are required."
            }), 400

        # Validate source path only when supplied.
        if source_path is not None:

            try:
                source_path = str(resolve_source_path(source_path))

            except ValueError as exc:

                return jsonify({
                    "error": str(exc)
                }), 400

        db = get_db()

        application = db.execute(
            "SELECT id FROM applications WHERE id = ?",
            (application_id,)
        ).fetchone()

        if application is None:

            return jsonify({
                "error": "Application not found."
            }), 404

        cursor = db.execute(
            """
            INSERT INTO builds
            (application_id, artifact_name, source_path)
            VALUES (?, ?, ?)
            """,
            (application_id, artifact_name, source_path)
        )

        db.commit()

        return jsonify({
            "build_id": cursor.lastrowid,
            "status": "PENDING",
            "message": "Build created successfully"
        }), 201

    @app.route("/api/builds", methods=["GET"])
    def get_builds():

        db = get_db()

        builds = db.execute(
            "SELECT * FROM builds ORDER BY id DESC"
        ).fetchall()

        return jsonify([
            dict(build) for build in builds
        ])

    # 7. Actual automated security scanning API
    @app.route(
        "/api/builds/<int:build_id>/scan",
        methods=["POST"]
    )
    def scan_build(build_id):

        db = get_db()

        build = db.execute(
            "SELECT * FROM builds WHERE id = ?",
            (build_id,)
        ).fetchone()

        if build is None:

            return jsonify({
                "error": "Build not found."
            }), 404

        data = request.get_json(silent=True) or {}

        # Use the saved source path unless a new one is supplied.
        raw_source_path = data.get(
            "source_path",
            build["source_path"]
        )

        try:

            source_path = resolve_source_path(raw_source_path)

        except ValueError as exc:

            return jsonify({
                "error": str(exc)
            }), 400

        output_dir = (
            BASE_DIR / "sbom" / "builds" / str(build_id)
        )

        # Mark the build as scanning.
        db.execute(
            """
            UPDATE builds
            SET scan_status = 'RUNNING',
                scan_error = NULL,
                status = 'PENDING'
            WHERE id = ?
            """,
            (build_id,)
        )

        db.commit()

        try:

            # Run Syft and Grype.
            scan_result = run_security_scan(
                str(source_path),
                str(output_dir)
            )

            sbom_result = scan_result["sbom"]
            grype_result = scan_result["scan"]

            # Read the generated CycloneDX SBOM.
            with open(
                sbom_result["sbom_path"],
                "r",
                encoding="utf-8"
            ) as file:

                sbom_data = json.load(file)

            components = sbom_data.get("components", [])
            vulnerabilities = grype_result["vulnerabilities"]

            # Remove old scan results only after a successful scan.
            db.execute(
                """
                DELETE FROM components
                WHERE build_id = ?
                """,
                (build_id,)
            )

            # Store all components discovered by Syft.
            component_lookup = {}

            for component in components:

                name = component.get("name", "Unknown")
                version = component.get("version", "Unknown")
                purl = component.get("purl")
                component_type = component.get("type")

                locations = component.get("locations", [])

                license_name = extract_license(component)

                cursor = db.execute(
                    """
                    INSERT INTO components
                    (
                        build_id,
                        name,
                        version,
                        license,
                        purl,
                        component_type,
                        locations_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        build_id,
                        name,
                        version,
                        license_name,
                        purl,
                        component_type,
                        json.dumps(locations)
                    )
                )

                component_lookup.setdefault(
                    (name.lower(), version),
                    cursor.lastrowid
                )

            # Store actual Grype vulnerability findings.
            for vulnerability in vulnerabilities:

                component_key = (
                    vulnerability["component_name"].lower(),
                    vulnerability["version"]
                )

                component_id = component_lookup.get(component_key)

                # Skip a finding if its component cannot be matched.
                if component_id is None:
                    continue

                db.execute(
                    """
                    INSERT INTO vulnerabilities
                    (
                        component_id,
                        cve,
                        severity,
                        description,
                        fixed_versions_json,
                        locations_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        component_id,
                        vulnerability["cve"],
                        vulnerability["severity"],
                        vulnerability.get("description", ""),
                        json.dumps(
                            vulnerability.get("fixed_versions", [])
                        ),
                        json.dumps(
                            vulnerability.get("locations", [])
                        )
                    )
                )

            database_info = grype_result["database"]

            db.execute(
                """
                UPDATE builds
                SET source_path = ?,
                    sbom_path = ?,
                    report_path = ?,
                    scan_status = 'COMPLETED',
                    scanner_database_status = ?,
                    scanner_database_built = ?,
                    scanner_database_age_hours = ?,
                    total_vulnerability_matches = ?,
                    scanned_at = CURRENT_TIMESTAMP,
                    scan_error = NULL,
                    status = 'SCANNED'
                WHERE id = ?
                """,
                (
                    str(source_path),
                    sbom_result["sbom_path"],
                    grype_result["report_path"],
                    database_info["status"],
                    database_info.get("built"),
                    database_info.get("age_hours"),
                    grype_result["total_matches"],
                    build_id
                )
            )

            db.commit()

            return jsonify({
                "build_id": build_id,
                "artifact_name": build["artifact_name"],
                "scan_status": "COMPLETED",
                "sbom": sbom_result,
                "vulnerability_scan": {
                    "total_matches": grype_result["total_matches"],
                    "severity_counts": grype_result["severity_counts"],
                    "database": database_info,
                    "report_path": grype_result["report_path"]
                },
                "message": "Build security scan completed successfully."
            }), 200

        except Exception as exc:

            db.rollback()

            # Fail closed: a failed scan cannot be treated as clean.
            db.execute(
                """
                UPDATE builds
                SET scan_status = 'FAILED',
                    status = 'BLOCK',
                    scan_error = ?,
                    decision_reason = ?
                WHERE id = ?
                """,
                (
                    str(exc),
                    "Security scan failed. Build blocked.",
                    build_id
                )
            )

            db.commit()

            return jsonify({
                "build_id": build_id,
                "scan_status": "FAILED",
                "decision": "BLOCK",
                "error": str(exc),
                "message": "Build blocked because security scanning failed."
            }), 500
        # 7. Register release artifact and calculate its SHA-256 hash
    @app.route(
        "/api/builds/<int:build_id>/artifact",
        methods=["POST"]
    )
    def register_artifact(build_id):

        db = get_db()

        # 1. Check whether the build exists
        build = db.execute(
            "SELECT * FROM builds WHERE id = ?",
            (build_id,)
        ).fetchone()

        if build is None:
            return jsonify({
                "error": "Build not found."
            }), 404

        # 2. Read artifact path from the request
        data = request.get_json(silent=True) or {}

        artifact_path = data.get("artifact_path")
        signature_bundle_path = data.get(
            "signature_bundle_path"
        )

        # 3. Validate the artifact file path
        try:
            artifact_path = resolve_artifact_path(
                artifact_path
            )
        except ValueError as exc:
            return jsonify({
                "error": str(exc)
            }), 400
        # 3.1 Validate the optional Cosign signature bundle
        if signature_bundle_path:

            try:
                signature_bundle_path = resolve_signature_bundle_path(
                    signature_bundle_path
                )

            except ValueError as exc:
                return jsonify({
                    "error": str(exc)
                }), 400
        # 4. Calculate SHA-256 hash on the server
        try:
            artifact_hash = calculate_sha256(
                artifact_path
            )
        except (OSError, ValueError) as exc:
            return jsonify({
                "error": f"Artifact hashing failed: {exc}"
            }), 400

        # 5. Store artifact and signature bundle details
        db.execute(
            """
            UPDATE builds
            SET artifact_path = ?,
                artifact_sha256 = ?,
                signature_bundle_path = ?,
                verification_status = 'NOT_VERIFIED',
                verified_at = NULL
            WHERE id = ?
            """,
            (
                str(artifact_path),
                artifact_hash,
                (
                    str(signature_bundle_path)
                    if signature_bundle_path
                    else None
                ),
                build_id
            )
        )
        db.commit()

        return jsonify({
            "build_id": build_id,
            "artifact_path": str(artifact_path),
            "artifact_sha256": artifact_hash,
            "signature_bundle_path": (
                str(signature_bundle_path)
                if signature_bundle_path
                else None
            ),
            "verification_status": "NOT_VERIFIED",
            "message": "Artifact registered successfully."
        }), 201
    # 8. Verify registered artifact integrity
    @app.route(
        "/api/builds/<int:build_id>/verify-artifact",
        methods=["POST"]
    )
    def verify_artifact_api(build_id):

        db = get_db()

        # 1. Retrieve build information
        build = db.execute(
            "SELECT * FROM builds WHERE id = ?",
            (build_id,)
        ).fetchone()

        if build is None:
            return jsonify({
                "error": "Build not found."
            }), 404

        # 2. Check whether an artifact is registered
        artifact_path = build["artifact_path"]
        expected_sha256 = build["artifact_sha256"]

        if not artifact_path or not expected_sha256:
            return jsonify({
                "error": "No registered artifact found for this build."
            }), 409

        # 3. Recalculate and verify artifact integrity
        try:
            result = verify_artifact_integrity(
                artifact_path,
                expected_sha256
            )

        except (OSError, ValueError) as exc:
            return jsonify({
                "error": f"Artifact verification failed: {exc}"
            }), 400

        # 4. Record verification result
        db.execute(
            """
            UPDATE builds
            SET verification_status = ?,
                verified_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (
                result["verification_status"],
                build_id
            )
        )

        db.commit()

        # 5. Return verification details
        return jsonify({
            "build_id": build_id,
            "artifact_path": str(artifact_path),
            "expected_sha256": result["expected_sha256"],
            "actual_sha256": result["actual_sha256"],
            "artifact_intact": result["artifact_intact"],
            "verification_status": result["verification_status"],
            "message": (
                "Artifact integrity verified successfully."
                if result["artifact_intact"]
                else "Artifact integrity verification failed."
            )
        }), 200
    # 8. Component APIs
    @app.route("/api/components", methods=["POST"])
    def add_component():

        data = request.get_json(silent=True) or {}

        build_id = data.get("build_id")
        name = data.get("name")
        version = data.get("version")
        license_name = data.get("license")

        if not build_id or not name or not version:

            return jsonify({
                "error": "build_id, name and version are required."
            }), 400

        db = get_db()

        build = db.execute(
            "SELECT id FROM builds WHERE id = ?",
            (build_id,)
        ).fetchone()

        if build is None:

            return jsonify({
                "error": "Build not found."
            }), 404

        cursor = db.execute(
            """
            INSERT INTO components
            (build_id, name, version, license)
            VALUES (?, ?, ?, ?)
            """,
            (build_id, name, version, license_name)
        )

        db.commit()

        return jsonify({
            "component_id": cursor.lastrowid,
            "message": "Component added successfully"
        }), 201

    @app.route("/api/components", methods=["GET"])
    def get_components():

        db = get_db()

        components = db.execute(
            "SELECT * FROM components ORDER BY id"
        ).fetchall()

        return jsonify([
            dict(component) for component in components
        ])

    # 9. Vulnerability APIs
    @app.route("/api/vulnerabilities", methods=["POST"])
    def add_vulnerability():

        data = request.get_json(silent=True) or {}

        component_id = data.get("component_id")
        cve = data.get("cve")
        severity = data.get("severity")
        description = data.get("description", "")

        if not component_id or not severity:

            return jsonify({
                "error": "component_id and severity are required."
            }), 400

        db = get_db()

        component = db.execute(
            "SELECT id FROM components WHERE id = ?",
            (component_id,)
        ).fetchone()

        if component is None:

            return jsonify({
                "error": "Component not found."
            }), 404

        cursor = db.execute(
            """
            INSERT INTO vulnerabilities
            (component_id, cve, severity, description)
            VALUES (?, ?, ?, ?)
            """,
            (component_id, cve, severity, description)
        )

        db.commit()

        return jsonify({
            "vulnerability_id": cursor.lastrowid,
            "message": "Vulnerability added successfully"
        }), 201

    @app.route("/api/vulnerabilities", methods=["GET"])
    def get_vulnerabilities():

        db = get_db()

        vulnerabilities = db.execute(
            "SELECT * FROM vulnerabilities ORDER BY id"
        ).fetchall()

        return jsonify([
            dict(vulnerability)
            for vulnerability in vulnerabilities
        ])

    # 10. Security exception API
    @app.route("/api/exceptions", methods=["POST"])
    def add_exception():

        data = request.get_json(silent=True) or {}

        cve = data.get("cve")
        component_name = data.get("component_name")
        reason = data.get("reason")
        approved_by = data.get("approved_by")
        expires_at = data.get("expires_at")

        if not all([
            cve,
            component_name,
            reason,
            approved_by,
            expires_at
        ]):

            return jsonify({
                "error": "All exception fields are required."
            }), 400

        db = get_db()

        cursor = db.execute(
            """
            INSERT INTO exceptions
            (cve, component_name, reason, approved_by, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                cve,
                component_name,
                reason,
                approved_by,
                expires_at
            )
        )

        db.commit()

        return jsonify({
            "exception_id": cursor.lastrowid,
            "message": "Security exception added successfully"
        }), 201

    # 11. Affected services API
    @app.route(
        "/api/affected-services/<package_name>",
        methods=["GET"]
    )
    def affected_services(package_name):

        db = get_db()

        services = db.execute(
            """
            SELECT DISTINCT
                a.id AS application_id,
                a.name AS application_name,
                b.id AS build_id,
                c.name AS component_name,
                c.version AS component_version
            FROM components c
            JOIN builds b ON c.build_id = b.id
            JOIN applications a ON b.application_id = a.id
            WHERE LOWER(c.name) = LOWER(?)
            """,
            (package_name,)
        ).fetchall()

        return jsonify({
            "count": len(services),
            "services": [
                dict(service) for service in services
            ]
        }), 200

    # 12. Build security evaluation API
    @app.route(
        "/api/builds/<int:build_id>/evaluate",
        methods=["POST"]
    )

    def evaluate_build_api(build_id):

        db = get_db()

        # 1. Retrieve build information
        build = db.execute(
            "SELECT * FROM builds WHERE id = ?",
            (build_id,)
        ).fetchone()

        if build is None:
            return jsonify({
                "error": "Build not found."
            }), 404

        # 2. A successful security scan is mandatory
        if build["scan_status"] != "COMPLETED":

            return jsonify({
                "build_id": build_id,
                "decision": "BLOCK",
                "reasons": [
                    "A successful security scan is required before evaluation."
                ]
            }), 409

        # 3. Verify artifact integrity using the server
        artifact_path = build["artifact_path"]
        expected_sha256 = build["artifact_sha256"]

        artifact_intact = False

        integrity_result = {
            "artifact_intact": False,
            "expected_sha256": expected_sha256,
            "actual_sha256": None,
            "verification_status": "FAILED",
            "message": "No registered artifact found."
        }

        if artifact_path and expected_sha256:

            try:
                validated_artifact_path = resolve_artifact_path(
                    artifact_path
                )

                integrity_result = verify_artifact_integrity(
                    validated_artifact_path,
                    expected_sha256
                )

                artifact_intact = integrity_result[
                    "artifact_intact"
                ]

                integrity_result["message"] = (
                    "Artifact integrity verified successfully."
                    if artifact_intact
                    else "Artifact integrity verification failed."
                )

            except (OSError, ValueError) as exc:

                integrity_result["message"] = (
                    f"Artifact integrity verification failed: {exc}"
                )

        # 4. Verify the Cosign digital signature
        signature_valid = False

        signature_result = {
            "signature_valid": False,
            "verification_status": "FAILED",
            "message": "No signature bundle is registered."
        }

        signature_bundle_path = build["signature_bundle_path"]

        if signature_bundle_path:

            try:
                validated_bundle_path = (
                    resolve_signature_bundle_path(
                        signature_bundle_path
                    )
                )

                validated_artifact_path = resolve_artifact_path(
                    artifact_path
                )

                signature_result = verify_artifact_signature(
                    validated_artifact_path,
                    validated_bundle_path
                )

                signature_valid = signature_result[
                    "signature_valid"
                ]

            except (OSError, ValueError) as exc:

                signature_result = {
                    "signature_valid": False,
                    "verification_status": "FAILED",
                    "message": (
                        f"Signature verification failed: {exc}"
                    )
                }

        # 5. Retrieve vulnerability findings
        vulnerability_rows = db.execute(
            """
            SELECT
                v.cve,
                v.severity,
                c.name AS component_name
            FROM vulnerabilities v
            JOIN components c
                ON v.component_id = c.id
            WHERE c.build_id = ?
            """,
            (build_id,)
        ).fetchall()

        vulnerabilities = [
            dict(row) for row in vulnerability_rows
        ]

        # 6. Retrieve security exceptions
        exception_rows = db.execute(
            """
            SELECT cve, component_name, status, expires_at
            FROM exceptions
            """
        ).fetchall()

        exceptions = [
            dict(row) for row in exception_rows
        ]

        # 7. Evaluate using server-verified results
        result = evaluate_build(
            signature_valid=signature_valid,
            artifact_intact=artifact_intact,
            vulnerabilities=vulnerabilities,
            exceptions=exceptions
        )

        # 8. Save evaluation and verification results
        db.execute(
            """
            UPDATE builds
            SET status = ?,
                signature_status = ?,
                verification_status = ?,
                verified_at = CURRENT_TIMESTAMP,
                decision_reason = ?
            WHERE id = ?
            """,
            (
                result["decision"],
                "VALID" if signature_valid else "INVALID",
                integrity_result["verification_status"],
                "; ".join(result["reasons"]),
                build_id
            )
        )

        db.commit()

        # 9. Return complete evaluation results
        return jsonify({
            "build_id": build_id,
            "artifact_name": build["artifact_name"],
            "decision": result["decision"],
            "reasons": result["reasons"],
            "artifact_integrity": integrity_result,
            "signature_verification": signature_result
        }), 200


        # A failed or incomplete scan must never be allowed.
        if build["scan_status"] != "COMPLETED":

            return jsonify({
                "build_id": build_id,
                "decision": "BLOCK",
                "reasons": [
                    "A successful security scan is required before evaluation."
                ]
            }), 409

        vulnerability_rows = db.execute(
            """
            SELECT
                v.cve,
                v.severity,
                c.name AS component_name
            FROM vulnerabilities v
            JOIN components c
                ON v.component_id = c.id
            WHERE c.build_id = ?
            """,
            (build_id,)
        ).fetchall()

        vulnerabilities = [
            dict(row) for row in vulnerability_rows
        ]

        exception_rows = db.execute(
            """
            SELECT cve, component_name, status, expires_at
            FROM exceptions
            """
        ).fetchall()

        exceptions = [
            dict(row) for row in exception_rows
        ]

        result = evaluate_build(
            signature_valid=signature_valid,
            artifact_intact=artifact_intact,
            vulnerabilities=vulnerabilities,
            exceptions=exceptions
        )

        db.execute(
            """
            UPDATE builds
            SET status = ?,
                signature_status = ?,
                decision_reason = ?
            WHERE id = ?
            """,
            (
                result["decision"],
                "VALID" if signature_valid else "INVALID",
                "; ".join(result["reasons"]),
                build_id
            )
        )

        db.commit()

        return jsonify({
            "build_id": build_id,
            "artifact_name": build["artifact_name"],
            "decision": result["decision"],
            "reasons": result["reasons"]
        }), 200

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=False)

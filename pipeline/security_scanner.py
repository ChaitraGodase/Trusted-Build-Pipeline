
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


# Project policy: vulnerability database must be no older than 7 days.
MAX_DATABASE_AGE_DAYS = 7


def find_security_tools():
    """Locate Syft and Grype executables on the system."""

    syft_path = shutil.which("syft")
    grype_path = shutil.which("grype")

    if not syft_path:
        raise RuntimeError("Syft executable was not found in PATH.")

    if not grype_path:
        raise RuntimeError("Grype executable was not found in PATH.")

    return syft_path, grype_path


def check_grype_database(max_age_days=MAX_DATABASE_AGE_DAYS):
    """
    Check whether Grype's vulnerability database is valid and fresh.

    Possible statuses:
    READY       - Database is valid and sufficiently fresh.
    STALE       - Database is older than the allowed age.
    UNAVAILABLE - Database is missing, invalid, or cannot be checked.
    """

    try:
        _, grype_path = find_security_tools()

        result = subprocess.run(
            [grype_path, "db", "status", "-o", "json"],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode != 0:
            return {
                "status": "UNAVAILABLE",
                "reason": result.stderr.strip()
                or "Grype database status command failed."
            }

        database = json.loads(result.stdout)

        if database.get("valid") is not True:
            return {
                "status": "UNAVAILABLE",
                "reason": "Grype vulnerability database is invalid."
            }

        built_value = database.get("built")

        if not built_value:
            return {
                "status": "UNAVAILABLE",
                "reason": "Database build timestamp is missing."
            }

        built_time = datetime.fromisoformat(
            built_value.replace("Z", "+00:00")
        )

        if built_time.tzinfo is None:
            built_time = built_time.replace(tzinfo=timezone.utc)

        current_time = datetime.now(timezone.utc)

        age_seconds = (
            current_time - built_time.astimezone(timezone.utc)
        ).total_seconds()

        if age_seconds < -300:
            return {
                "status": "UNAVAILABLE",
                "reason": "Database build timestamp is in the future."
            }

        age_hours = max(0, age_seconds / 3600)

        if age_seconds > max_age_days * 24 * 3600:
            return {
                "status": "STALE",
                "reason": (
                    f"Database is older than the allowed "
                    f"{max_age_days}-day limit."
                ),
                "built": built_value,
                "age_hours": round(age_hours, 2),
                "schema_version": database.get("schemaVersion")
            }

        return {
            "status": "READY",
            "reason": "Vulnerability database is valid and fresh.",
            "built": built_value,
            "age_hours": round(age_hours, 2),
            "schema_version": database.get("schemaVersion")
        }


    except json.JSONDecodeError as exc:
        return {
            "status": "UNAVAILABLE",
            "reason": f"Invalid JSON returned by Grype: {exc}"
        }

    except (
        RuntimeError,
        FileNotFoundError,
        subprocess.TimeoutExpired,
        OSError,
        ValueError
    ) as exc:
        return {
            "status": "UNAVAILABLE",
            "reason": str(exc)
        }



def generate_sbom(target_path, output_dir):
    """
    Generate a CycloneDX JSON SBOM using Syft.
    """

    syft_path, _ = find_security_tools()

    target = Path(target_path).resolve()
    output = Path(output_dir).resolve()

    if not target.exists() or not target.is_dir():
        raise ValueError(f"Invalid scan directory: {target}")

    output.mkdir(parents=True, exist_ok=True)

    sbom_path = output / "sbom.cdx.json"

    command = [
        syft_path,
        f"dir:{target}",
        "-o",
        f"cyclonedx-json={sbom_path}"
    ]

    try:
        subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=300,
            check=True
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Syft scan timed out.") from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"Syft failed: {exc.stderr}") from exc

    if not sbom_path.exists():
        raise RuntimeError("Syft did not generate the SBOM file.")

    with sbom_path.open("r", encoding="utf-8") as file:
        sbom_data = json.load(file)

    return {
        "sbom_path": str(sbom_path),
        "component_count": len(sbom_data.get("components", [])),
        "message": "SBOM generated successfully."
    }


def scan_sbom(sbom_path, output_dir):
    """
    Scan a CycloneDX SBOM using Grype.

    Scanning is blocked if the vulnerability database
    is stale or unavailable.
    """

    _, grype_path = find_security_tools()

    # Check database before starting vulnerability scanning.
    database_status = check_grype_database()

    if database_status["status"] != "READY":
        raise RuntimeError(
            "Vulnerability scan blocked: "
            f"{database_status['status']} - "
            f"{database_status['reason']}"
        )

    sbom = Path(sbom_path).resolve()
    output = Path(output_dir).resolve()

    if not sbom.exists() or not sbom.is_file():
        raise ValueError(f"SBOM file not found: {sbom}")

    output.mkdir(parents=True, exist_ok=True)

    report_path = output / "grype-report.json"

    command = [
        grype_path,
        f"sbom:{sbom}",
        "-o",
        "json"
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=600,
            check=True
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Grype scan timed out.") from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"Grype scan failed: {exc.stderr}") from exc

    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Grype returned invalid JSON.") from exc

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    raw_matches = report.get("matches", [])

    vulnerabilities = []

    for match in raw_matches:
        vulnerability = match.get("vulnerability", {})
        artifact = match.get("artifact", {})

        vulnerabilities.append({
            "cve": vulnerability.get("id", "Unknown"),
            "severity": vulnerability.get("severity", "Unknown"),
            "component_name": artifact.get("name", "Unknown"),
            "version": artifact.get("version", "Unknown"),
            "fixed_versions": vulnerability.get(
                "fix", {}
            ).get("versions", []),
            "locations": [
                location.get("path")
                for location in artifact.get("locations", [])
            ]
        })

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Negligible": 0,
        "Unknown": 0
    }

    for vulnerability in vulnerabilities:
        severity = vulnerability["severity"].capitalize()

        if severity not in severity_counts:
            severity = "Unknown"

        severity_counts[severity] += 1

    return {
        "report_path": str(report_path),
        "total_matches": len(vulnerabilities),
        "severity_counts": severity_counts,
        "vulnerabilities": vulnerabilities,
        "database": database_status,
        "message": "Vulnerability scan completed successfully."
    }


def run_security_scan(target_path, output_dir):
    """
    Run the complete security scanning process:
    1. Generate SBOM.
    2. Validate Grype database.
    3. Scan SBOM with Grype.
    """

    sbom_result = generate_sbom(target_path, output_dir)

    scan_result = scan_sbom(
        sbom_result["sbom_path"],
        output_dir
    )

    return {
        "sbom": sbom_result,
        "scan": scan_result
    }

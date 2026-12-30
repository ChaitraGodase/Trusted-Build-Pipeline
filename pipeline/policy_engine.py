
from datetime import datetime, timezone


def parse_expiry_date(expiry_date):
    parsed_date = datetime.fromisoformat(
        expiry_date.replace("Z", "+00:00")
    )

    if parsed_date.tzinfo is None:
        parsed_date = parsed_date.replace(
            tzinfo=timezone.utc
        )

    return parsed_date


def evaluate_build(
    signature_valid,
    artifact_intact,
    vulnerabilities=None,
    exceptions=None
):
    vulnerabilities = vulnerabilities or []
    exceptions = exceptions or []

    reasons = []

    if not signature_valid:
        reasons.append(
            "Build is unsigned or signature verification failed."
        )

    if not artifact_intact:
        reasons.append(
            "Build artifact has been modified."
        )

    current_time = datetime.now(timezone.utc)

    # Track vulnerabilities already evaluated.
    processed_vulnerabilities = set()

    for vulnerability in vulnerabilities:

        cve = vulnerability.get("cve", "Unknown CVE")
        component = vulnerability.get(
            "component_name",
            "Unknown component"
        )
        version = vulnerability.get("version", "Unknown version")

        # Create a unique identity for this vulnerability.
        vulnerability_key = (
            cve,
            component,
            version
        )

        # Skip duplicate findings for the same component/version/CVE.
        if vulnerability_key in processed_vulnerabilities:
            continue

        processed_vulnerabilities.add(vulnerability_key)

        matching_exception = None

        for exception in exceptions:

            if (
                exception.get("cve") == cve
                and exception.get("component_name") == component
                and exception.get("status") == "ACTIVE"
            ):
                matching_exception = exception
                break

        if matching_exception is None:

            reasons.append(
                f"Vulnerable package detected: "
                f"{component} {version} ({cve})."
            )

            continue

        expiry_date = parse_expiry_date(
            matching_exception["expires_at"]
        )

        if current_time >= expiry_date:

            reasons.append(
                f"Security exception expired for "
                f"{component} ({cve})."
            )

    if reasons:
        return {
            "decision": "BLOCK",
            "reasons": reasons
        }

    return {
        "decision": "ALLOW",
        "reasons": [
            "All security policy checks passed."
        ]
    }

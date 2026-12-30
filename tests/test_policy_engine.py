
from pipeline.policy_engine import evaluate_build


def test_unsigned_build_is_blocked():

    result = evaluate_build(
        signature_valid=False,
        artifact_intact=True
    )

    assert result["decision"] == "BLOCK"


def test_modified_artifact_is_blocked():

    result = evaluate_build(
        signature_valid=True,
        artifact_intact=False
    )

    assert result["decision"] == "BLOCK"


def test_vulnerable_package_is_blocked():

    vulnerabilities = [
        {
            "cve": "CVE-2025-1234",
            "component_name": "demo-library",
            "severity": "CRITICAL"
        }
    ]

    result = evaluate_build(
        signature_valid=True,
        artifact_intact=True,
        vulnerabilities=vulnerabilities
    )

    assert result["decision"] == "BLOCK"


def test_expired_exception_is_blocked():

    vulnerabilities = [
        {
            "cve": "CVE-2025-1234",
            "component_name": "demo-library",
            "severity": "CRITICAL"
        }
    ]

    exceptions = [
        {
            "cve": "CVE-2025-1234",
            "component_name": "demo-library",
            "status": "ACTIVE",
            "expires_at": "2020-01-01T00:00:00+00:00"
        }
    ]

    result = evaluate_build(
        signature_valid=True,
        artifact_intact=True,
        vulnerabilities=vulnerabilities,
        exceptions=exceptions
    )

    assert result["decision"] == "BLOCK"
    assert any(
        "exception expired" in reason.lower()
        for reason in result["reasons"]
    )


def test_valid_active_exception_allows_build():

    vulnerabilities = [
        {
            "cve": "CVE-2025-1234",
            "component_name": "demo-library",
            "severity": "CRITICAL"
        }
    ]

    exceptions = [
        {
            "cve": "CVE-2025-1234",
            "component_name": "demo-library",
            "status": "ACTIVE",
            "expires_at": "2099-12-31T23:59:59+00:00"
        }
    ]

    result = evaluate_build(
        signature_valid=True,
        artifact_intact=True,
        vulnerabilities=vulnerabilities,
        exceptions=exceptions
    )

    assert result["decision"] == "ALLOW"


def test_secure_build_is_allowed():

    result = evaluate_build(
        signature_valid=True,
        artifact_intact=True
    )

    assert result["decision"] == "ALLOW"

def test_duplicate_vulnerability_findings_generate_one_reason():

    vulnerabilities = [
        {
            "cve": "CVE-2026-107784",
            "component_name": "Python",
            "version": "3.14.11",
            "severity": "MEDIUM"
        },
        {
            "cve": "CVE-2026-107784",
            "component_name": "Python",
            "version": "3.14.11",
            "severity": "MEDIUM"
        }
    ]

    result = evaluate_build(
        signature_valid=True,
        artifact_intact=True,
        vulnerabilities=vulnerabilities
    )

    assert result["decision"] == "BLOCK"

    matching_reasons = [
        reason for reason in result["reasons"]
        if "CVE-2026-107784" in reason
    ]

    assert len(matching_reasons) == 1

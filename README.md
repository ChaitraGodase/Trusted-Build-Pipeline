# Trusted Build Pipeline

A security-focused software supply chain verification system built with Python and Flask. It generates Software Bills of Materials (SBOMs), scans dependencies for known vulnerabilities, verifies artifact integrity using SHA-256, validates digital signatures using Cosign, and evaluates whether a build should be allowed or blocked.

## Project Overview

Modern software applications depend on third-party libraries and packages. Vulnerable dependencies, modified build artifacts, and untrusted software releases can introduce serious security risks.

Trusted Build Pipeline helps address these risks by introducing automated security checks before a software build is trusted.

The system combines dependency analysis, vulnerability scanning, cryptographic integrity verification, digital signature verification, and policy-based decisions.

## Key Features

- **SBOM Generation:** Generates CycloneDX JSON Software Bills of Materials using Syft.
- **Vulnerability Scanning:** Uses Grype to identify known vulnerabilities in software components.
- **Vulnerability Database Validation:** Blocks scanning when the Grype database is unavailable, invalid, or older than seven days.
- **Artifact Integrity Verification:** Calculates SHA-256 hashes and detects modifications to registered artifacts.
- **Digital Signature Verification:** Uses Cosign to verify signed artifacts against a trusted public key and Sigstore bundle.
- **Policy-Based Evaluation:** Evaluates security conditions and returns ALLOW or BLOCK.
- **Exception Management:** Supports time-limited vulnerability exceptions.
- **REST API:** Provides endpoints for managing applications, builds, components, vulnerabilities, and security exceptions.
- **Web Interface:** Provides a Flask-rendered interface.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Web application and REST APIs |
| SQLite | Local database |
| Syft | SBOM generation |
| Grype | Vulnerability scanning |
| Cosign | Digital signature verification |
| SHA-256 | Artifact integrity checking |
| CycloneDX | SBOM format |
| Pytest | Automated testing |

## Architecture

The security evaluation follows this general workflow:

1. Register an application and create a build.
2. Generate an SBOM using Syft.
3. Scan the SBOM using Grype.
4. Register the build artifact and its signature bundle.
5. Calculate and store the artifact's SHA-256 hash.
6. Verify artifact integrity.
7. Verify the Cosign digital signature.
8. Evaluate vulnerabilities and applicable exceptions.
9. Return the final ALLOW or BLOCK decision.

## Project Structure

```text
Trusted Build Pipeline/
│
├── app.py
├── config.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── database/
│   └── database.py
│
├── keys/
│   └── cosign.pub
│
├── pipeline/
│   ├── artifact_verifier.py
│   ├── policy_engine.py
│   ├── security_scanner.py
│   └── signature_verifier.py
│
├── sbom/
│   ├── builds/
│   └── cosign_test/
│
├── templates/
│   └── index.html
│
├── tests/
│   ├── test_api.py
│   ├── test_artifact_verifier.py
│   ├── test_policy_engine.py
│   └── test_security_scanner.py
│
└── tools/
    └── cosign.exe
```

Private signing keys and local databases are intentionally excluded from version control.

## Prerequisites

- Windows 10/11
- Python 3.12 or compatible Python version
- Syft
- Grype
- Cosign

The project uses a local Cosign executable at `tools/cosign.exe`.

Ensure Syft and Grype are available through your system PATH.

## Installation and Setup

### 1. Clone the repository

```powershell
git clone YOUR_GITHUB_REPOSITORY_URL
cd "Trusted Build Pipeline"
```

Replace the repository URL with your actual GitHub repository URL.

### 2. Create a virtual environment

```powershell
python -m venv .venv
```

### 3. Activate the environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install Python dependencies

```powershell
python -m pip install -r requirements.txt
```

### 5. Verify external tools

```powershell
syft version
grype version
.\tools\cosign.exe version
```

The application also requires a configured Cosign public key at:

```text
keys/cosign.pub
```

The corresponding private signing key must be managed securely by the artifact signing process. Never commit it to GitHub.

## Running the Application

From the project root, activate the virtual environment and run:

```powershell
python app.py
```

Open the application in your browser at:

```text
http://127.0.0.1:5000/
```

Health check:

```text
http://127.0.0.1:5000/health
```

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Application health check |
| POST | `/api/applications` | Register an application |
| GET | `/api/applications` | Retrieve applications |
| POST | `/api/builds` | Create a build |
| GET | `/api/builds` | Retrieve builds |
| POST | `/api/builds/{id}/scan` | Run security scanning |
| POST | `/api/builds/{id}/artifact` | Register an artifact |
| POST | `/api/builds/{id}/verify-artifact` | Verify artifact integrity |
| POST | `/api/components` | Register a component |
| GET | `/api/components` | Retrieve components |
| POST | `/api/vulnerabilities` | Register a vulnerability |
| GET | `/api/vulnerabilities` | Retrieve vulnerabilities |
| POST | `/api/exceptions` | Register a security exception |
| GET | `/api/affected-services/{package_name}` | Find affected services |
| POST | `/api/builds/{id}/evaluate` | Perform final security evaluation |

`{id}` represents the build ID.

## Security Verification

### 1. SBOM Generation with Syft

Syft scans a target directory and generates a CycloneDX JSON SBOM.

The generated report is:

```text
sbom.cdx.json
```

### 2. Vulnerability Scanning with Grype

Grype analyzes the generated SBOM and identifies known vulnerabilities.

The report is:

```text
grype-report.json
```

The application checks the vulnerability database before scanning. A database older than seven days causes the scan to be blocked.

### 3. Artifact Integrity Verification

The system calculates the SHA-256 hash of the registered artifact.

It compares the actual hash against the trusted hash stored during artifact registration.

If the artifact changes, the hashes no longer match and integrity verification fails.

### 4. Digital Signature Verification with Cosign

Cosign verifies the artifact signature using:

- The registered artifact.
- The Sigstore signature bundle.
- The trusted Cosign public key.

The private key is not needed for verification.

### 5. Policy Evaluation

The policy engine evaluates:

- Digital signature validity.
- Artifact integrity.
- Vulnerability findings.
- Security exception validity and expiry.

The final result is:

- **ALLOW:** Required security conditions are satisfied.
- **BLOCK:** One or more security conditions fail.

## Running Automated Tests

The project includes automated tests for API functionality, artifact verification, policy evaluation, and security scanning.

Run:

```powershell
python -m pytest .\tests -v
```

The current development test suite has passed:

**41 tests passed, 0 failed.**

The test suite includes unit tests and API tests. Real Cosign integration and artifact-tampering checks were also performed separately.

## Demonstrated Security Validation

A real Cosign integration test was performed.

- An original signed artifact passed SHA-256 verification.
- Its Cosign signature was successfully verified.
- The policy engine returned `ALLOW`.
- A copy of the artifact was subsequently modified.
- SHA-256 verification failed.
- Cosign signature verification failed.
- The policy engine returned `BLOCK`.

This demonstrated that the system detects post-signing artifact modification.

## Security Considerations and Limitations

This project is a local security-focused prototype and is not yet a production-hardened build platform.

Before production deployment, additional work would be required:

- Secure private-key storage and signing-key rotation.
- User authentication and role-based access control.
- Production secret management.
- HTTPS and deployment hardening.
- Audit logging and monitoring.
- Database backup and recovery.
- Stronger isolation of scanning processes.
- Automated CI/CD integration.

The development configuration must not be used unchanged in production.

## Future Enhancements

- CI/CD pipeline integration.
- Automated build provenance verification.
- Role-based access control.
- Enhanced security audit dashboard.
- Automated vulnerability remediation suggestions.
- Production-grade key management.
- Deployment to a secured server environment.

## Author

Developed as a software supply chain security project using Python, Flask, Syft, Grype, Cosign, and SQLite.
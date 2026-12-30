
import sqlite3

from flask import current_app, g


def get_db():
    """Get a database connection for the current request."""

    if "db" not in g:
        g.db = sqlite3.connect(
            str(current_app.config["DATABASE_PATH"])
        )

        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


def close_db(error=None):
    """Close the database connection."""

    db = g.pop("db", None)

    if db is not None:
        db.close()


def add_missing_columns(db, table_name, columns):
    """
    Add new columns to an existing table without
    deleting or recreating existing data.
    """

    existing_columns = {
        row["name"]
        for row in db.execute(
            f"PRAGMA table_info({table_name})"
        ).fetchall()
    }

    for column_name, column_definition in columns.items():

        if column_name not in existing_columns:
            db.execute(
                f"ALTER TABLE {table_name} "
                f"ADD COLUMN {column_name} {column_definition}"
            )


def init_db():
    """Create tables and safely migrate existing database."""

    db = get_db()

    # 1. Create the original database tables.
    db.executescript("""
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS builds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            application_id INTEGER NOT NULL,
            artifact_name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            scan_status TEXT DEFAULT 'NOT_SCANNED',
            signature_status TEXT DEFAULT 'UNSIGNED',
            decision_reason TEXT,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (application_id)
                REFERENCES applications(id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS components (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            build_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            license TEXT,

            FOREIGN KEY (build_id)
                REFERENCES builds(id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            component_id INTEGER NOT NULL,
            cve TEXT,
            severity TEXT NOT NULL,
            description TEXT,

            FOREIGN KEY (component_id)
                REFERENCES components(id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS exceptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve TEXT NOT NULL,
            component_name TEXT NOT NULL,
            reason TEXT NOT NULL,
            approved_by TEXT NOT NULL,
            expires_at TIMESTAMP NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

        # 2. Extend the builds table.
    add_missing_columns(
        db,
        "builds",
        {
            "source_path": "TEXT",
            "sbom_path": "TEXT",
            "report_path": "TEXT",
            "scan_error": "TEXT",
            "scanned_at": "TIMESTAMP",
            "scanner_database_status": "TEXT",
            "scanner_database_built": "TEXT",
            "scanner_database_age_hours": "REAL",
            "total_vulnerability_matches": "INTEGER DEFAULT 0",

            # Artifact integrity and signature verification.
            "artifact_path": "TEXT",
            "artifact_sha256": "TEXT",
            "signature_bundle_path": "TEXT",
            "verification_status": "TEXT DEFAULT 'NOT_VERIFIED'",
            "verified_at": "TIMESTAMP"
        }
    )

    # 3. Extend the components table.
    add_missing_columns(
        db,
        "components",
        {
            "purl": "TEXT",
            "component_type": "TEXT",
            "locations_json": "TEXT"
        }
    )

    # 4. Extend the vulnerabilities table.
    add_missing_columns(
        db,
        "vulnerabilities",
        {
            "fixed_versions_json": "TEXT",
            "locations_json": "TEXT"
        }
    )

    # 5. Create indexes for frequently searched data.
    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_builds_application
        ON builds(application_id)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_components_build
        ON components(build_id)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_components_name
        ON components(name)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_vulnerabilities_component
        ON vulnerabilities(component_id)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve
        ON vulnerabilities(cve)
    """)

    db.commit()

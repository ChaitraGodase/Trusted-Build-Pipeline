
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DATABASE_PATH = BASE_DIR / "database" / "trusted_pipeline.db"

# Application environment
APP_ENV = os.getenv("APP_ENV", "development").lower()

# Application security configuration
SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    if APP_ENV == "production":
        raise RuntimeError(
            "SECRET_KEY must be configured in production."
        )
    SECRET_KEY = "development-only-secret-key"

# Debugging must be disabled in production
DEBUG = APP_ENV != "production"

# Cosign digital signature configuration
DEFAULT_COSIGN_NAME = (
    "cosign.exe" if os.name == "nt" else "cosign"
)

COSIGN_PATH = Path(
    os.getenv(
        "COSIGN_PATH",
        str(BASE_DIR / "tools" / DEFAULT_COSIGN_NAME)
    )
)

COSIGN_PUBLIC_KEY_PATH = Path(
    os.getenv(
        "COSIGN_PUBLIC_KEY_PATH",
        str(BASE_DIR / "keys" / "cosign.pub")
    )
)
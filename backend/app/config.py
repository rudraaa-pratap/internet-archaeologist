"""Hard server-side limits, safety settings, and database configuration."""

from __future__ import annotations

import os
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BACKEND_DIR / "data" / "archaeologist.db"

# Hard server-side limits (never trust limits sent by the frontend)
MAX_PAGES_CAP = 50
MIN_PAGES = 1
DEFAULT_MAX_PAGES = 20

MAX_DEPTH_CAP = 3
MIN_DEPTH = 0
DEFAULT_MAX_DEPTH = 2

PAGE_TIMEOUT_MS_CAP = 30000
MIN_PAGE_TIMEOUT_MS = 1000
DEFAULT_PAGE_TIMEOUT_MS = 15000

SETTLE_TIME_MS_CAP = 10000
MIN_SETTLE_TIME_MS = 0
DEFAULT_SETTLE_TIME_MS = 1500

SCAN_TOTAL_TIMEOUT_S = 600
MAX_REQUESTS_PER_PAGE = 500
MAX_CONCURRENT_SCANS = 1
RETENTION_DAYS = 7
ALLOWED_SCHEMES = ("http", "https")
SCANNER_USER_AGENT = (
    "InternetArchaeologist/0.1 (+https://github.com/rudraaa-pratap/internet-archaeologist; MVP-scanner)"
)

# Localhost development gate (OFF by default; never enable in production)
FIXTURE_ALLOWED_HOSTS = ("127.0.0.1", "::1", "localhost")
FIXTURE_ALLOWED_PORT = int(os.environ.get("FIXTURE_PORT", "8001"))


def is_dev_allow_localhost() -> bool:
    """Return whether local fixture hosts are allowed for development/testing."""
    raw = os.environ.get("DEV_ALLOW_LOCALHOST", "")
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def get_database_url() -> str:
    """Return the configured SQLite SQLAlchemy URL."""
    return os.environ.get("DATABASE_URL", f"sqlite:///{DEFAULT_DB_PATH}")

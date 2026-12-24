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
MAX_STORED_URL_LENGTH = 2048
DEFAULT_REQUEST_BATCH_SIZE = 50
REQUEST_SIZES_PER_CALL_TIMEOUT_S = 0.15
REQUEST_SIZES_TOTAL_TIMEOUT_S = 1.5
DOMAIN_BUILD_TIMEOUT_S = 5.0
GRAPH_BUILD_TIMEOUT_S = 5.0
INTELLIGENCE_BUILD_TIMEOUT_S = 5.0
PERF_SLOWEST_LIMIT = 10
PERF_LONG_REDIRECT_MIN_HOPS = 2
PERF_LARGE_ASSET_BYTES = 256 * 1024
PERF_HIGH_REQUEST_COUNT_PER_PAGE = 20
SSE_HEARTBEAT_INTERVAL_S = 15.0
MAX_CONCURRENT_SCANS = 1
RETENTION_DAYS = 7
RETENTION_CLEANUP_INTERVAL_S = 3600.0
PER_HOST_DELAY_S = 0.25
ROBOTS_CHECK_TIMEOUT_MS = 5000
ALLOWED_SCHEMES = ("http", "https")
SCANNER_USER_AGENT = (
    "InternetArchaeologist/0.1 (+https://github.com/rudraaa-pratap/internet-archaeologist; MVP-scanner)"
)

# Deployer-declared runtime region label stored with every scan's environment.
# This is not geolocation and is never inferred from network observations.
DEFAULT_SCANNER_REGION = "unspecified"
MAX_SCANNER_REGION_LENGTH = 64


def get_scanner_region() -> str:
    """Return the configured region label, bounded and defaulting to 'unspecified'."""
    raw = os.environ.get("SCANNER_REGION", "")
    region = raw.strip()
    if not region:
        return DEFAULT_SCANNER_REGION
    return region[:MAX_SCANNER_REGION_LENGTH]

# Localhost development gate (OFF by default; never enable in production)
FIXTURE_ALLOWED_HOSTS = ("127.0.0.1", "::1", "localhost")
FIXTURE_ALLOWED_PORT = int(os.environ.get("FIXTURE_PORT", "8001"))

# Public-target scanning gate (OFF by default; requires the Phase 6c Docker
# egress firewall for public deployment — never enable it in tests or README defaults).
ALLOW_PUBLIC_TARGETS = False
PUBLIC_TARGETS_CONFIRM_ENV = "CONFIRM_PUBLIC_TARGET_EGRESS"
PUBLIC_TARGETS_CONFIRM_VALUE = "I_ACCEPT_PUBLIC_EGRESS_RISK"
PUBLIC_TARGETS_SCAN_WARNING = "public targets enabled"


def is_dev_allow_localhost() -> bool:
    """Return whether local fixture hosts are allowed for development/testing."""
    raw = os.environ.get("DEV_ALLOW_LOCALHOST", "")
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def is_public_targets_enabled() -> bool:
    """Return True only when ALLOW_PUBLIC_TARGETS and explicit confirmation env vars are both set.

    The scanner still enforces url_policy and routes all browser traffic through
    the local filtering IP-pinning proxy. For public deployment, run through the
    Phase 6c Docker entrypoint so container-level egress firewall rules are active.
    """
    raw_flag = os.environ.get("ALLOW_PUBLIC_TARGETS", "")
    flag_enabled = raw_flag.strip().lower() in {"1", "true", "yes", "on"}
    if not (ALLOW_PUBLIC_TARGETS or flag_enabled):
        return False
    confirm = os.environ.get(PUBLIC_TARGETS_CONFIRM_ENV, "").strip()
    return confirm == PUBLIC_TARGETS_CONFIRM_VALUE


def is_chromium_container_mode_enabled() -> bool:
    """Return True when running in the Docker image (adds container-safe Chromium flags)."""
    raw = os.environ.get("SCANNER_CHROMIUM_CONTAINER_MODE", "")
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def get_database_url() -> str:
    """Return the configured SQLite SQLAlchemy URL."""
    return os.environ.get("DATABASE_URL", f"sqlite:///{DEFAULT_DB_PATH}")

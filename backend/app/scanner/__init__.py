"""Scanner package for URL safety checks and browser page visits."""

from app.scanner.browser import (
    BrowserSession,
    PageVisitResult,
    is_fixture_url_allowed,
    visit,
)

__all__ = [
    "BrowserSession",
    "PageVisitResult",
    "is_fixture_url_allowed",
    "visit",
]

"""Scanner package for URL safety checks, browser page visits, and BFS crawling."""

from app.scanner.browser import (
    BrowserSession,
    PageVisitResult,
    is_fixture_url_allowed,
    visit,
)
from app.scanner.crawler import CrawlResult, crawl

__all__ = [
    "BrowserSession",
    "CrawlResult",
    "PageVisitResult",
    "crawl",
    "is_fixture_url_allowed",
    "visit",
]

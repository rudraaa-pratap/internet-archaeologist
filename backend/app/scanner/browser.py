"""Headless Chromium browser session and single-page visit helper (Phase 2).

Each scan uses a fresh headless Chromium browser context with:
- no persistent profile
- no stored cookies
- service workers blocked (``service_workers="block"``)
- WebRTC non-proxied UDP disabled
- a fresh ``Page`` per URL (closed in ``finally`` so listeners never carry over)

SAFETY GATE (Pre-Phase 3):
Until ``backend/app/scanner/egress_proxy.py`` exists AND passes all proxy/redirect/DNS-rebinding
verification tests, ``browser.py`` enforces a strict fixture-only gate refusing any request
outside the configured fixture hosts and port.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from playwright.async_api import (
    Browser,
    BrowserContext,
    Error as PlaywrightError,
    Page,
    Playwright,
    Route,
    TimeoutError as PlaywrightTimeoutError,
    async_playwright,
)

from app.analysis.normalize import redact_url, resolve_link
from app.config import (
    ALLOWED_SCHEMES,
    DEFAULT_PAGE_TIMEOUT_MS,
    DEFAULT_SETTLE_TIME_MS,
    FIXTURE_ALLOWED_HOSTS,
    MIN_PAGE_TIMEOUT_MS,
    MIN_SETTLE_TIME_MS,
    PAGE_TIMEOUT_MS_CAP,
    SCANNER_USER_AGENT,
    SETTLE_TIME_MS_CAP,
)
from app.scanner import url_policy

_CHROMIUM_LAUNCH_ARGS = [
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
]


@dataclass(frozen=True)
class PageVisitResult:
    """Structured result of visiting a single URL in a fresh Playwright page.

    ``http_error`` (HTTP status >= 400 where a response was received) is tracked
    separately from ``navigation_error`` (timeouts, connection/transport errors, or
    safety-gate refusals). ``ok`` is ``True`` only when navigation succeeded without
    being blocked and ``status_code`` is < 400 (or not an HTTP error).
    """

    requested_url: str
    final_url: str | None
    status_code: int | None
    title: str | None
    links: tuple[str, ...]
    navigation_links: tuple[str, ...]
    ok: bool
    blocked: bool = False
    http_error: bool = False
    navigation_error: str | None = None


def _clamp_int(value: int, minimum: int, maximum: int) -> int:
    return max(minimum, min(int(value), maximum))


def _resolve_fixture_port(allowed_port: int | None) -> int:
    return url_policy.FIXTURE_ALLOWED_PORT if allowed_port is None else allowed_port


def is_fixture_url_allowed(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
) -> tuple[bool, str | None]:
    """Synchronously verify ``url`` targets only an allowed fixture host and port."""
    if not isinstance(url, str) or not url:
        return False, "URL must be a non-empty string."
    if url != url.strip() or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        return False, "URL must not contain whitespace or control characters."

    try:
        parsed = urlsplit(url)
        explicit_port = parsed.port
    except ValueError as exc:
        return False, f"Malformed URL or port: {exc}"

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, f"URL scheme '{scheme}' is not allowed; only http and https are permitted."

    if parsed.username is not None or parsed.password is not None:
        return False, "URLs containing username or password credentials are not allowed."

    netloc_host_part = parsed.netloc.rsplit("@", 1)[-1]
    if netloc_host_part.endswith(":") and not netloc_host_part.endswith("]"):
        return False, "URL contains an empty port."

    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        return False, "URL port must be between 1 and 65535."

    if not parsed.hostname:
        return False, "URL must include a valid hostname."

    hostname = parsed.hostname.lower().rstrip(".")
    effective_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    target_port = _resolve_fixture_port(allowed_port)
    allowed_host_set = {h.lower() for h in allowed_hosts}

    if hostname not in allowed_host_set or effective_port != target_port:
        return (
            False,
            f"Pre-proxy safety gate refused non-fixture target '{hostname}:{effective_port}' "
            f"(only {sorted(allowed_host_set)} on port {target_port} allowed).",
        )

    return True, None


async def _validate_fixture_target(
    url: str,
    *,
    allowed_hosts: tuple[str, ...],
    allowed_port: int | None,
) -> tuple[bool, str | None]:
    """Run both the strict fixture host/port gate and async url_policy checks."""
    allowed, reason = is_fixture_url_allowed(
        url,
        allowed_hosts=allowed_hosts,
        allowed_port=allowed_port,
    )
    if not allowed:
        return False, reason

    policy = await url_policy.validate_target_url(
        url,
        allow_localhost=True,
        allowed_hosts=allowed_hosts,
        allowed_port=_resolve_fixture_port(allowed_port),
    )
    if not policy.allowed:
        return False, policy.message or "Target URL blocked by URL policy."
    return True, None


class BrowserSession:
    """Per-scan headless Chromium session with isolated context and fixture-only route guard."""

    def __init__(
        self,
        *,
        allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
        allowed_port: int | None = None,
        headless: bool = True,
        user_agent: str = SCANNER_USER_AGENT,
    ) -> None:
        self.allowed_hosts = allowed_hosts
        self.allowed_port = allowed_port
        self.headless = headless
        self.user_agent = user_agent

        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._context: BrowserContext | None = None
        self._blocked_nav_reasons: dict[int, str] = {}
        self.blocked_requests: list[str] = []

        self.pages_created: int = 0
        self.last_page_closed: bool | None = None
        self.context_closed: bool = False
        self.browser_closed: bool = False
        self.playwright_stopped: bool = False

    async def __aenter__(self) -> "BrowserSession":
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def start(self) -> None:
        """Launch headless Chromium and create an isolated, cookie-free BrowserContext."""
        if self._context is not None:
            return
        try:
            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                headless=self.headless,
                args=list(_CHROMIUM_LAUNCH_ARGS),
            )
            self._context = await self._browser.new_context(
                user_agent=self.user_agent,
                service_workers="block",
                accept_downloads=False,
                ignore_https_errors=False,
            )
            await self._context.route("**/*", self._route_guard)
        except Exception:
            await self.close()
            raise

    async def close(self) -> None:
        """Close context, browser, and Playwright driver cleanly."""
        try:
            if self._context is not None:
                try:
                    await self._context.close()
                finally:
                    self.context_closed = True
                    self._context = None
        finally:
            try:
                if self._browser is not None:
                    try:
                        await self._browser.close()
                    finally:
                        self.browser_closed = not self._browser.is_connected()
                        self._browser = None
            finally:
                if self._playwright is not None:
                    try:
                        await self._playwright.stop()
                    finally:
                        self.playwright_stopped = True
                        self._playwright = None

    def _record_block(self, route: Route, reason: str) -> None:
        req = route.request
        self.blocked_requests.append(req.url)
        try:
            page = req.frame.page
        except PlaywrightError:
            page = None
        if page is not None and req.is_navigation_request():
            self._blocked_nav_reasons[id(page)] = reason

    async def _abort_safely(self, route: Route, error_code: str = "blockedbyclient") -> None:
        try:
            await route.abort(error_code)
        except PlaywrightError:
            pass

    async def _route_guard(self, route: Route) -> None:
        """Context-level pre-connection guard for fixture hosts/port, WebSockets, and 3xx Location."""
        req = route.request
        req_url = req.url

        if req.resource_type == "websocket" or req_url.lower().startswith(("ws://", "wss://")):
            self._record_block(route, f"WebSocket request blocked: {req_url}")
            await self._abort_safely(route, "blockedbyclient")
            return

        allowed, reason = is_fixture_url_allowed(
            req_url,
            allowed_hosts=self.allowed_hosts,
            allowed_port=self.allowed_port,
        )
        if not allowed:
            self._record_block(route, reason or f"Blocked non-fixture request: {req_url}")
            await self._abort_safely(route, "blockedbyclient")
            return

        try:
            # Inspect immediate 3xx Location headers before Chromium follows a redirect hop.
            response = await route.fetch(max_redirects=0)
        except PlaywrightError:
            await self._abort_safely(route, "failed")
            return

        if 300 <= response.status < 400:
            lower_headers = {k.lower(): v for k, v in response.headers.items()}
            location = lower_headers.get("location")
            if location:
                redirect_target = urljoin(req_url, location)
                redir_allowed, redir_reason = is_fixture_url_allowed(
                    redirect_target,
                    allowed_hosts=self.allowed_hosts,
                    allowed_port=self.allowed_port,
                )
                if not redir_allowed:
                    self._record_block(
                        route,
                        redir_reason or f"Blocked redirect target: {redirect_target}",
                    )
                    try:
                        await response.dispose()
                    except PlaywrightError:
                        pass
                    await self._abort_safely(route, "blockedbyclient")
                    return

        try:
            await route.fulfill(response=response)
        except PlaywrightError:
            await self._abort_safely(route, "failed")

    async def visit(
        self,
        url: str,
        *,
        page_timeout_ms: int = DEFAULT_PAGE_TIMEOUT_MS,
        settle_time_ms: int = DEFAULT_SETTLE_TIME_MS,
    ) -> PageVisitResult:
        """Navigate to a single URL in a fresh Page and return structured visit observations."""
        if self._context is None:
            raise RuntimeError("BrowserSession must be started before calling visit().")

        clamped_timeout = _clamp_int(page_timeout_ms, MIN_PAGE_TIMEOUT_MS, PAGE_TIMEOUT_MS_CAP)
        clamped_settle = _clamp_int(settle_time_ms, MIN_SETTLE_TIME_MS, SETTLE_TIME_MS_CAP)

        allowed, reason = await _validate_fixture_target(
            url,
            allowed_hosts=self.allowed_hosts,
            allowed_port=self.allowed_port,
        )
        if not allowed:
            return PageVisitResult(
                requested_url=url,
                final_url=None,
                status_code=None,
                title=None,
                links=(),
                navigation_links=(),
                ok=False,
                blocked=True,
                http_error=False,
                navigation_error=reason or "Refused non-fixture target URL.",
            )

        page: Page = await self._context.new_page()
        self.pages_created += 1
        page_key = id(page)
        self._blocked_nav_reasons.pop(page_key, None)

        try:
            response = await page.goto(url, wait_until="load", timeout=clamped_timeout)
            if clamped_settle > 0:
                await page.wait_for_timeout(clamped_settle)

            final_url = page.url
            # Second layer: verify final post-redirect URL against the fixture safety gate.
            final_allowed, final_reason = is_fixture_url_allowed(
                final_url,
                allowed_hosts=self.allowed_hosts,
                allowed_port=self.allowed_port,
            )
            if not final_allowed:
                return PageVisitResult(
                    requested_url=url,
                    final_url=None,
                    status_code=None,
                    title=None,
                    links=(),
                    navigation_links=(),
                    ok=False,
                    blocked=True,
                    http_error=False,
                    navigation_error=final_reason or "Post-redirect URL blocked by safety gate.",
                )

            status_code = response.status if response is not None else None
            http_error = status_code is not None and status_code >= 400
            title = await page.title()

            raw_hrefs: list[str | None] = await page.eval_on_selector_all(
                "a[href]",
                "els => els.map(el => el.getAttribute('href'))",
            )
            nav_links: list[str] = []
            redacted_links: list[str] = []
            seen_nav: set[str] = set()
            for raw_href in raw_hrefs:
                if not isinstance(raw_href, str):
                    continue
                resolved = resolve_link(final_url, raw_href)
                if resolved is None or resolved in seen_nav:
                    continue
                seen_nav.add(resolved)
                nav_links.append(resolved)
                redacted_links.append(redact_url(resolved))

            return PageVisitResult(
                requested_url=url,
                final_url=final_url,
                status_code=status_code,
                title=title,
                links=tuple(redacted_links),
                navigation_links=tuple(nav_links),
                ok=not http_error,
                blocked=False,
                http_error=http_error,
                navigation_error=None,
            )
        except PlaywrightTimeoutError as exc:
            blocked_reason = self._blocked_nav_reasons.get(page_key)
            return PageVisitResult(
                requested_url=url,
                final_url=None,
                status_code=None,
                title=None,
                links=(),
                navigation_links=(),
                ok=False,
                blocked=blocked_reason is not None,
                http_error=False,
                navigation_error=blocked_reason or f"Navigation timeout after {clamped_timeout}ms: {exc}",
            )
        except PlaywrightError as exc:
            blocked_reason = self._blocked_nav_reasons.get(page_key)
            return PageVisitResult(
                requested_url=url,
                final_url=None,
                status_code=None,
                title=None,
                links=(),
                navigation_links=(),
                ok=False,
                blocked=blocked_reason is not None,
                http_error=False,
                navigation_error=blocked_reason or str(exc),
            )
        finally:
            self._blocked_nav_reasons.pop(page_key, None)
            try:
                await page.close()
            finally:
                self.last_page_closed = page.is_closed()


async def visit(
    url: str,
    *,
    page_timeout_ms: int = DEFAULT_PAGE_TIMEOUT_MS,
    settle_time_ms: int = DEFAULT_SETTLE_TIME_MS,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
) -> PageVisitResult:
    """Visit a single URL in a fresh isolated BrowserSession and close everything in finally."""
    allowed, reason = await _validate_fixture_target(
        url,
        allowed_hosts=allowed_hosts,
        allowed_port=allowed_port,
    )
    if not allowed:
        return PageVisitResult(
            requested_url=url,
            final_url=None,
            status_code=None,
            title=None,
            links=(),
            navigation_links=(),
            ok=False,
            blocked=True,
            http_error=False,
            navigation_error=reason or "Refused non-fixture target URL.",
        )

    async with BrowserSession(
        allowed_hosts=allowed_hosts,
        allowed_port=allowed_port,
    ) as session:
        return await session.visit(
            url,
            page_timeout_ms=page_timeout_ms,
            settle_time_ms=settle_time_ms,
        )

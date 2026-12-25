"""Headless Chromium browser session and single-page visit helper (Phase 2 + Phase 3 Part 2).

Each scan uses a fresh headless Chromium browser context routed through its own
per-scan ``EgressProxy`` instance with:
- no persistent profile
- no stored cookies
- service workers blocked (``service_workers="block"``)
- loopback proxy bypass overridden (``--proxy-bypass-list=<-loopback>``)
- WebRTC non-proxied UDP disabled and QUIC disabled
- non-proxy local DNS resolution disabled (``--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1``)
- a second-layer ``page.route("**/*")`` guard calling only ``route.continue_()`` or ``route.abort()``
- a fresh ``Page`` per URL (closed in ``finally`` so listeners never carry over)

SAFETY GATE (Phase 6a):
The fixture-only gate remains the default in ``scans.py``, ``crawler.py``, and
``browser.py``. Public targets are allowed only when both ALLOW_PUBLIC_TARGETS
environment variables are set, the URL passes the full public url_policy check,
and traffic still runs through the local EgressProxy. Private/loopback targets
are never relaxed by the public flag, and DEV_ALLOW_LOCALHOST rules are unchanged.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
import platform
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from playwright.async_api import (
    Browser,
    BrowserContext,
    Error as PlaywrightError,
    Page,
    Playwright,
    Route,
    TimeoutError as PlaywrightTimeoutError,
    WebSocketRoute,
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
    get_scanner_region,
    is_chromium_container_mode_enabled,
    is_public_targets_enabled,
)
from app.scanner import url_policy
from app.scanner.collectors import PageRequestCollector, ROUTE_GUARD_BLOCKED_CODE
from app.scanner.domain_block import normalize_blocked_domains, url_matches_blocked_domains
from app.scanner.egress_proxy import BlockReason, EgressProxy, ProxyDecision
from app.scanner.safe_observations import (
    DOM_MARKER_ATTRIBUTES,
    DOM_MARKER_GLOBALS,
    sanitize_dom_markers,
)

CHROMIUM_LAUNCH_ARGS: tuple[str, ...] = (
    "--proxy-bypass-list=<-loopback>",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-quic",
    "--disable-background-networking",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
)
_BLOCK_REASON_VALUES = frozenset(reason.value for reason in BlockReason)
ROBOTS_BODY_MAX_CHARS = 500_000


def build_environment_metadata(browser_version: str | None = None) -> dict[str, Any]:
    """Build exportable environment metadata (browser version, region, timestamp, scanner identity)."""
    return {
        "browser": "chromium" if browser_version else None,
        "browser_version": browser_version,
        "region": get_scanner_region(),
        "scanner_user_agent": SCANNER_USER_AGENT,
        "python_version": platform.python_version(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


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
    dom_markers: dict[str, str] = field(default_factory=dict)


_DOM_MARKER_EXTRACTION_SCRIPT = """
({attributes, globals}) => {
  const markers = {};
  const generator = document.querySelector('meta[name="generator" i]');
  if (generator) {
    const content = generator.getAttribute('content');
    if (typeof content === 'string' && content.trim() !== '') {
      markers.meta_generator = content;
    }
  }
  const root = document.documentElement;
  if (root) {
    for (const name of attributes) {
      if (root.hasAttribute(name)) {
        markers['html_attr:' + name] = root.getAttribute(name) || '';
      }
    }
  }
  for (const name of globals) {
    try {
      if (Object.prototype.hasOwnProperty.call(window, name)) {
        markers['global:' + name] = 'present';
      }
    } catch (error) {}
  }
  return markers;
}
"""


async def _extract_dom_markers(page: Page) -> dict[str, str]:
    """Read only allowlisted DOM markers from the loaded page; failures yield ``{}``."""
    try:
        raw_markers = await page.evaluate(
            _DOM_MARKER_EXTRACTION_SCRIPT,
            {
                "attributes": list(DOM_MARKER_ATTRIBUTES),
                "globals": list(DOM_MARKER_GLOBALS),
            },
        )
    except PlaywrightError:
        return {}
    except Exception:
        return {}
    return sanitize_dom_markers(raw_markers)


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
    resolver: url_policy.HostResolver | None = None,
) -> tuple[bool, str | None]:
    """Run the fixture gate, and allow public targets only when explicitly enabled."""
    allowed, reason = is_fixture_url_allowed(
        url,
        allowed_hosts=allowed_hosts,
        allowed_port=allowed_port,
    )
    if allowed:
        policy = await url_policy.validate_target_url(
            url,
            allow_localhost=True,
            allowed_hosts=allowed_hosts,
            allowed_port=_resolve_fixture_port(allowed_port),
            resolver=resolver,
        )
        if not policy.allowed:
            return False, policy.message or "Target URL blocked by URL policy."
        return True, None

    if is_public_targets_enabled():
        policy = await url_policy.validate_public_target_url(
            url,
            allowed_hosts=allowed_hosts,
            resolver=resolver,
        )
        if policy.allowed:
            return True, None
        return False, policy.message or "Public target URL blocked by URL policy."

    return False, reason


def _is_public_route_candidate(
    url: str,
    *,
    allowed_hosts: tuple[str, ...],
) -> tuple[bool, str | None]:
    """Synchronous route-guard pre-check for public mode; the proxy remains authoritative."""
    try:
        parsed = urlsplit(url)
        explicit_port = parsed.port
    except ValueError:
        return False, "Malformed URL or port."
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, f"URL scheme '{scheme}' is not allowed; only http and https are permitted."
    if parsed.username is not None or parsed.password is not None:
        return False, "URLs containing username or password credentials are not allowed."
    if not parsed.hostname:
        return False, "URL must include a valid hostname."
    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        return False, "URL port must be between 1 and 65535."

    hostname = parsed.hostname.lower().rstrip(".")
    if not hostname or "%" in hostname:
        return False, "URL must include a valid hostname."
    if hostname in {h.lower() for h in allowed_hosts}:
        return False, f"Fixture host '{hostname}' is not allowed on this port."
    if url_policy._is_obfuscated_ipv4(hostname):
        return False, "Non-canonical or obfuscated IPv4 hostnames are not allowed."
    literal_ip = url_policy._parse_ip_literal(hostname)
    if literal_ip is not None:
        ip_allowed, _, message = url_policy.is_ip_allowed_for_target(
            literal_ip,
            is_fixture_target=False,
        )
        if not ip_allowed:
            return False, message or "Target IP is not globally routable."
    return True, None


class BrowserSession:
    """Per-scan headless Chromium session with per-scan EgressProxy and optional route guard."""

    def __init__(
        self,
        *,
        allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
        allowed_port: int | None = None,
        headless: bool = True,
        user_agent: str = SCANNER_USER_AGENT,
        proxy: EgressProxy | None = None,
        route_guard_enabled: bool = True,
        launch_args: tuple[str, ...] = CHROMIUM_LAUNCH_ARGS,
        resolver: url_policy.HostResolver | None = None,
        blocked_domains: Sequence[str] = (),
    ) -> None:
        self.allowed_hosts = allowed_hosts
        self.allowed_port = allowed_port
        self.headless = headless
        self.user_agent = user_agent
        self.blocked_domains = normalize_blocked_domains(blocked_domains)
        self._route_guard_enabled = route_guard_enabled
        effective_launch_args = tuple(launch_args)
        if is_chromium_container_mode_enabled():
            for container_flag in ("--no-sandbox", "--disable-dev-shm-usage"):
                if container_flag not in effective_launch_args:
                    effective_launch_args = effective_launch_args + (container_flag,)
        self._launch_args = effective_launch_args
        self._resolver = resolver

        self._owns_proxy = proxy is None
        self._proxy: EgressProxy = (
            proxy
            if proxy is not None
            else EgressProxy(
                host="127.0.0.1",
                port=0,
                allow_localhost=None,
                allowed_hosts=self.allowed_hosts,
                allowed_port=_resolve_fixture_port(self.allowed_port),
                blocked_domains=self.blocked_domains,
                resolver=resolver,
            )
        )

        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._context: BrowserContext | None = None
        self._blocked_nav_reasons: dict[int, str] = {}
        self._collectors_by_page: dict[int, PageRequestCollector] = {}
        self.blocked_requests: list[str] = []

        self.pages_created: int = 0
        self.last_page_closed: bool | None = None
        self.context_closed: bool = False
        self.browser_closed: bool = False
        self.playwright_stopped: bool = False
        self.proxy_stopped: bool = False
        self.browser_version: str | None = None

    @property
    def proxy(self) -> EgressProxy:
        return self._proxy

    @property
    def proxy_decisions(self) -> tuple[ProxyDecision, ...]:
        return self._proxy.decisions

    @property
    def launch_args(self) -> tuple[str, ...]:
        return self._launch_args

    async def __aenter__(self) -> "BrowserSession":
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def start(self) -> None:
        """Start the per-scan EgressProxy, then launch Chromium and an isolated BrowserContext."""
        if self._context is not None:
            return
        try:
            if self._owns_proxy:
                await self._proxy.start()
            if not self._proxy.is_running or self._proxy.port is None:
                raise RuntimeError("Refusing to launch Chromium: EgressProxy is not running.")

            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                headless=self.headless,
                proxy={"server": self._proxy.proxy_url},
                args=list(self._launch_args),
            )
            self.browser_version = self._browser.version
            self._context = await self._browser.new_context(
                user_agent=self.user_agent,
                service_workers="block",
                accept_downloads=False,
                ignore_https_errors=False,
            )
            if self._route_guard_enabled:
                await self._context.route("**/*", self._route_guard)
                await self._context.route_web_socket("**/*", self._websocket_route_guard)
        except Exception:
            await self.close()
            raise

    async def close(self) -> None:
        """Close context, browser, and Playwright first, then stop the owned EgressProxy."""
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
                try:
                    if self._playwright is not None:
                        try:
                            await self._playwright.stop()
                        finally:
                            self.playwright_stopped = True
                            self._playwright = None
                finally:
                    if self._owns_proxy:
                        try:
                            await self._proxy.stop()
                        finally:
                            self.proxy_stopped = not self._proxy.is_running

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

    async def _websocket_route_guard(self, ws_route: WebSocketRoute) -> None:
        """Block page WebSockets in-browser for consistent capture (not a security boundary)."""
        self.blocked_requests.append(ws_route.url)
        try:
            await ws_route.close(code=1008, reason="WebSockets blocked by scanner policy")
        except PlaywrightError:
            pass

    async def _route_guard(self, route: Route) -> None:
        """Second-layer context route guard (calls only route.continue_() or route.abort())."""
        req = route.request
        req_url = req.url

        if req.resource_type == "websocket" or req_url.lower().startswith(("ws://", "wss://")):
            self._notify_collector_route_blocked(req, BlockReason.WEBSOCKET_BLOCKED.value)
            self._record_block(route, f"WebSocket request blocked: {req_url}")
            await self._abort_safely(route, "blockedbyclient")
            return

        if url_matches_blocked_domains(req_url, self.blocked_domains):
            self._notify_collector_route_blocked(req, BlockReason.DOMAIN_BLOCKED.value)
            self._record_block(route, BlockReason.DOMAIN_BLOCKED.value)
            await self._abort_safely(route, "blockedbyclient")
            return

        allowed, reason = is_fixture_url_allowed(
            req_url,
            allowed_hosts=self.allowed_hosts,
            allowed_port=self.allowed_port,
        )
        if not allowed and is_public_targets_enabled():
            allowed, reason = _is_public_route_candidate(
                req_url,
                allowed_hosts=self.allowed_hosts,
            )
        if not allowed:
            self._notify_collector_route_blocked(req, ROUTE_GUARD_BLOCKED_CODE)
            self._record_block(route, reason or f"Blocked non-fixture request: {req_url}")
            await self._abort_safely(route, "blockedbyclient")
            return

        try:
            await route.continue_()
        except PlaywrightError:
            await self._abort_safely(route, "failed")

    def _notify_collector_route_blocked(self, req, reason_code: str) -> None:
        try:
            page = req.frame.page
        except PlaywrightError:
            return
        collector = self._collectors_by_page.get(id(page))
        if collector is not None:
            collector.mark_route_blocked(req, reason_code)

    async def _goto_with_batch_flush(
        self,
        page: Page,
        url: str,
        *,
        timeout_ms: int,
        collector: PageRequestCollector | None,
    ):
        if collector is None:
            return await page.goto(url, wait_until="load", timeout=timeout_ms)

        goto_task = asyncio.create_task(page.goto(url, wait_until="load", timeout=timeout_ms))
        try:
            while not goto_task.done():
                event_task = asyncio.create_task(collector.batch_event.wait())
                try:
                    done, _ = await asyncio.wait(
                        {goto_task, event_task},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                finally:
                    if not event_task.done():
                        event_task.cancel()
                        try:
                            await event_task
                        except asyncio.CancelledError:
                            pass
                if collector.batch_event.is_set() and not goto_task.done():
                    await collector.flush_ready_batches()
            return await goto_task
        finally:
            if not goto_task.done():
                goto_task.cancel()
                try:
                    await goto_task
                except (asyncio.CancelledError, PlaywrightError):
                    pass

    async def _settle_with_batch_flush(
        self,
        page: Page,
        *,
        settle_time_ms: int,
        collector: PageRequestCollector | None,
    ) -> None:
        if settle_time_ms <= 0:
            return
        if collector is None:
            await page.wait_for_timeout(settle_time_ms)
            return

        deadline = time.monotonic() + (settle_time_ms / 1000.0)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sleep_task = asyncio.create_task(asyncio.sleep(remaining))
            event_task = asyncio.create_task(collector.batch_event.wait())
            try:
                done, _ = await asyncio.wait(
                    {sleep_task, event_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                for t in (sleep_task, event_task):
                    if not t.done():
                        t.cancel()
                        try:
                            await t
                        except asyncio.CancelledError:
                            pass
            if collector.batch_event.is_set():
                await collector.flush_ready_batches()
            if sleep_task in done:
                break

    async def fetch_robots_txt(
        self,
        base_url: str,
        *,
        timeout_ms: int = 5000,
    ) -> tuple[int | None, str | None, str | None]:
        """Fetch ``/robots.txt`` for an origin in a fresh page through the proxy/route guard.

        Returns ``(status_code, body_text, error)``. The body is read transiently for
        policy parsing and never persisted. Internal robots pages do not increment
        ``pages_created`` or attach to request collectors.
        """
        if self._context is None:
            return None, None, "BrowserSession must be started before fetching robots.txt."
        try:
            parsed = urlsplit(base_url)
        except ValueError:
            return None, None, "Malformed origin URL."
        if not parsed.scheme or not parsed.netloc:
            return None, None, "Malformed origin URL."
        robots_url = urlunsplit((parsed.scheme, parsed.netloc, "/robots.txt", "", ""))
        allowed, reason = await _validate_fixture_target(
            robots_url,
            allowed_hosts=self.allowed_hosts,
            allowed_port=self.allowed_port,
            resolver=self._resolver,
        )
        if not allowed:
            return None, None, reason or "robots.txt URL blocked by safety gate."

        clamped_timeout = _clamp_int(timeout_ms, 1, PAGE_TIMEOUT_MS_CAP)
        page: Page | None = None
        try:
            page = await self._context.new_page()
            response = await page.goto(robots_url, wait_until="load", timeout=clamped_timeout)
            if response is None:
                return None, None, "robots.txt navigation returned no response."
            status_code = response.status
            if status_code != 200:
                return status_code, None, None
            try:
                body = await response.text()
            except PlaywrightError as exc:
                return status_code, None, str(exc)
            return status_code, body[:ROBOTS_BODY_MAX_CHARS], None
        except PlaywrightTimeoutError as exc:
            return None, None, f"robots.txt request timed out: {exc}"
        except PlaywrightError as exc:
            return None, None, str(exc)
        finally:
            if page is not None:
                try:
                    await page.close()
                except PlaywrightError:
                    pass

    async def visit(
        self,
        url: str,
        *,
        page_timeout_ms: int = DEFAULT_PAGE_TIMEOUT_MS,
        settle_time_ms: int = DEFAULT_SETTLE_TIME_MS,
        collector: PageRequestCollector | None = None,
    ) -> PageVisitResult:
        """Navigate to a single URL in a fresh Page and return structured visit observations."""
        if self._context is None:
            raise RuntimeError("BrowserSession must be started before calling visit().")

        clamped_timeout = _clamp_int(page_timeout_ms, 1, PAGE_TIMEOUT_MS_CAP)
        clamped_settle = _clamp_int(settle_time_ms, MIN_SETTLE_TIME_MS, SETTLE_TIME_MS_CAP)

        allowed, reason = await _validate_fixture_target(
            url,
            allowed_hosts=self.allowed_hosts,
            allowed_port=self.allowed_port,
            resolver=self._resolver,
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
        if collector is not None:
            self._collectors_by_page[page_key] = collector
            collector.attach(page)

        try:
            response = await self._goto_with_batch_flush(
                page,
                url,
                timeout_ms=clamped_timeout,
                collector=collector,
            )
            await self._settle_with_batch_flush(
                page,
                settle_time_ms=clamped_settle,
                collector=collector,
            )

            final_url = page.url
            # Second layer: verify final post-redirect URL against the target safety gate.
            final_allowed, final_reason = await _validate_fixture_target(
                final_url,
                allowed_hosts=self.allowed_hosts,
                allowed_port=self.allowed_port,
                resolver=self._resolver,
            )
            if not final_allowed:
                if collector is not None:
                    await collector.finalize(unfinished_reason="blocked")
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
            if response is not None and status_code in (403, 502):
                proxy_reason = {k.lower(): v for k, v in response.headers.items()}.get(
                    "x-proxy-block-reason"
                )
                if proxy_reason in _BLOCK_REASON_VALUES and any(
                    not d.allowed and d.reason == proxy_reason for d in self._proxy.decisions
                ):
                    if proxy_reason == BlockReason.UPSTREAM_CONNECT_FAILED.value:
                        if collector is not None:
                            await collector.finalize(unfinished_reason="navigation_error")
                        return PageVisitResult(
                            requested_url=url,
                            final_url=None,
                            status_code=None,
                            title=None,
                            links=(),
                            navigation_links=(),
                            ok=False,
                            blocked=False,
                            http_error=False,
                            navigation_error=f"Upstream connection failed: {proxy_reason}",
                        )
                    if collector is not None:
                        await collector.finalize(unfinished_reason="blocked")
                    return PageVisitResult(
                        requested_url=url,
                        final_url=None,
                        status_code=403,
                        title=None,
                        links=(),
                        navigation_links=(),
                        ok=False,
                        blocked=True,
                        http_error=False,
                        navigation_error=f"EgressProxy blocked navigation: {proxy_reason}",
                    )

            http_error = status_code is not None and status_code >= 400
            title = await page.title()
            dom_markers = await _extract_dom_markers(page)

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

            if collector is not None:
                await collector.finalize(unfinished_reason="page_ended")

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
                dom_markers=dom_markers,
            )
        except PlaywrightTimeoutError as exc:
            if collector is not None:
                await collector.finalize(unfinished_reason="timeout")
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
            if collector is not None:
                await collector.finalize(unfinished_reason="navigation_error")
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
            self._collectors_by_page.pop(page_key, None)
            if collector is not None and not collector.is_closed:
                collector.close(unfinished_reason="cancelled")
            try:
                if collector is not None:
                    await collector.close_popups()
                try:
                    await page.close()
                finally:
                    self.last_page_closed = page.is_closed()
            finally:
                if collector is not None:
                    collector.flush_remaining_sync()


async def visit(
    url: str,
    *,
    page_timeout_ms: int = DEFAULT_PAGE_TIMEOUT_MS,
    settle_time_ms: int = DEFAULT_SETTLE_TIME_MS,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
    resolver: url_policy.HostResolver | None = None,
) -> PageVisitResult:
    """Visit a single URL in a fresh isolated BrowserSession and close everything in finally."""
    allowed, reason = await _validate_fixture_target(
        url,
        allowed_hosts=allowed_hosts,
        allowed_port=allowed_port,
        resolver=resolver,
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
        resolver=resolver,
    ) as session:
        return await session.visit(
            url,
            page_timeout_ms=page_timeout_ms,
            settle_time_ms=settle_time_ms,
        )
